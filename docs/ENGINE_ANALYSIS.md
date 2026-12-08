# Nexus. Native Rust Packet Engine — Profiling Analysis & Architecture

**Status:** Approved for staged implementation  
**Scope:** Native Rust DPI-bypass data-plane engine (`crates/nexus-engine` + isolated FFI crate `crates/nexus-windivert`) integrated directly into `nexus-core` (`nexusd`) alongside the existing `zapret2` adapter.

---

## 1. Motivation & Profiling of Existing `Zapret2 v1.0.7` / `Flowseal 2.0.0`

An audit of `Flowseal 2.0.0` (`general*.bat` profiles), `crates/nexus-zapret/src/generator.rs`, and `crates/nexus-policy/src/clash_import.rs` shows both the strengths and structural limitations of spawning `winws2.exe` as an external child process:

| Dimension | `winws2.exe` (`Zapret2 v1.0.7`) | Native `NexusEngine` (Rust) |
|---|---|---|
| **Runtime dependencies** | `winws2.exe` + `cygwin1.dll` (LGPL) + LuaJIT + `WinDivert.dll`/`WinDivert64.sys` | In-process inside `nexusd.exe` + SHA256-verified `WinDivert.dll`/`WinDivert64.sys` (**zero Cygwin, zero LuaJIT**) |
| **Per-process (`PROCESS-NAME`) filtering** | **Unsupported** (WinDivert packet layer has no PID) | **Supported on Windows** via IP Helper API (`GetExtendedTcpTable` / `GetExtendedUdpTable` + bounded 250 ms cache) |
| **Rule & strategy updates** | Full process restart (`ReloadScope::RestartRequired`) | **Atomic lock-free/RwLock hot-reload (`ReloadScope::Atomic`)** with zero dropped connections |
| **Memory safety on untrusted network bytes** | C + LuaJIT | **100% safe Rust (`#![forbid(unsafe_code)]`)** for all IP/TCP/UDP/TLS/QUIC parsing and packet crafting |
| **Telemetry & diagnostics** | Buffered Cygwin stdout pipe (causes readiness quirks) | Live atomic counters (`packets_in`, `packets_desynced`, `packets_direct`, `packets_blocked`, `active_flows`, per-protocol hits) |
| **Kernel capture driver** | Signed `WinDivert64.sys` (Authenticode Valid) | Reuses the **same** SHA256-verified, Authenticode-signed `WinDivert64.sys` (writing an unsigned kernel driver is incompatible with Windows Secure Boot) |

---

## 2. Core Packet Techniques Required (90%+ Coverage of Real-World Profiles)

Profiling all `Flowseal 2.0.0` strategies and our Smart Strategy Generator reveals a compact, orthogonal set of packet operations:

1. **Network & Transport Codec (Zero-`unsafe` Rust)**
   - IPv4 (`IHL >= 5`, total length, TTL, flags/fragmentation, IP ID, protocol) & IPv6 (fixed 40-byte header + safe bounded walk of extension headers up to 8 hops).
   - TCP (`data_offset >= 5`, ports, `seq`, `ack`, flags `SYN/ACK/PSH/FIN/RST`, window, checksum).
   - UDP (ports, length, checksum).
   - RFC 1071 / RFC 2460 checksum verification and recomputation for IPv4 header, TCP over IPv4/IPv6, and UDP over IPv4/IPv6.

2. **L7 Protocol Inspectors (Zero-`unsafe`, Bounds-Checked)**
   - **TLS ClientHello (`0x16 0x03 0x01..0x04`)**: safely parses handshake header, skips session ID / cipher suites / compression methods, extracts SNI extension (`0x0000`) hostname string, `sni_offset`, `sni_len`, and `midsld_offset` (midpoint of second-level domain).
   - **HTTP/1.x**: detects `GET/POST/HEAD/PUT/DELETE/OPTIONS/CONNECT` and extracts `Host:` header value + byte offset.
   - **QUIC Initial (RFC 9000)**: detects Long Header (`byte[0] & 0xC0 == 0xC0`, packet type `Initial`) with valid version & CID bounds.

3. **DPI Desync Transforms (`DesyncStrategy`)**
   - `Multisplit`: splits outbound TLS ClientHello / HTTP request at configurable markers (`Offset(n)`, `SniStart`, `MidSld`) into valid ordered TCP segments with exact `seq` progression and recomputed checksums.
   - `Multidisorder`: emits split TCP segments in reverse order (segment 2 before segment 1) to defeat stateless DPI stream reassembly while the remote TCP stack reorders cleanly.
   - `FakeTls` / `FakeHttp`: prepends `repeats` (`1..=12`) decoy packets ahead of the real payload using configurable **fooling**:
     - `LowTtl(u8)` (e.g. TTL 3–6 so the decoy expires after passing the DPI middlebox before reaching the server),
     - `BadChecksum` (deliberately corrupted TCP checksum — dropped by the server NIC/kernel, parsed by stateless DPI),
     - `BadSeq(i32)` (shifted sequence number outside remote receive window).
   - `FakeSeqMultisplit`: combines decoy fake packet(s) + `SeqOvl` (overlapping decoy prefix before real split segment) + `Multisplit`.
   - `HostFakeSplit`: splits directly around the SNI/Host hostname with an interleaved decoy host segment.
   - `FakeQuic` / `DualFakeQuic`: injects `repeats` decoy QUIC Initial UDP datagrams (with configurable TTL/payload padding) ahead of the real QUIC Initial packet.

4. **Bounded Connection Tracker (`Conntrack`)**
   - Fixed upper bound (`MAX_TRACKED_FLOWS = 16_384`) with idle eviction (60 s).
   - Tracks 5-tuple `(proto, src_ip, src_port, dst_ip, dst_port)` and per-flow `client_data_packets` count + cached `Action` (`Direct`, `Desync`, `Block`) + cached `process_name`.
   - Ensures desync only fires on the initial L7 handshake packet(s) and never mutates established encrypted data streams or bulk UDP game traffic.

5. **Declarative Rule Engine + Windows Per-App (`PROCESS-NAME`) Attribution**
   - Evaluates `RulesConfig` (`first-match` order) against `(domain/SNI, dst_ip, dst_port, protocol, process_name)`.
   - Unlocks real **per-app routing** for Clash Party `.yaml` rules (e.g., `PROCESS-NAME,java.exe,DIRECT`, `PROCESS-NAME,FortniteClient-Win64-Shipping.exe,DIRECT`, `PROCESS-NAME,discord.exe,DESYNC`).
   - Built-in Gaming Guard protection: matching `DIRECT` rules bypass desync immediately with zero packet mutation.

---

## 3. Crate Split & `unsafe` Isolation Boundary

Per repository security rules (`unsafe_code = "forbid"` by default; `unsafe` permitted only in an isolated, audited module with `// SAFETY:` proofs and tests):

1. **`crates/nexus-engine`** — **`#![forbid(unsafe_code)]`** (100% safe Rust):
   - `packet.rs`: IPv4/IPv6/TCP/UDP parser, packet builder, RFC 1071/2460 checksums.
   - `inspect.rs`: TLS ClientHello SNI parser, HTTP `Host:` parser, QUIC Initial detector.
   - `desync.rs`: All 6 DPI desync algorithms (`Multisplit`, `Multidisorder`, `FakeTls`, `FakeSeqMultisplit`, `HostFakeSplit`, `FakeQuic`), fooling modes (`LowTtl`, `BadChecksum`, `BadSeq`), and `SeqOvl`.
   - `conntrack.rs`: Bounded 5-tuple flow table with idle TTL eviction.
   - `pipeline.rs`: Pure-Rust `PacketPipeline` combining `ProcessResolver` + `Conntrack` + `RuleEngine` + `DesyncStrategy` + atomic live stats (`EngineStats`).
   - `adapter.rs`: `NexusEngineAdapter` implementing `nexus_backend::BackendAdapter` (`BackendId::NexusEngine`, `ReloadScope::Atomic`, `MatchField::App`, `stats_available: true`, `PacketTransport` abstraction with deterministic mock transport for tests).

2. **`crates/nexus-windivert`** — isolated OS FFI crate (`#![deny(unsafe_code)]` with narrow `#[allow(unsafe_code)]` blocks and `// SAFETY:` comments):
   - `loader.rs`: Dynamic `LoadLibraryW` / `GetProcAddress` wrapper around SHA256-verified `WinDivert.dll` (pinned hash from `third_party/source-manifest.md`). Never links statically so `nexusd.exe` runs unprivileged without DLL load errors when WinDivert is absent.
   - `process.rs`: Read-only Windows IP Helper API (`GetExtendedTcpTable` / `GetExtendedUdpTable`) + `QueryFullProcessImageNameW` with a bounded 250 ms snapshot cache for zero-syscall hot paths.
   - Provides non-Windows clean `Unsupported` stub so Linux CI builds and passes all unit tests.

---

## 4. Verification Plan (Offline-First, Zero Host Mutation)

1. **Unit & Property Tests (TDD, unprivileged):**
   - Valid IPv4/IPv6 + TCP/UDP parsing, malformed/truncated packet rejection (zero panics).
   - Checksum round-trip tests verifying emitted packets have valid IPv4/TCP/UDP checksums (and intentionally invalid checksums when `Fooling::BadChecksum` is requested).
   - Real-structure TLS 1.2/1.3 ClientHello fixtures (`youtube.com`, `discord.com`, `claude.ai`) verifying exact SNI & `midsld` byte offsets.
   - QUIC Initial fixture detection & decoy injection verification.
   - Every desync technique (`Multisplit`, `Multidisorder`, `FakeTls`, `FakeSeqMultisplit`, `HostFakeSplit`, `FakeQuic`) verified for exact TCP `seq` continuity, payload reassembly equivalence, and TTL/fooling values.
   - Per-app (`PROCESS-NAME`) + domain + IP-CIDR + port rule pipeline tests verifying `java.exe -> Direct` bypasses desync while `discord.exe -> Desync` splits ClientHello.
   - `NexusEngineAdapter` lifecycle tests (`validate`, `prepare`, `start`, `health`, atomic `reload`, `stop`, `reconcile`) with mock transport.
2. **Workspace Gates:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
3. **Live Windows VM Gate (Owner-approved):** Validate `WinDivert64.sys` live capture on a dedicated elevated Windows environment side-by-side against `Zapret2 v1.0.7`.
