<div align="center">

# NexusCore (`nexus-core`)

**Standalone Rust core daemon (`NexusCore.exe`), native DPI-bypass engine (`nexus-engine`), `nexusctl` CLI, and local `/v1` HTTP/WebSocket API for bypass orchestration, Clash/Mihomo rule conversion, and built-in Telegram WebSocket + CF-Proxy.**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B%20(Edition%202024)-orange.svg)](Cargo.toml)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](#build--run)
[![Desktop Client](https://img.shields.io/badge/Client-Haruxa%2Fnexus--desktop-ff9bc2.svg)](https://github.com/Haruxa/nexus-desktop)

</div>

---

## Architecture Overview

**Nexus.** follows a decoupled **Client (`Nexus.exe`) + Core (`NexusCore.exe`)** architecture (similar to `clash-party` + `mihomo`).
The graphical client lives in its own repository — **[Haruxa/nexus-desktop](https://github.com/Haruxa/nexus-desktop)** — which spawns `NexusCore.exe` as a managed sidecar process and communicates exclusively over the loopback `/v1` API (`127.0.0.1`).

<div align="center">
  <img src="docs/images/client-preview.png" alt="Nexus. desktop app powered by NexusCore" width="320" />
  <br />
  <sub>The <a href="https://github.com/Haruxa/nexus-desktop">Nexus.</a> desktop app powered by <code>NexusCore.exe</code></sub>
</div>

---

## Key Capabilities

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>⚡ Flowseal 2.0.0 / Zapret2 Adapter</h3>
      Static read-only <code>general*.bat</code> parser (zero BAT/CMD execution), pinned official release sync with strict SHA256 verification, Windows Job Object process isolation (<code>KILL_ON_JOB_CLOSE</code>), Smart Strategy Generator (<code>smart-pack</code> + custom builder), and Strategy Studio (diff + static Lua check).
    </td>
    <td width="50%" valign="top">
      <h3>✈️ Built-in TG WS Proxy (<code>nexus-tgws</code>)</h3>
      Native local MTProto obfuscated2 proxy on <code>127.0.0.1:1443</code> written in 100% safe Rust (<code>unsafe_code = "forbid"</code>): AES-256-CTR re-encryption, <code>MsgSplitter</code>, and an RFC 6455 TLS WebSocket bridge to <code>wss://kws*.web.telegram.org/apiws</code> with optional TCP fallback — no Python, no external servers, no admin rights required.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>📄 Clash Party / Mihomo <code>.yaml</code> Converter</h3>
      Offline static converter for override files (<code>rules:</code>, <code>payload:</code>, <code>dns:</code>, <code>rule-providers:</code>) into validated Nexus. rules preserving <code>first-match</code> order, deduplication, <code>GEOIP,lan</code> / <code>GEOSITE</code> expansion, and an honest report of unsupported <code>PROCESS-NAME</code> or binary <code>.mrs</code> providers.
    </td>
    <td width="50%" valign="top">
      <h3>🛡️ Versioned Config & Local API v1</h3>
      SQLite WAL configuration storage with revision history, Time Machine snapshots with SHA256 integrity checks and 1-click rollback, loopback-only <code>/v1</code> HTTP/WS API with constant-time Bearer token auth and anti-CSRF <code>Origin</code> checks, plus the <code>nexusctl</code> CLI.
    </td>
  </tr>
</table>

---

## Stack & Upstream Components

The entire `nexus-core` workspace (20 Rust crates across `crates/` and `apps/radar-server`) is built on **Rust (Edition 2024)** with `unsafe_code = "forbid"` (except isolated WinDivert FFI in `nexus-windivert`), `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, and license verification via [`deny.toml`](deny.toml).

| Component / Upstream | Role in Nexus. | Pinned Version / Commit | License |
|---|---|---|---|
| **Rust / Tokio / Axum / SQLite (`rusqlite`) / RustCrypto (`aes`, `ctr`, `sha2`)** | Control plane, HTTP/WS API, persistent storage, and native TG WS Proxy | See [`Cargo.lock`](Cargo.lock) | `MIT / Apache-2.0` |
| **[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)** | Baseline strategy profiles (`general*.bat`), downloaded & SHA256-verified client-side | `2.0.0` (`7c8937de`) | `MIT` |
| **[bol-van/zapret2](https://github.com/bol-van/zapret2)** | Official `winws2.exe` packet engine (unmodified, never redistributed here) | `v1.0.7` (`038c97e5`) | `MIT` |
| **[basil00/WinDivert](https://github.com/basil00/WinDivert)** | Windows packet capture driver (`WinDivert64.sys`, Authenticode `Valid`) | `v2.2.2` (`1789526e`) | `LGPL-3.0-or-later / GPL-2.0` |
| **[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy)** | Protocol reference for MTProto obfuscated2 + `wss://kws*.web.telegram.org/apiws` + Cloudflare Proxy (`WSS 443` / `WS 80`) implemented in native Rust (`nexus-tgws`) | `v1.12.0` (`3fc8b9ee`) | `MIT` |
| **[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)** | Optional proxy backend adapter & Clash/Mihomo declarative rule schema | `v1.19.34` (`0455d0d2`) | `GPL-3.0-only` |

See [`third_party/source-manifest.md`](third_party/source-manifest.md) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for the complete provenance, commit, and hash registry.

---

## Project Rules & Security Policy

1. **Zero third-party binaries in repo or releases:** `winws2.exe`, `WinDivert64.sys`, `WinDivert.dll`, and `cygwin1.dll` are **never** stored in this repository or redistributed — the client downloads the pinned upstream release directly on the user's machine with fail-closed SHA256 verification.
2. **Loopback-only (`127.0.0.1`):** Both the `/v1` API and built-in TG WS Proxy bind strictly to `127.0.0.1`. Every API request requires a per-session Bearer token (`NEXUS_API_TOKEN`) and passes `Origin` validation.
3. **Fail-closed & honest reporting:** Unsupported capabilities (such as per-process routing on Zapret2 or binary `.mrs` rule-providers) explicitly return `Unsupported` or warnings instead of faking success.
4. **No execution of imported scripts:** `.bat`, `.lua`, and Clash `.yaml` files are parsed statically (read-only) with zero `cmd.exe` invocations and zero network calls during import.
5. **Zero telemetry by default:** Anonymous Radar statistics are completely disabled out of the box.

---

## Build & Run

```powershell
# Quality checks and unit/integration tests (20 crates)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Release build for NexusCore daemon and nexusctl CLI
cargo build --release --bin NexusCore --bin nexusctl
```

Run the core manually:
```powershell
.\target\release\NexusCore.exe --port 17777 --persistent-db
```

Run in managed sidecar mode (invoked by **[Haruxa/nexus-desktop](https://github.com/Haruxa/nexus-desktop)** `Nexus.exe`):
```powershell
$env:NEXUS_API_TOKEN = "<64-hex-session-token>"
.\target\release\NexusCore.exe --port 0 --persistent-db --ready-json --exit-on-stdin-eof
```

---

## License

**NexusCore** is licensed under the **GNU General Public License v3.0 (`GPL-3.0-only`)**. See [`LICENSE`](LICENSE) for the full text.
Third-party copyrights and licenses remain with their respective authors — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
