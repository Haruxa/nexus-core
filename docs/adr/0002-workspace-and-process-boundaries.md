# ADR-0002 — Cargo Workspace Layout & Process Boundaries (F00-03)

Status: accepted (2026-12-04)  
Depends on: ADR-0001, F00-01 (`third_party/source-manifest.md`), F00-02 (`docs/research/f00-02-upstream-capabilities.md`)

## 1. Process Boundaries & Privilege Model (Windows 0.1)

```mermaid
flowchart LR
  UI["apps/desktop (Tauri + Svelte, Unprivileged)"] -->|Loopback HTTP/WS + Bearer Token| API["nexus-core / nexus-api (Unprivileged Control Plane)"]
  CLI["nexus-cli (Unprivileged)"] -->|Loopback HTTP + Bearer Token| API
  API -->|Windows Named Pipe + DACL (Allowlisted RPC)| BRK["nexus-broker (Elevated / Service, Minimal)"]
  BRK -->|CreateProcess + Job Object KILL_ON_JOB_CLOSE| WINWS["winws2.exe (Verified Manifest, Self-Sandboxes Lua)"]
```

1. **Desktop UI (`apps/desktop`) & CLI (`nexus-cli`)**:
   - Strictly unprivileged; never request UAC elevation or hold network/proxy credentials.
   - Communicate exclusively with the local Control Plane API (`/v1/*`, loopback `127.0.0.1` ephemeral/configured port + random per-session Bearer token, strict `Origin` check, no token in URL/logs).
2. **Unprivileged Control Plane (`nexus-core`, `nexus-api`, `nexus-config`, `nexus-storage`, `nexus-health`)**:
   - Owns configuration schema validation, revisions/snapshots (SQLite, single writer, bounded queue), Flowseal read-only static import, supervisor state machine, operation tracking, and non-privileged diagnostics.
   - Never spawns privileged drivers or runs arbitrary commands.
3. **Minimal Privileged Broker (`nexus-platform` Windows broker)**:
   - Accepts **only** allowlisted typed RPC requests over a Windows Named Pipe (`\\.\pipe\nexus-core-broker-v1`) protected by a Windows DACL restricting access to `SYSTEM` / `Administrators` and the authorized interactive user SID.
   - Verifies SHA256 manifest of `winws2.exe`, `WinDivert.dll`, `WinDivert64.sys`, `cygwin1.dll`, and referenced Lua files before launch.
   - Spawns `winws2.exe` directly via `CreateProcessW` (no `cmd.exe`, no shell interpolation), attaches it to a Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (guarantees zero orphan processes on broker crash), monitors stdout for `"windivert initialized"`, and enforces bounded stop timeouts.
   - Never executes BAT, CMD, or PowerShell scripts.

## 2. Incremental Cargo Workspace Plan

Per `crates/README.md`, crates are introduced **only when their contracts and tests are implemented** (no empty placeholder crates):

| Phase / Task | Crates Introduced | Dependency Direction |
|---|---|---|
| `F01-01` | `crates/nexus-types`, `crates/nexus-config` | `nexus-config` → `nexus-types` |
| `F01-02` | `crates/nexus-backend`, `crates/nexus-core` | `nexus-core` → `nexus-backend`, `nexus-config`, `nexus-types` |
| `F01-03` | `crates/nexus-zapret` (read-only Flowseal importer + IR) | `nexus-zapret` → `nexus-backend`, `nexus-types` |
| `F01-04` | `crates/nexus-platform` (Windows broker/IPC/Job Object) + `nexus-zapret` adapter | `nexus-zapret` → `nexus-platform`, `nexus-backend`, `nexus-types` |
| `F17-01` | `crates/nexus-api`, `crates/nexus-cli` | `nexus-api` → `nexus-core`, `nexus-types`; `nexus-cli` → `nexus-types` |
| `F12-01` | `crates/nexus-storage` (SQLite revisions/snapshots) | `nexus-storage` → `nexus-config`, `nexus-types` |
| `F09-01` | `crates/nexus-health` (read-only Doctor) | `nexus-health` → `nexus-backend`, `nexus-platform`, `nexus-types` |
| `M0.2+` | `nexus-adaptive`, `nexus-policy`, `nexus-dns`, `nexus-mihomo`, `nexus-plugin`, `nexus-lab` | Always directed toward `nexus-types` / traits, never toward `apps/desktop` |

## 3. Rust Engineering & Security Invariants

- Rust stable, single root `Cargo.toml` workspace with committed `Cargo.lock`.
- Workspace lints: `unsafe_code = "forbid"` by default; isolated `#[allow(unsafe_code)]` permitted **only** inside dedicated Win32 FFI modules in `crates/nexus-platform` with safety comments and unit tests.
- Zero `.unwrap()` / `.expect()` on external input, IPC, config, or file IO; structured `thiserror` error types mapped cleanly to API error codes (`VALIDATION`, `UNAUTHORIZED`, `CONFLICT`, `UNSUPPORTED`, `BACKEND_UNAVAILABLE`, `TIMEOUT`, `CANCELLED`, `INTERNAL`).
- Bounded channels/queues, explicit timeouts, cancellation tokens, and redaction of secrets in `Debug`/`Display`/tracing logs.
- Verification gate on every Rust task: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
