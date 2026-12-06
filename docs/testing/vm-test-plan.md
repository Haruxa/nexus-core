# Windows Isolated VM Test & Security Plan (F00-03)

Status: approved baseline for M0.1+ Windows verification  
References: `TESTING.md`, `SECURITY.md`, `PERFORMANCE.md`, `third_party/source-manifest.md`

## 1. Test Environment Specification

- **Target OS**: Clean Windows 10/11 x64 VM (Hyper-V / VMware / VirtualBox) with snapshot taken **before** any driver or broker test.
- **Security Posture (Non-Negotiable)**:
  - Secure Boot **ENABLED** (default OS state).
  - Windows Defender / Firewall **ENABLED** (no global disabling; document any explicit user-approved exclusions if WinDivert triggers AV heuristics).
  - Driver Signature Enforcement **ENABLED** (no `bcdedit /set testsigning on` on x64).
- **Accounts**:
  - Standard unprivileged user account (`nexus-user`) for running `nexus-cli`, `nexus-core`, and `apps/desktop`.
  - Elevated / Service context (`SYSTEM` or explicit UAC-approved admin session) **only** for `nexus-broker`.
- **Network**:
  - Isolated virtual switch / local controlled TCP & UDP echo/HTTP/TLS test endpoints for reproducible functional and benchmark tests (`PERFORMANCE.md`).
  - No real user traffic dumps, credentials, or production captures.

## 2. Pre-Flight Verification Gate (Before First Privileged Run in F01-04)

1. Stage pinned official `bol-van/zapret2` `v1.0.7` (or `v1.0.8`) and `Flowseal 2.0.0` archives inside the VM.
2. Verify archive SHA256 against `third_party/source-manifest.md`.
3. Verify individual file SHA256 (`winws2.exe`, `WinDivert.dll`, `WinDivert64.sys`, `cygwin1.dll`) against official `zapret2` `sha256sum.txt`.
4. Verify `WinDivert64.sys` Authenticode signature via `Get-AuthenticodeSignature`.
5. Confirm `winws2.exe` SHA256 match between Flowseal `2.0.0` and `zapret2 v1.0.7`; reject and block if mismatched.

## 3. Privileged VM Acceptance Suite

| Test ID | Scenario | Pass Criteria |
|---|---|---|
| `VM-01` | Manifest tamper rejection | Modifying 1 byte of `winws2.exe`, `WinDivert.dll`, or `lua/zapret-lib.lua` prevents launch with typed `VALIDATION` / trust error; driver not loaded. |
| `VM-02` | Unauthorized IPC client | Unprivileged process from another user SID connecting to broker Named Pipe receives `ACCESS_DENIED` / `UNAUTHORIZED`. |
| `VM-03` | Real start / readiness / stop | Starting verified Flowseal profile transitions `Stopped → Starting → Running` only after `"windivert initialized"` + process liveness check; `Stop` cleanly terminates `winws2.exe` and leaves zero orphan processes. |
| `VM-04` | Idempotent stop & duplicate start | Calling `Stop` twice succeeds idempotently without touching unrelated processes; concurrent `Start` returns `CONFLICT` or coalesces by operation ID. |
| `VM-05` | Broker crash orphan prevention | Force-killing `nexus-broker` immediately terminates child `winws2.exe` via Windows Job Object (`KILL_ON_JOB_CLOSE`). |
| `VM-06` | Backend crash detection | Force-killing `winws2.exe` transitions supervisor from `Running` to `Degraded`/`Faulted` with exit code evidence and audit event. |
| `VM-07` | Clean reboot & uninstall | After stop/uninstall, no Nexus-owned services remain and no foreign services/OS DNS/firewall rules are modified. |

## 4. Non-Privileged CI Suite (Runs on Developer Host & CI)

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace` (unit, property/malicious-input fixtures, mock backend supervisor/timeout/crash/cancel tests)
- UI (after `UI-01`): typecheck, unit tests, production build, visual checks at `360×520`, `410×580`, `520×700`, `100/125/150%` DPI, light/dark, `prefers-reduced-motion`.
