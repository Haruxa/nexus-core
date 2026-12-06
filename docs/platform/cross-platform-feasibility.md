# Cross-Platform Feasibility Matrix (`F19-01`, `F19-02`)

Status: Planning & architecture feasibility documented (2026-12-04). **No Linux, OpenWrt, or Android runtime tests have been executed on this Windows host.**

## 1. Platform Support Matrix (Honest Capabilities)

| Platform | Primary Data Plane | Privilege Model | Per-App Attribution | Live Reload | Current Verification State |
|---|---|---|---|---|---|
| **Windows x64** (Primary) | `winws2.exe` (`WinDivert` `NETWORK` layer) + optional `mihomo` | Elevated Windows Named Pipe Broker + Job Object (`KILL_ON_JOB_CLOSE`); unprivileged GUI/API | **UNSUPPORTED** on `winws2` (`NETWORK` layer has no PID) | `RestartRequired` | Code & 69 unit/UI tests green; privileged VM gate (`VM-01..VM-07`) pending |
| **Linux x64/arm64** (`F19-01`) | `nfqws2` (`NFQUEUE` + `nftables`/`iptables`) | Dedicated systemd service with `CAP_NET_ADMIN` + `CAP_NET_RAW`; unprivileged API/CLI | Investigate `cgroupv2` / `uid` / `nftables` socket match (not assumed) | `SIGHUP` reloads hostlists only (still risk of exit on malformed list) | **NOT TESTED** — requires Linux CI/VM runner |
| **OpenWrt** (`F19-01`) | `nfqws2` (router-level, `zapret2-openwrt-embedded`) | Root router daemon; headless CLI / local API only (no Tauri GUI) | **UNSUPPORTED** (router sees LAN IP/MAC, not host process) | `RestartRequired` / init script | **NOT TESTED** — requires OpenWrt target/QEMU |
| **Android** (`F19-02`) | Separate client via `VpnService` (no root, no `WinDivert`/`NFQUEUE`) | OS `VpnService` user consent dialog (single active VPN slot per device) | Supported by `VpnService.Builder.addAllowedApplication` / `addDisallowedApplication` | App-managed session restart | **RESEARCH ONLY** — no parity claim with desktop `winws2` |

## 2. Portability Invariants Already Satisfied in Rust Workspace
- `crates/nexus-types`, `crates/nexus-config`, `crates/nexus-backend`, `crates/nexus-core`, `crates/nexus-storage`, `crates/nexus-health`, `crates/nexus-adaptive`, `crates/nexus-policy`, `crates/nexus-dns`, `crates/nexus-plugin`, `crates/nexus-lab`, `crates/nexus-api`, `crates/nexus-cli`, and `apps/radar-server` contain **zero platform-specific Win32 calls**.
- All Win32 FFI (`TokenElevation`, `WinJobObject`) is isolated behind `#[cfg(windows)]` inside `crates/nexus-platform`.
- `crates/nexus-platform/src/targets.rs` defines compile-time target detection (`current_target_platform()`) and strict, honest `PlatformCapabilityProfile` descriptors for `WindowsX64`, `LinuxX86_64`, `OpenWrtLinux`, and `AndroidVpnService` (unit-tested to reject false parity claims).
- `.github/workflows/ci.yml` includes the `rust-linux` (`ubuntu-latest`) CI job to compile and test the entire Rust workspace on Linux automatically.

## 3. Gates Required Before Claiming Non-Windows Support
1. **Linux/OpenWrt (`F19-01`)**: Real `cargo test --workspace` on Linux runner, `nfqws2` adapter + systemd/nftables ownership tests in isolated Linux VM, package verification.
2. **Android (`F19-02`)**: Isolated Android `VpnService` prototype verifying battery, MTU, IPv6, and VPN-slot coexistence limitations without claiming desktop parity.
