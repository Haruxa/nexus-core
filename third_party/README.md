# Third-party source manifest
No third-party binaries or source archives included. Before vendoring or distribution create one row per actual file/component: name, upstream URL, tag, commit, source path, artifact SHA256, license SPDX and exact license path, modifications, distribution obligations, signature verification status, reviewer/date. Mark unknowns explicitly. Retain original notices; review GPL compatibility and source availability.

| Component | Source | Verified license (at pinned revision) | Pin status |
|---|---|---|---|
| Flowseal 2.0.0 | https://github.com/Flowseal/zapret-discord-youtube | MIT (`LICENSE.txt`) | Pinned: tag `2.0.0`, commit `7c8937de28e0cf6534e565f2ee3820450018e7f0`, archive SHA256 recorded |
| Zapret2 | https://github.com/bol-van/zapret2 | MIT (`docs/LICENSE.txt`) | Pinned: `v1.0.7` (`038c97e5`, Flowseal 2.0.0 baseline) & `v1.0.8` (`93fbe9af`, latest), `sha256sum.txt` recorded |
| Windows bundle | https://github.com/bol-van/zapret-win-bundle | Mixed (no root LICENSE) | Audited at `caf11b2d799325453e7eb9faa7217f771a268bfb`; prefer tagged `zapret2` releases |
| WinDivert | https://github.com/basil00/WinDivert | LGPL-3.0-or-later OR GPL-2.0-only (`LICENSE`) | Pinned: `v2.2.2` (`1789526e`); `WinDivert.dll` ASLR-patched by `zapret2` CI; zip SHA256 & Authenticode `PENDING_VERIFY` |
| Mihomo | https://github.com/MetaCubeX/mihomo | GPL-3.0-only (`LICENSE`) | Pinned: `v1.19.34` (`0455d0d2`), Windows amd64 archive SHA256 recorded |
| LuaJIT2 / Cygwin runtime | OpenResty LuaJIT2 `v2.1-20250826` (static in `winws2.exe`) / Cygwin `cygwin1.dll` | MIT (expected) / LGPL-3.0-or-later WITH Cygwin-exception | `cygwin1.dll` SHA256 recorded, exact Cygwin version/source `BLOCKED FOR REDISTRIBUTION` |
| Rust/JS/Go dependencies | lockfiles after bootstrap | verify individually | TODO (F01-01 / F18-01) |

See [source-manifest.md](source-manifest.md) for the full F00-01 file-level inventory, hashes, provenance, and redistribution blockers.

Do not infer binary integrity from a hash computed after downloading from an untrusted source. Prefer independently authenticated checksums/signatures or reproducible trusted builds. Unknown provenance blocks redistribution. See COMPATIBILITY.md and SECURITY.md.
