# Compatibility & upstream verification

## Reference sources (checked 04.12.2026)
- Flowseal releases: https://github.com/Flowseal/zapret-discord-youtube/releases — public release list.
- Flowseal 2.0.0 changelog mirror: https://sourceforge.net/projects/flowseal.mirror/files/2.0.0/ — reports migration to Zapret2. Use only as evidence, not binary source. Direct tagged tree could not be opened in this session.
- Discussion: https://github.com/Flowseal/zapret-discord-youtube/discussions/19344
- Zapret2: https://github.com/bol-van/zapret2 — authoritative engine code/docs.
- Windows bundle: https://github.com/bol-van/zapret-win-bundle
- WinDivert: https://github.com/basil00/WinDivert
- Mihomo: https://github.com/MetaCubeX/mihomo ; API docs https://github.com/MetaCubeX/Meta-Docs/blob/main/docs/api/index.en.md ; license https://github.com/MetaCubeX/mihomo/blob/main/LICENSE
- Material 3 Expressive design reference: https://m3.material.io/

## F00 gate
Resolve exact 2.0.0 release commit, inspect its tree and archive manifest without running contents. Identify engine commit/version and every Lua/data/driver/runtime file. Compare upstream vs bundled files by hash and source; record provenance even if modified. Verify license texts at exact revision, not merely GitHub badge. Pin trusted sources; no latest-only or third-party repack. Record what can be built from source, source offers and redistribution obligations. Unknown version/ownership = not verified, not shipped.

## Flowseal importer
Read-only import a user-selected folder or known archive. Parse only supported syntax of pinned release; handle spaces/quoting, relative paths, encoding, variable expansion only for explicitly supported literal constructs. Reject unsupported dynamic shell syntax; never invoke BAT/CMD to extract arguments. Keep source hashes, normalized IR and diagnostic line references. Validate paths within approved roots, binary manifests and capability. Compare fixtures to upstream intent; don't alter upstream silently. Preserve original folder. Separate import report from activation.

## Capability matrix (initial planning, not tested)
| Feature | Windows 0.1 | Linux/OpenWrt later | Android research |
|---|---|---|---|
| Zapret2 | winws2 process candidate | nfqws2 candidate | no assumed native parity |
| Mihomo | optional later | optional later | depends on platform |
| Per-app rules | investigate reliable attribution | investigate | VpnService app constraints |
| Hot reload | determine per backend | determine | determine |
| Privilege | Windows broker/ACL | platform-specific | VpnService permission, no root assumption |
| UI | Tauri desktop | desktop/CLI or headless | separate client feasibility |

Hybrid is not two global interceptors launched together. Verify resource ownership and route semantics with isolated VM, and mark combinations unsupported until validated. No anti-cheat evasion, hidden driver or security bypass. Test games only normally and under user-authorized conditions. No MITM TLS, certificate insertion, or unrelated network inspection.

## License policy
Own code GPL-3.0 selected; GPL-3.0-only working interpretation pending exact SPDX confirmation. Expected upstream labels Flowseal/Zapret2 MIT, Mihomo GPL-3.0, WinDivert dual LGPL-3.0/GPL-2.0 — verify actual distributed artifacts and all runtime dependencies, including Cygwin/Lua. Separate-process architecture is an engineering boundary, not automatic license compliance. Preserve notices and applicable source distribution/relinking obligations. No bundled upstream material until audit is recorded. Do not relicense third-party code as exclusively Nexus GPL.
