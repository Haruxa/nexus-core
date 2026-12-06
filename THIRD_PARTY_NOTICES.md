# Third-Party Notices — Nexus Core

Nexus Core own source code is licensed under **GPL-3.0-only** (see [LICENSE](LICENSE)).
No third-party binaries or drivers are bundled in this source repository. When staging or distributing verified upstream components, the following notices and obligations apply (audited in `third_party/source-manifest.md`):

1. **Flowseal / zapret-discord-youtube** (`tag 2.0.0`, commit `7c8937de28e0cf6534e565f2ee3820450018e7f0`)
   - License: `MIT` (`LICENSE.txt`)
   - Copyright: `Copyright (c) 2016-2026 bol-van`, `Copyright (c) 2024-2026 Flowseal`
2. **bol-van/zapret2** (`v1.0.7` @ `038c97e5819df10f8e8c22a2f1fffe57f2f7379b` / `v1.0.8` @ `93fbe9af8110107f44b70dba1ee956a0902f65b6`)
   - License: `MIT` (`docs/LICENSE.txt`)
   - Copyright: `Copyright (c) 2016-2026 bol-van`
3. **WinDivert** (`v2.2.2` @ `1789526ecfb9ff5397c94f9f54c1a3dc2fb60440`)
   - License: Dual `LGPL-3.0-or-later OR GPL-2.0-only` (`LICENSE`)
   - Note: `WinDivert.dll` distributed by `zapret2` CI has PE ASLR flag set via `peflags --dynamicbase=true`. Any redistribution must preserve LGPL-3.0 notices and source availability.
4. **OpenResty LuaJIT2** (`v2.1-20250826`, commit `dcc9c9ee67e1a5d3d636bd7745e95ddb4a1c70bc`, statically linked into upstream `winws2.exe`)
   - License: `MIT` (`COPYRIGHT`: `Copyright (C) 2005-2025 Mike Pall`, `2017-2018 Yichun Zhang`, `2017-2018 OpenResty Inc.`)
5. **Cygwin runtime (`cygwin1.dll`, version `3.4.10`)**
   - License: `LGPL-3.0-or-later WITH Cygwin-exception` (`Copyright © Cygwin Authors 1996-2023`, `Red Hat`)
   - Status: **NOT REDISTRIBUTED** in Nexus Core release packages; users download pinned upstream Flowseal/Zapret2 archives on demand with SHA256 verification.
6. **MetaCubeX/mihomo** (`v1.19.34` @ `0455d0d28c4526937380505153e65a843d8612e8`, optional backend)
   - License: `GPL-3.0-only` (`LICENSE`)
7. **Rust & JavaScript dependencies**
   - Pinned in `Cargo.lock` and `apps/desktop/package-lock.json`; audited via `deny.toml` and CI.
