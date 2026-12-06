# F00-02 — Upstream Capabilities & Flowseal 2.0.0 Import Risk Report

Audit date: 2026-12-04  
Method: Read-only static inspection of pinned upstream sources (`Flowseal/zapret-discord-youtube` tag `2.0.0` @ `7c8937de`, `bol-van/zapret2` tag `v1.0.7` @ `038c97e5`). **No BAT, PS1, Lua, or EXE files were executed.**

---

## 1. Flowseal 2.0.0 Real Configuration & Script Formats

### 1.1 Strategy Batch Files (`general*.bat`, 24 files)
Static inspection of `general.bat`, `general (FAKE TLS AUTO).bat`, and `service.bat` confirms a uniform structure:
- Encoding: UTF-8 (`chcp 65001 > nul`).
- Preamble calls `service.bat` (`status_zapret`, `check_updates`, `load_game_filter`, `load_youtube_ws`, `load_user_lists`) — **never executed by Nexus Core**.
- Directory variables:
  - `BIN=%~dp0bin\`
  - `LISTS=%~dp0lists\`
  - `LUA=%~dp0lua\`
  - Working directory changed to `%BIN%` (`cd /d %BIN%`).
- Launch line: `start "zapret: %~n0" /min "%BIN%winws2.exe" <args>` using CMD caret (`^`) line continuations with blank lines between option groups.
- **Exactly 4 dynamic template variables** injected from `service.bat` settings:
  1. `%GameFilterTCP%` — `12` (disabled placeholder) or validated port range (default `1024-65535`).
  2. `%GameFilterUDP%` — `12` (disabled placeholder) or validated port range (default `1024-65535`).
  3. `%YoutubeWSOptions%` — empty (`disabled`) or `--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"..\lua\wssize-compensate.lua" --lua-init=@"..\lua\wssize-retry.lua"` (plus `--blob=gz:0x00000000` in `ws-fake` mode).
  4. `%YoutubeWSProfile%` — empty (`disabled`) or `--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x --lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello <mode_actions> --new` (`ws-fake`, `ws-disorder` [default], `ws-disorder2`).
- **User list files**: `general*.bat` unconditionally references `lists/ipset-exclude-user.txt`, `lists/list-exclude-user.txt`, and `lists/list-general-user.txt`, which are absent from the git tree and created with placeholder entries (`203.0.113.113/32`, `domain.example.abc`) by `service.bat :load_user_lists`. Nexus Core's importer must handle missing optional `-user.txt` files cleanly (either omit or synthesize empty/placeholder files inside Nexus-managed staging without mutating the user's source folder).

### 1.2 Zapret2 CLI Syntax Used by Flowseal 2.0.0
- **WinDivert filters**: `--wf-tcp-out=...`, `--wf-udp-out=...`, `--wf-tcp-empty=1`
- **Global options**: `--ipcache-hostname=1`, `--blob=<name>:<hex>`
- **Lua initialization**: `--lua-init=@"<path>"` (`blobs.lua`, `zapret-lib.lua`, `zapret-antidpi.lua`, and conditionally `wssize-compensate.lua`, `wssize-retry.lua`)
- **Profile templates**: `--template=<id>`, `--import=<id>`, `--new`, `--name="<label>"`
- **Matching & scope**: `--filter-tcp=...`, `--filter-udp=...`, `--filter-l7=...`, `--hostlist=...`, `--hostlist-exclude=...`, `--hostlist-domains=...`, `--ipset=...`, `--ipset-exclude=...`, `--out-range=...`, `--in-range=...`, `--payload=...`
- **Desync pipeline**: `--lua-desync=<fn>[:k=v...]`

### 1.3 Flowseal Custom Lua Scripts (`lua/*.lua`)
- `lua/blobs.lua`: Loads 27 named `.bin` files via `io.open(folder .. file, "rb")` searching `""`, `"bin/"`, `$EXEDIR/`, `$EXEDIR/bin/`. **Operational requirement**: `winws2.exe` working directory or `EXEDIR` must point to the verified `bin/` directory (or Nexus Core can pass explicit `--blob=<name>:@<abs_path>` in future IR compilation).
- `lua/wssize-compensate.lua` & `lua/wssize-retry.lua`: Packet-level TCP window scaling compensation and bounded TCP RST retry (`reset_limit=8`, `reset_period=10s`, `destination_limit=256`) for `googlevideo.com`. Requires `--wf-tcp-empty=1` and `--ipcache-hostname=1`.
- `lua/quic-upgrade.lua`: Auxiliary QUIC helper.
- **Security note**: `blobs.lua` uses `io.open` and `os.getenv("EXEDIR")`. All Flowseal/Zapret2 Lua scripts run inside `winws2.exe`'s embedded LuaJIT2 VM.

---

## 2. Zapret2 (`winws2.exe`) Real Capabilities (`v1.0.7` `nfq2/nfqws.c`)

| Capability | Actual Support in `winws2.exe` | Evidence (`nfq2/nfqws.c` `v1.0.7`) | Nexus Core Contract Implication |
|---|---|---|---|
| **Config / Strategy Hot Reload** | **UNSUPPORTED** | CLI args, WinDivert filters (`--wf-*`), desync profiles, and `--lua-init` are parsed once at process startup. | Changing profile, strategy, WinDivert filter, or Lua script **always** classifies as `RestartRequired` (staged restart + rollback). Never claim atomic live reload. |
| **Hostlist / IPSet Live Reload** | **LIMITED / UNSAFE ON WINDOWS** | `SIGHUP` sets `bReload = true` (`L59–85`), checked only *after* `windivert_recv()` returns a packet (`L965`). On parse/IO error, `ReloadCheck()` calls `exit(200)` (fatal termination!). Native Win32 cannot send POSIX `SIGHUP` cleanly without Cygwin `kill`. | Treat reload as `RestartRequired` in 0.1. Do not rely on `SIGHUP` on Windows until safe signal delivery and failure isolation are proven. |
| **Structured Stats / Telemetry** | **UNSUPPORTED** | No IPC, HTTP, or JSON metrics endpoint. `SIGUSR1` / `SIGUSR2` (`L88–113`) are explicitly documented `// this is debug-only signal. no async safety` and dump text to stdout. | `capabilities.stats = false`. Health/status must come from process liveness + stdout readiness + independent `nexus-health` probes, never fabricated packet counters. |
| **Startup Readiness Signal** | **SUPPORTED (stdout)** | `win_main()` prints `"windivert initialized. capture is started.\n"` (`L913`) after `windivert_init()`, then calls `win_sandbox()` (`L915`) and `lua_init()` (`L923`). | Broker/adapter can monitor stdout + process exit code to distinguish `Starting` → `Running` vs `Faulted` (e.g., Win32 error code returned on `windivert_init` failure or `ERROR_INVALID_PARAMETER` on `lua_init` failure). |
| **Per-App / Per-Process Rules** | **UNSUPPORTED** | `win_main()` operates on `WINDIVERT_LAYER_NETWORK` (`wa[n].Network.IfIdx/SubIfIdx`, `L988`), which has no PID attribution. | `capabilities.match_fields` must **exclude** `app` / `pid` for `zapret2`. Any rule using `app` targeting `zapret2` must fail validation with `UNSUPPORTED`. |
| **Privileges & Sandboxing** | **ELEVATED START → SELF-SANDBOX** | Opening `WinDivert64.sys` requires Administrator / `SeLoadDriverPrivilege`. `winws2.exe` calls `win_sandbox()` (`L915`) *before* `lua_init()` (`L923`) so Lua runs without high privileges. | Nexus GUI and control plane stay unprivileged; only the minimal privileged Windows broker launches verified `winws2.exe` with allowlisted args and absolute paths. |
| **Graceful Shutdown** | **PARTIAL (Cygwin signals)** | `SIGINT` / `SIGTERM` set `bQuit = true` and call `lua_req_quit()` (`L114–130`), causing `windivert_recv` to return `EINTR` (`L955`) and clean up WinDivert. | Broker must manage child via Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) to guarantee **zero orphan `winws2.exe` processes** if broker crashes, plus bounded graceful stop timeout before forced termination. |
| **Multiple Concurrent Interceptors** | **CONFLICT RISK** | `WinDivert` driver filters packets globally at the `NETWORK` layer with `--wf-priority`. Two overlapping WinDivert instances or WinDivert + TUN/WFP proxy without explicit disjoint ownership can cause loops or packet drops. | Enforce single resource owner per route/port set in `F04` Hybrid design; reject overlapping activation. |

---

## 3. Flowseal Static Importer Risks & Mitigations (for `F01-03`)

1. **Command / Shell Injection (`CRITICAL`)**:
   - *Risk*: Malicious `.bat` files could contain `&`, `&&`, `||`, `|`, `>`, `<`, `` ` ``, `$(...)`, `cmd /c`, `powershell`, `for /f`, or arbitrary executables instead of `winws2.exe`.
   - *Mitigation*: Strictly parse **only** allowlisted literal constructs (`set "VAR=..."`, `cd /d`, `start ... "%BIN%winws2.exe" <args>` with `^` continuations). Reject any shell metacharacters, redirections, command chaining, `for`/`if` execution, or unknown variables with a structured line-referenced validation error. **Never** invoke `cmd.exe` or PowerShell.
2. **Path Traversal & Reparse Points (`HIGH`)**:
   - *Risk*: Flowseal's own `YoutubeWSOptions` uses `..\lua\wssize-compensate.lua` relative to `bin\`. Malicious imports could use `..\..\Windows\...`, UNC paths (`\\server\share`), drive-absolute paths (`C:\...`), or symlinks/junctions escaping the imported folder.
   - *Mitigation*: Resolve all paths relative to the canonicalized imported root (resolving `bin\..\lua\...` to `<root>\lua\...`), reject any path that escapes `<root>`, reject UNC/device paths and symlinks/reparse points pointing outside `<root>`.
3. **Untrusted Lua / Binary Substitution (`HIGH`)**:
   - *Risk*: An imported folder could replace `winws2.exe`, `WinDivert.dll`, or `lua/*.lua` with tampered files.
   - *Mitigation*: Separate **import** (read-only parsing into normalized IR + SHA256 inventory) from **activation**. Activation requires every referenced binary and trusted Lua script to match a verified manifest (or explicit user-acknowledged trust policy for custom user-edited lists).
4. **Input Exhaustion / Malformed Encoding (`MEDIUM`)**:
   - *Risk*: Huge `.bat` files, deeply nested continuations, invalid UTF-8/CP1251 bytes, or thousands of profiles.
   - *Mitigation*: Enforce strict byte size limits (e.g., 256 KiB per `.bat`, bounded token/profile counts), explicit UTF-8 / BOM handling, and unit/fuzz tests with malicious fixtures in `F01-03`.
5. **Version Drift (`v1.0.7` vs `v1.0.8`)**:
   - Flowseal `2.0.0` ships `zapret2 v1.0.7` Lua libraries (`zapret-lib.lua`, `zapret-antidpi.lua`), whereas upstream `zapret2` is at `v1.0.8`. The importer and backend adapter must record the exact manifest version and never silently mix `v1.0.7` Lua libraries with a different `winws2.exe` version without compatibility verification.
