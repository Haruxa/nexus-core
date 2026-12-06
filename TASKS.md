# Backlog разработки Nexus Core
Все задачи TODO. `STATUS.md` — единственный реестр прогресса. Результаты тестов прикладывать, не менять статус автоматически при генерации кода. Каждая задача включает unit/integration tests по scope и короткое описание изменений.

| ID | Depends | Задача | Критерий приёмки |
|---|---|---|---|
| F00-01 | — | Проверить Flowseal 2.0.0, Zapret2, Windows bundle, их лицензии, бинарники и версии | source manifest с commit, tag, hashes, license paths, неизвестные поля BLOCKED |
| F00-02 | F00-01 | Изучить upstream capability и риски импорта | отчёт по реальным форматам, reload, stats, privileges; не запускать scripts |
| F00-03 | F00-02 | Утвердить workspace/ADR и VM план | границы процессов, тестовое окружение, критерии безопасности |
| F01-01 | F00-03 | Cargo workspace, types, config schema | fmt/clippy/test на доступной платформе, schema errors, no fake backend |
| F01-02 | F01-01 | Supervisor/state machine и backend trait | timeout, duplicate start, concurrent stop, crash tests с mock |
| F01-03 | F01-01 | Read-only импорт Flowseal | fixtures из закреплённой версии, reject unknown, не выполнять BAT |
| F01-04 | F01-02/03 | Zapret adapter и Windows broker | explicit privileges, manifest verify, real VM start/stop, stdout/error, no orphan |
| F17-01 | F01-02 | CLI + локальный API v1 | auth, typed errors, status, start/stop operations, reconnect |
| F18-01 | F01-01 | CI/security baseline | pinned dependencies, SBOM/audit plan, secret scan, safe logging |
| F12-01 | F01-01 | SQLite revisions и snapshots | migration, restore after interrupted write, integrity |
| F08-01 | F12-01/F01-04 | Config transactions | diff/validate, invalid revision conflict, rollback/restart classification |
| F09-01 | F01-04/F17-01 | Read-only Doctor | distinguish permissions, missing binaries, conflicts, unknown health |
| UI-01 | F17-01 | Tauri/Svelte shell и токены | 3 tabs, эталонный layout, reduced motion, no privileged UI |
| UI-02 | UI-01/F09-01 | Подключение реального state/API | pending/fault/reconnect states, diagnostics, no dummy stats |
| F03-01 | F12-01 | Network memory | expiry, isolation between profiles, deletion, local only |
| F02-01 | F03-01/F09-01 | Deterministic adaptation simulator | cooldown, hysteresis, budget, unknown/no-data, no oscillation |
| F11-01 | F02-01 | Shadow isolation capability | test fixture isolation, bounded resources, abort; disable if unsupported |
| F02-02 | F11-01 | Smart controller integration | manual override, decision evidence, rollback, scoped changes |
| F05-01 | F01-01 | Rule compiler/explain | precedence, unknown matches, overlapping CIDR/domain tests, capability checks |
| F07-01 | F05-01 | Resolver module | TTL, negative cache, timeout, IPv6, privacy tests |
| F10-01 | F05-01/F09-01 | Gaming Guard | explicit opt-in profiling, protected exclusions, unsupported attribution shown |
| F04-01 | F17-01/F05-01 | Mihomo independent adapter | pinned version, API auth, stop, config errors, license evidence |
| F04-02 | F04-01 | Hybrid ownership/conflict design & VM tests | no double ownership, loops or unsafe activation; unsupported combos rejected |
| F06-01 | F05-01 | Baseline benchmarks and FastPath | cache equivalence/invalidation, bounded memory, before/after data |
| F12-02 | F08-01 | Update recovery/Time Machine | interrupted update, snapshot retention, restore, failure reporting |
| F13-01 | F01-03/F08-01 | Strategy Studio | validated import/edit/export, diff, no arbitrary code execution |
| F16-01 | F18-01 | Plugin runtime threat review and sandbox | resource/permission tests, fail closed, untrusted execution disabled until passing |
| F17-02 | F17-01 | API docs/SDK compatibility | contract tests, version negotiation, event resync |
| F14-01 | F06-01 | Packet Lab | offline synthetic replay, repeatable results, no production captures by default |
| F15-01 | F18-01/F09-01 | Radar schema/server opt-in | privacy review, sample minimum, retention, no persistent user identity, revoke |
| UI-03 | UI-02/F13-01/F17-02 | Вложенные advanced panels | approved compact hierarchy, screen/keyboard tests |
| REL-01 | Windows milestones | Packaging/uninstall, update verification, release tests | signatures, provenance/SBOM, third party notices, no residual owned settings |
| F19-01 | REL-01 | Linux/OpenWrt feasibility and portability | verified platform matrix, package/tests on target |
| F19-02 | F19-01 | Android feasibility | VpnService limits, prototype isolated, no parity claim |

## Первый рабочий результат 0.1
CLI и компактный GUI видят одинаковое состояние реального backend. Пользователь выбирает доверенный импортированный профиль, включает/выключает ядро, видит точные ошибки, проверяет диагностику; при ошибке сеть возвращается в известное состояние в пределах возможностей ОС. Smart/Hybrid в UI обозначены unavailable до их gates. Не считать заглушку выполнением этих функций.
