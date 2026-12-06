# Roadmap
Все 19 функций утверждены; milestones не календарные обещания. Следующий этап начинается после критериев предыдущего, независимые задачи могут идти параллельно после фиксации контрактов.

| Milestone | Объём | Gate |
|---|---|---|
| M0 Research | F00, лицензии, pin upstream, capability, ADR, VM/test plan | точные commit/tag и provenance, без неподтверждённых бинарников |
| 0.1 Foundation | F01/F17/F18, базовые F08/F12/F09, GUI shell | clean workspace, real lifecycle в согласованной Windows VM, импорт/валидация, stop/recovery, CLI/API, тесты |
| 0.2 Adaptive | F02/F03/F09/F11 | deterministic simulation, ограниченные эксперименты, no oscillation, health evidence |
| 0.3 Routing | F05/F07/F10/F08 | explain, DNS tests, capability checks, rollback, игра/конфликты проверены только в разрешённой среде |
| 0.4 Hybrid | F04 | независимые режимы, конфликт detection, совместный режим только по доказанным сценариям |
| 0.5 Performance | F06/F12/F18 | сравнение с baseline, fault injection, leak/soak, signed packaging plan |
| 0.6 Ecosystem | F13/F16/F17, завершение GUI | sandbox tests, API docs/SDK, visual regression, release-grade accessibility |
| 0.7 Community | F14/F15 | offline replay, privacy review, consent, open-source server |
| 1.0 Stable | все Windows capabilities, документация | reproducible build where possible, SBOM, rollback/install/uninstall, real Windows tests, known issues |
| Post-1.0 | F19 Linux, OpenWrt, Android feasibility | отдельные platform gates, no untested claims |

F18 действует на всех стадиях. F19 закладывается в абстракции с M0, не требует раннего портирования. GUI shell может делаться после схем API параллельно с backend, но демо не считать готовым ядром. В каждом release notes — ограничения и фактические тесты.
