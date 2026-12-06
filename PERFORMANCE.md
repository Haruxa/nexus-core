# Производительность — бюджеты и методика

Утверждённые целевые ориентиры (не измерения): базовое ядро + обязательные backend processes, без GUI/Mihomo/Radar.
| Метрика | Цель | Условия |
|---|---|---|
| RAM | ≤40 MB | суммарный private working set обязательных процессов Windows; отдельно private bytes/peak |
| CPU idle | ≤0.5% | нормализованный CPU всей системы, среднее после warmup, фиксированный интервал |
| Startup | ≤1 s | request → ready/health; отдельно cold/warm, не включать время UAC ответа |
| Throughput overhead | ≤3% | сравнение с Flowseal 2.0.0 при идентичном backend/config и controlled link |

Если upstream сам превышает бюджет, честно показать baseline и накладные расходы Nexus отдельно; не скрывать процессы и не менять метрику задним числом. Не обещать выигрыш от Rust без профилирования.

## План эксперимента
Windows test VM/physical host: OS/build, CPU/RAM, power plan, NIC/driver, network/MTU, backend version/hash, config hash, tool versions, background workload. Три arms: direct baseline, Flowseal 2.0.0, Nexus Classic с тем же профилем. Для Smart/Hybrid отдельные arms. Локальный controlled TCP/UDP endpoint, synthetic fixtures; измерять внешние сервисы отдельно и не смешивать с reproducible benchmark. Warmup, не менее 10 повторов для startup/throughput, 60 s idle samples, report median/p95/range, raw CSV. Для reliability — продолжительный soak 1h/24h с измерением memory slope, handles/threads, reconnect and crashes. Не удалять outliers без объяснения.

Метрики: throughput, RTT p50/p95/p99, packet loss, CPU per process + system, working set/private bytes, startup, handle count, event queue drops, UI frame timings. UI hidden/tray — нет бесконечного animation loop. Сначала baseline, затем profile, потом одна оптимизация; cache invalidation и correctness tests до performance acceptance. Публиковать сценарии и сырые результаты без персональных данных.
