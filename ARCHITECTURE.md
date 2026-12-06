# Архитектура Nexus Core

## Цель и границы
Nexus — независимый control plane + проверенные data plane backends. Flowseal 2.0.0 — baseline совместимости пресетов, не название собственного сетевого движка. Upstream Zapret2 включает C-пакетный движок winws2 на Windows / nfqws2 на Linux и Lua; не переписывать его в первом релизе. Никакой обязательной облачной инфраструктуры. Пользователь может выбрать Direct или остановить Nexus.

## Слои
```mermaid
flowchart TD
 GUI[Desktop UI: Tauri + Svelte] --> API[Local API / CLI]
 CLI[CLI] --> API
 API --> CP[Unprivileged control plane]
 CP --> CFG[Config + policy + capability registry]
 CP --> OBS[Health / scheduler / storage]
 CP --> SUP[Privileged broker / supervisor]
 SUP --> Z[Zapret2 adapter]
 SUP --> M[Mihomo adapter]
 SUP --> D[Direct / OS adapter]
 OBS --> CP
```
GUI не повышает привилегии. Control plane управляет конфигурацией, заданиями, состоянием, памятью. Минимальный привилегированный брокер реализует allowlisted действия; защищённый IPC, ACL, никакого произвольного исполнения команд. Data plane владеет сетевой обработкой. На первом этапе отдельные процессы, а не ABI/FFI. Один владелец каждого ресурса и явное согласование маршрутов; при неопределённости отказ от активации, а не конфликт перехватчиков. Direct означает отсутствие обработки Nexus для соответствующего поддерживаемого маршрута, а не обещание обойти все системные фильтры.

## Планируемые модули (не существующие crates)
| Путь | Ответственность |
|---|---|
| crates/nexus-types | Версии схем, ошибки, идентификаторы, состояния, capability |
| crates/nexus-config | YAML, строгая валидация, migration, immutable snapshot |
| crates/nexus-core | Supervisor, state machine, cancellation, config transactions |
| crates/nexus-policy | Компиляция правил, explain, deterministic precedence |
| crates/nexus-backend | Trait и реестр адаптеров, version/capability negotiation |
| crates/nexus-zapret | Поддержка закреплённой версии Flowseal/Zapret2 |
| crates/nexus-mihomo | Опциональный subprocess и его документированный API |
| crates/nexus-platform | Windows/Linux/etc capabilities, broker, IPC |
| crates/nexus-health | Диагностика и агрегирование наблюдений |
| crates/nexus-adaptive | Статистика, стабильность, контролируемые эксперименты |
| crates/nexus-storage | SQLite, миграции, локальная память, snapshots |
| crates/nexus-dns | Resolver abstraction, DNS policy/cache |
| crates/nexus-api / nexus-cli | Управление без GUI, DTO и события |
| crates/nexus-plugin / nexus-lab | Изолированные расширения, стенды тестирования |
| apps/desktop | Tauri + Svelte, только клиент API |
| apps/radar-server | Необязательная открытая серверная часть, поздний этап |

Зависимости направлены к types/traits, не к GUI. Tokio обслуживает control plane, IO и таймеры; пакетный hot path не переводится автоматически на Tokio. SQLite вне hot path, один контролируемый writer, bounded queue, транзакционные миграции.

## Общие контракты
Backend: идентификация версии, возможности, validate, prepare, start, health, stop, reconcile, optional reload. Возвращать точный уровень поддержки и ошибки. Не подразумевать наличие live reload или per-flow control. Capability registry: platform, match_fields, routing modes, reload scope, stats availability, privilege requirements. Unknown не трактуется как success.
State: Stopped → Starting → Running/Degraded → Stopping → Stopped; Faulted при необратимой ошибке. Running означает backend жив и проверен, а не все сайты доступны. Сервис: Unknown/Checking/Healthy/Degraded/Unavailable. Операции имеют operation_id, timeout, cancellation, reason и audit event.
Config lifecycle: parse → validate schema → resolve resources → verify capabilities → plan diff → stage → apply → verify → commit generation; при ошибке rollback и отчёт, при невозможности отката Faulted с безопасным завершением. Один writer; expected_revision для исключения гонок; статус показывает активную, а не желаемую конфигурацию.

## Утверждённые компоненты — реестр требований
| ID | Функция | Обязательный результат и границы |
|---|---|---|
| F01 | Rust Core + Flowseal | Реальное управление жизненным циклом проверенного backend, импорт проверенных пресетов; ошибки не скрываются. |
| F02 | Smart Adaptive Engine | Статистический выбор из разрешённых профилей по наблюдаемой доступности, confidence, hysteresis, cooldown, лимит экспериментов; при недостатке данных сохранить стабильное решение; не модифицировать активные соединения без поддержки. |
| F03 | Network Memory | Локальный псевдоним сети, backend/config revision, профиль, агрегированные измерения, TTL; сброс/удаление; неизвестная сеть — без ложных выводов. |
| F04 | Hybrid + Mihomo | Опциональные адаптеры и владение ресурсами; отдельная проверка совместимости совместного режима; без общего data plane обещать только поддерживаемые комбинации. |
| F05 | Rule Engine | Упорядоченные правила, домен/IP/протокол/приложение/интерфейс при capability; first-match, fallback, explain; неизвестные поля не замалчивать. |
| F06 | FastPath | Кеш только доказанно безопасных результатов классификации с ограниченным размером, TTL и инвалидацией поколения конфигурации; оптимизация после baseline. |
| F07 | Unified DNS | Обычный DNS/DoH/DoT, политика выбора, TTL, IPv4/IPv6, отмена и ограничение кеша; не менять системный DNS без разрешения. |
| F08 | Hot Reload | Атомарное применение там, где backend поддерживает; иначе staged restart с видимым предупреждением и rollback. |
| F09 | Doctor | Read-only диагностика служб, версий, прав, DNS, конфликтов, доступности; коррекция только по явному подтверждению. |
| F10 | Gaming Guard | Профили исключений и безопасное поведение при неопределённом сопоставлении; измерения RTT/loss без вмешательства в античит. |
| F11 | Shadow Engine | Ограниченные эксперименты на изолированных тестовых соединениях; отсутствие воздействия на реальные активные сессии не обещать без доказанной изоляции. |
| F12 | Time Machine | Снимки конфигов и manifest ресурсов, revision, проверка целостности, restore/rollback, ограничение диска; секреты отдельно. |
| F13 | Strategy Studio | Импорт, просмотр, редактор и проверка доверенных форматов Lua; не запускать произвольный код в привилегированном контексте. |
| F14 | Packet Lab | Replay синтетических/санитизированных тестовых данных в лаборатории, воспроизводимые метрики, offline по умолчанию. |
| F15 | Radar | Добровольная агрегированная статистика по coarse cohorts; нет контента/истории посещений/идентификаторов устройства; прозрачная схема/retention. |
| F16 | Plugin Runtime | Lua/WASM, capability allowlist, quotas, timeout, sandbox; сторонний код только после изоляции. |
| F17 | Nexus API | Версионированные локальные API/CLI, операции, события, авторизация и backpressure. |
| F18 | Security | Least privilege, signed updates, dependency audit, provenance, privacy, безопасный uninstall/recovery; с первого коммита. |
| F19 | Cross-platform | Windows first, затем Linux/OpenWrt, исследование Android VpnService; честная матрица поддержки, не обещать одинаковый backend. |

## Режимы
Classic — фиксированный импортированный профиль; Smart — адаптация с отказом от экспериментов при нестабильности; Hybrid — только доказанно совместимые движки; Expert — ручное управление с валидацией. Переходы через config transaction. Smart не LLM: сначала детерминированные эвристики и статистика, ML/bandit лишь после доказанной пользы и тестов. Не требуется сервер.

## Хранилище
Логические таблицы: schema_migrations, config_revisions, backend_manifests, network_profiles, aggregate_health, decisions, operations, consent, snapshots. Хранить только необходимое, не сохранять raw packet payload, полные URL, DNS history или credentials. Миграции в транзакции, лимиты хранения, отдельные секреты в OS credential store. Долгоживущие идентификаторы сетей не отправляются на сервер.
