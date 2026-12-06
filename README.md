# Nexus Core (`nexus-core`)

Независимое Rust-ядро (Control Plane, демон `nexusd`, CLI `nexus` и локальный `/v1` HTTP/WebSocket API) для управления сетевыми обходами и прокси-модулями на Windows.

Графический клиент вынесен в отдельный репозиторий **`nexus-desktop`** (Svelte 5 + Tauri 2), который запускает `nexusd.exe` как sidecar-процесс и общается с ним строго по контракту `/v1` API (по аналогии со связкой `mihomo` + `clash-party`).

## Возможности ядра
- **Flowseal 2.0.0 / Zapret2 v1.0.7 адаптер (`nexus-zapret`)** — read-only статический парсер `general*.bat` (без выполнения BAT/CMD), автозагрузка закреплённого официального релиза с SHA256-проверкой, Windows Job Object (`KILL_ON_JOB_CLOSE`), генератор стратегий (`smart-pack` + конструктор) и Strategy Studio (diff + статический анализатор Lua).
- **Встроенный TG WS Proxy (`nexus-tgws`)** — локальный loopback MTProto obfuscated2 прокси (`127.0.0.1:1443`) с AES-256-CTR ре-шифрованием и RFC 6455 TLS WebSocket мостом к `wss://kws{dc}[-1].web.telegram.org/apiws` без сторонних серверов и без прав администратора.
- **Конвертер Clash Party / Mihomo `.yaml` и Policy Engine (`nexus-policy`)** — строгий first-match движок правил, `explain`, Gaming Guard, FastPath кеш и офлайн-конвертер `.yaml` override-правил с честным отчётом о несовместимых полях.
- **SQLite Time Machine (`nexus-storage`)** — WAL-хранилище ревизий конфигурации, снимков, Network Memory с TTL и откатом.
- **Локальный API v1 (`nexus-api`) и CLI (`nexus-cli`)** — только `127.0.0.1`, constant-time Bearer-авторизация, анти-CSRF проверка `Origin`, WebSocket `/v1/events`.

## Сборка и запуск

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin nexusd --bin nexus
```

Запуск демона вручную:
```powershell
.\target\release\nexusd.exe --port 17777 --persistent-db
```

Запуск в режиме sidecar (используется клиентом `nexus-desktop`):
```powershell
$env:NEXUS_API_TOKEN = "<64-hex-session-token>"
.\target\release\nexusd.exe --port 0 --persistent-db --ready-json --exit-on-stdin-eof
```

## Безопасность и лицензия
- Лицензия собственного кода: **GPL-3.0-only** ([LICENSE](LICENSE)).
- Сторонние бинарники (`winws2.exe`, `WinDivert64.sys`, `cygwin1.dll`) **не** включаются в репозиторий и релизные архивы — см. [third_party/source-manifest.md](third_party/source-manifest.md) и [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
