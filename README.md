<div align="center">

# nexus-core

**Независимое Rust-ядро (Control Plane, демон `nexusd`, CLI `nexus` и локальный `/v1` HTTP/WebSocket API) для управления сетевыми стратегиями, правилами маршрутизации и встроенным TG WS Proxy.**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B%20(Edition%202024)-orange.svg)](Cargo.toml)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](#сборка-и-запуск)
[![Desktop Client](https://img.shields.io/badge/Client-Haruxa%2Fnexus--desktop-ff9bc2.svg)](https://github.com/Haruxa/nexus-desktop)

</div>

---

## Обзор архитектуры

`nexus-core` построен по модульной модели **Control Plane + проверенные Data Plane бэкенды** (по аналогии со связкой `mihomo` + `clash-party`).
Графический интерфейс вынесен в отдельный репозиторий **[Haruxa/nexus-desktop](https://github.com/Haruxa/nexus-desktop)**, который запускает `nexusd.exe` как sidecar-процесс и общается с ним строго по локальному API `/v1` (`127.0.0.1`).

<div align="center">
  <img src="docs/images/client-preview.png" alt="Nexus Desktop client powered by nexus-core" width="320" />
  <br />
  <sub>Десктопный клиент <a href="https://github.com/Haruxa/nexus-desktop">Haruxa/nexus-desktop</a>, работающий поверх демона <code>nexusd</code></sub>
</div>

---

## Ключевые возможности

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>⚡ Flowseal 2.0.0 / Zapret2 адаптер</h3>
      Статический read-only парсер <code>general*.bat</code> без выполнения BAT/CMD, автозагрузка закреплённого официального релиза с SHA256-проверкой, изоляция через Windows Job Object (<code>KILL_ON_JOB_CLOSE</code>), генератор стратегий (<code>smart-pack</code> + конструктор) и Strategy Studio (diff + статическая проверка Lua).
    </td>
    <td width="50%" valign="top">
      <h3>✈️ Встроенный TG WS Proxy (<code>nexus-tgws</code>)</h3>
      Нативный локальный MTProto obfuscated2 прокси на <code>127.0.0.1:1443</code> на чистом безопасном Rust (<code>unsafe_code = "forbid"</code>): AES-256-CTR ре-шифрование, <code>MsgSplitter</code> и RFC 6455 TLS WebSocket мост к <code>wss://kws*.web.telegram.org/apiws</code> с TCP fallback, без Python и без прав администратора.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>📄 Конвертер Clash Party / Mihomo <code>.yaml</code></h3>
      Офлайн-конвертер override-конфигов (<code>rules:</code>, <code>payload:</code>, <code>dns:</code>, <code>rule-providers:</code>) в валидированные правила с сохранением порядка <code>first-match</code>, дедупликацией, раскрытием <code>GEOIP,lan</code> / <code>GEOSITE</code> и честным отчётом о несовместимых <code>PROCESS-NAME</code> и <code>.mrs</code>.
    </td>
    <td width="50%" valign="top">
      <h3>🛡️ Контроль версий и локальный API v1</h3>
      SQLite WAL-хранилище ревизий конфигурации, снимки Time Machine с откатом и SHA256-проверкой, локальный <code>/v1</code> HTTP/WS API только на <code>127.0.0.1</code> с constant-time Bearer-токеном и анти-CSRF проверкой <code>Origin</code>, плюс CLI <code>nexus</code>.
    </td>
  </tr>
</table>

---

## Что использовано (стек и сторонние компоненты)

Вся собственная кодовая база `nexus-core` (18 Rust-крейтов в `crates/` и `apps/radar-server`) написана на **Rust (Edition 2024)** с политикой `unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"` и проверкой лицензий в [`deny.toml`](deny.toml).

| Компонент / Источник | Роль в проекте | Версия / Commit | Лицензия |
|---|---|---|---|
| **Rust / Tokio / Axum / SQLite (`rusqlite`) / RustCrypto (`aes`, `ctr`, `sha2`)** | Основной стек control plane, HTTP/WS API, хранилища и встроенного TG WS Proxy | См. [`Cargo.lock`](Cargo.lock) | `MIT / Apache-2.0` |
| **[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)** | База совместимости стратегий `general*.bat` (загружается пользователем по SHA256) | `2.0.0` (`7c8937de`) | `MIT` |
| **[bol-van/zapret2](https://github.com/bol-van/zapret2)** | Официальный пакетный движок `winws2.exe` (не модифицируется и не перепаковывается) | `v1.0.7` (`038c97e5`) | `MIT` |
| **[basil00/WinDivert](https://github.com/basil00/WinDivert)** | Драйвер перехвата пакетов Windows (`WinDivert64.sys`, Authenticode `Valid`) | `v2.2.2` (`1789526e`) | `LGPL-3.0-or-later / GPL-2.0` |
| **[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy)** | Протокольный референс MTProto obfuscated2 + `wss://kws*.web.telegram.org/apiws` для чистой Rust-реализации `nexus-tgws` | `main` (`3fc8b9ee`) | `MIT` |
| **[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)** | Опциональный прокси-адаптер и формат правил Clash/Mihomo | `v1.19.34` (`0455d0d2`) | `GPL-3.0-only` |

Подробный реестр хэшей, коммитов и лицензий — в [`third_party/source-manifest.md`](third_party/source-manifest.md) и [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

---

## Правила проекта и принципы безопасности

1. **Никаких сторонних бинарников в репозитории и релизах:** `winws2.exe`, `WinDivert64.sys`, `WinDivert.dll` и `cygwin1.dll` **не** хранятся в этом репозитории и не перераспространяются — клиент загружает официальный закреплённый архив на стороне пользователя со строгой проверкой SHA256.
2. **Только loopback (`127.0.0.1`):** API `/v1` и встроенный TG WS Proxy никогда не слушают внешние сетевые интерфейсы. Все запросы к API защищены per-session Bearer-токеном (через `NEXUS_API_TOKEN`) и проверкой заголовка `Origin`.
3. **Fail-closed и честность статусов:** неподдерживаемые возможности (например, per-app маршрутизация в Zapret2 или бинарные `.mrs` rule-providers) явно возвращают `Unsupported` или предупреждение, без подмены результата.
4. **Без выполнения импортируемых скриптов:** `.bat`, `.lua` и Clash `.yaml` разбираются строго статически (read-only), без `cmd.exe` и без сетевых обращений при импорте.
5. **Нулевая телеметрия по умолчанию:** сбор и отправка статистики (Radar) выключены по умолчанию.

---

## Сборка и запуск

```powershell
# Проверки качества и тесты (18 крейтов)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Релизная сборка демона nexusd и CLI nexus
cargo build --release --bin nexusd --bin nexus
```

Запуск демона вручную:
```powershell
.\target\release\nexusd.exe --port 17777 --persistent-db
```

Запуск в режиме sidecar (как его вызывает **[Haruxa/nexus-desktop](https://github.com/Haruxa/nexus-desktop)**):
```powershell
$env:NEXUS_API_TOKEN = "<64-hex-session-token>"
.\target\release\nexusd.exe --port 0 --persistent-db --ready-json --exit-on-stdin-eof
```

---

## Лицензия

Проект распространяется под лицензией **GNU General Public License v3.0 (`GPL-3.0-only`)**. Полный текст см. в файле [`LICENSE`](LICENSE).
Права на сторонние компоненты сохраняются за их авторами — см. [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
