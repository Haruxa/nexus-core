# Security & privacy

## Threat model
Активы: сеть и настройки ОС, процессы с повышенными правами, локальный API, ключи прокси/обновлений, история решений, приватность пользователя. Недоверенные входы: конфиги, BAT/Lua/WASM, сетевые ответы, архивы, remote rule providers, local clients, обновления, зависимости, плагины. Угрозы: malicious update, privilege escalation, command injection, path traversal/reparse point, DLL hijack, API CSRF, DNS leakage, process/route conflicts, resource exhaustion, telemetry reidentification.

| Область | Контроль | Проверка |
|---|---|---|
| Privilege | GUI/control plane без admin; минимальный broker с allowlist, ACL, authenticated IPC, absolute trusted paths | отказ постороннему клиенту; invalid args; no arbitrary exec |
| Artifacts | pin commit/tag+sha256, проверить подписи при наличии; собственные releases подписаны; SBOM/notice/source availability | tampered archive/update rejected; downgrade policy |
| Config/import | strict schema, size limits, no shell eval, canonical paths, запрет traversal/symlink escapes, reject unsupported | fuzz/fixtures с malicious input |
| Lua/WASM | trusted scripts отдельно; untrusted code disabled до sandbox; memory/time/fuel quotas, no ambient FS/network/process access | permissions/resource exhaustion tests; fail closed |
| API | local-only, OS ACL/token, strict origin/CORS, request limits, secrets redacted, no remote binding by default | unauthorized, origin, replay, rate-limit tests |
| Runtime | bounded resources/timeouts, controlled child process ownership, recovery journal, restore only owned changes | crash/restart/uninstall/fault injection |
| Logs | no payload/full URL/query/credentials; minimal structured error, rotate, export preview/redaction | secret fixture never appears in export |
| Radar | default off; explicit consent, inspect payload, no persistent identity, coarse aggregation, deletion/retention | no requests before opt-in; revoke stops sends |

Сервер технически видит сетевой адрес при соединении; не обещать абсолютную анонимность. Исключить IP из отчётов/аналитического хранения, минимизировать server access logs, описать транспортную видимость и retention. Не собирать историю посещений, содержимое пакетов, точный сетевой fingerprint или адреса устройств.

## Updates & recovery
Скачивать только с доверенных источников, staging directory, verify signed manifest/hash, reject path traversal; атомарная замена там, где ОС допускает, журнал восстановления, rollback known-good. Не устанавливать неизвестные драйверы. Никаких рекомендаций отключать Secure Boot, антивирус, firewall, подпись драйверов. Не трогать сторонние службы или сетевые параметры при uninstall. Если безопасное восстановление невозможно, сообщить ошибку и предложить ручной штатный путь.

## Release checklist
License review всех shipped files, SBOM, audit Rust/JS/Go/C зависимостей, CI least privilege, no secrets, source availability, signed checksums, Windows clean VM tests, uninstall/rollback, privacy and known limitations. Отсутствие найденных уязвимостей не означает отсутствие риска. SECURITY.md — требования, не сертификат безопасности.
