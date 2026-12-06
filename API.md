# Nexus API v1 — проект контракта

Локальный API для GUI/CLI. Windows: предпочтительно named pipe с ACL для privileged broker; transport GUI/control plane — локальный HTTP/WS с random token, loopback only, либо secure IPC после проверки Tauri. Никакого публичного listener. Ниже HTTP semantic contract, не реализованные endpoints. Content-Type JSON, major version `/v1`, request_id, typed errors. Mutations require expected_revision where applicable. Tokens не в URL и логах.

| Method | Path | Назначение |
|---|---|---|
| GET | /v1/version | version, schema, API compatibility |
| GET | /v1/status | state, generation, modes/capabilities, actual health |
| GET | /v1/backends | версии, trust status, supported operations |
| POST | /v1/core/start | запустить активную validated config → 202 operation |
| POST | /v1/core/stop | остановить принадлежащие Nexus ресурсы → 202 |
| GET | /v1/config | redacted snapshot + revision |
| POST | /v1/config/validate | schema/capability errors, no mutation |
| POST | /v1/config/plan | diff, reload/restart requirements, warnings |
| PUT | /v1/config | apply validated config + expected_revision → operation |
| GET | /v1/operations/{id} | progress, outcome, errors |
| POST | /v1/operations/{id}/cancel | best-effort cancel with truthful outcome |
| POST | /v1/doctor/run | read-only diagnostic operation |
| GET | /v1/health | service status with observed_at and evidence |
| POST | /v1/rules/explain | explain matching against supported synthetic input |
| GET | /v1/snapshots | revisions and integrity state |
| POST | /v1/snapshots/{id}/restore | staged restore |
| GET | /v1/events | WebSocket stream of bounded events |

Example response (illustrative, not live):
```json
{"api_version":1,"state":"stopped","active_revision":null,"backend":{"id":"zapret2","state":"unavailable","reason":"NOT_VERIFIED"},"services":[],"capabilities":{}}
```
Error envelope: `{ "error": { "code": "UNSUPPORTED", "message": "...", "request_id": "...", "details": {} } }`. Codes VALIDATION, UNAUTHORIZED, CONFLICT, UNSUPPORTED, BACKEND_UNAVAILABLE, TIMEOUT, CANCELLED, INTERNAL. 401/403 auth, 409 revision/state conflict, 422 validation, 503 backend unavailable. No secret details. Start/stop idempotency through operation reconciliation and request keys; never claim success before completion.

Events: monotonic sequence within session, timestamp, type, revision, operation_id where relevant, redacted payload. Types core.state, backend.state, health.updated, config.applied, config.rollback, operation.progress, operation.finished, decision.recorded, events.gap. Slow consumer bounded queue; gap → GET status snapshot + resume, no unlimited replay. Compatibility: additive fields, explicit version negotiation, contract tests. SDK later, generated from verified schema, no extra privileges.

CLI targets: `nexus version`, `status`, `config validate`, `config plan`, `start`, `stop`, `doctor`, `logs`, `snapshot list`. CLI output JSON option, nonzero exit for errors, no passwords on command line. These names are design targets, not commands available in current package.
