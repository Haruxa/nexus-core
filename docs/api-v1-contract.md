# Nexus Local API v1 — Compatibility & SDK Contract (`F17-02`)

Version: `/v1` (`API_MAJOR_VERSION = 1`, `CURRENT_SCHEMA_VERSION = 1`)  
Transport: Loopback-only HTTP/WebSocket (`127.0.0.1:<port>`), `Authorization: Bearer <token>`, strict `Origin` allowlist.

## 1. Version Negotiation
1. Clients call `GET /v1/version` first and verify `api_version === 1`.
2. Within major version `1`, changes are strictly **additive** (new optional JSON fields or new endpoints). Existing field names, types, and error codes (`VALIDATION`, `UNAUTHORIZED`, `CONFLICT`, `UNSUPPORTED`, `BACKEND_UNAVAILABLE`, `TIMEOUT`, `CANCELLED`, `INTERNAL`) never break compatibility.
3. Breaking changes require a new `/v2` path prefix.

## 2. Event Stream Resynchronization (`GET /v1/events`)
1. Every `NexusEvent` carries a monotonically increasing `sequence` within the control-plane session.
2. Because the event bus is bounded (`DEFAULT_EVENT_CAPACITY = 256`), a slow WebSocket client receives an event with `type: "events.gap"` and `payload.action: "fetch_status_snapshot"`.
3. On `events.gap` or WebSocket reconnect, the client MUST call `GET /v1/status` (and `GET /v1/config` if `active_revision` changed) to reconcile full state instead of relying on unbounded replay.

## 3. Verified Endpoints Covered by Contract Tests (`crates/nexus-api`)
- `GET /v1/version`
- `GET /v1/status`
- `GET /v1/backends`
- `GET /v1/config`
- `POST /v1/config/validate`
- `POST /v1/config/plan`
- `POST /v1/core/start` → `202 Accepted` + `operation_id`
- `POST /v1/core/stop` → `202 Accepted` + `operation_id`
- `GET /v1/operations/{id}`
- `POST /v1/doctor/run`
- `GET /v1/health`
- `POST /v1/rules/explain`
- `GET /v1/snapshots`
- `POST /v1/snapshots/{id}/restore`
- `GET /v1/events` (WebSocket)
