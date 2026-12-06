# Testing strategy

## Layers
1. Unit: types, config parse/strict validation, rules explain, TTL and bounded cache, state transitions, statistics, storage migration.
2. Property/fuzz: invalid YAML/JSON, malicious paths/archives, overlapping rules, malformed IPC/events, large input limits, repeated apply/stop. Use synthetic fixtures.
3. Integration: mock backend to inject timeout, crash, missing capability, failed reload; assert deterministic event order, cancellation, no stale generation. Mocks test behavior only, no production fake success.
4. Windows isolated VM: verified backend files, standard user vs elevated broker, start/stop, conflicts, recovery, reboot, uninstall, auth, real health checks. Explicit user permission before real network changes. Snapshot VM first. Do not execute privileged steps on developer host as CI.
5. GUI: screenshots at 360×520/410×580/520×700, light/dark, 100/125/150% DPI, focus/keyboard, reduced motion, reconnect, pending/error, no clipping/tab shift, tray idle.
6. Benchmark: see PERFORMANCE.md, fixtures and raw results; soak and resource limits.

## Acceptance matrix
| Case | Expected |
|---|---|
| Invalid config | active config unchanged, precise error |
| Concurrent apply with stale revision | one applies; other conflict |
| Missing trusted engine | unavailable, not Running |
| Backend exits | Degraded/Faulted with evidence and bounded recovery |
| Crash during apply | reconcile journal; restore known-good or explicit fault |
| Stop twice | idempotent, no foreign processes touched |
| Unsupported rule/reload | validation error or explicit restart plan |
| Health sample missing | Unknown, no false healthy |
| Network change | correct profile or conservative fallback |
| Adaptive noise | no rapid switching, manual override wins |
| Hybrid conflict | refuse incompatible mode, no duplicate interception |
| DNS failure | bounded timeout, configured failure policy, no silent unexpected upstream |
| Untrusted plugin | denied or sandboxed within declared grants |
| Radar disabled | no report or background telemetry requests |
| Unauthorized API | denied; no state change |
| Theme/reduced motion | accessible and stable layout |

CI: nonprivileged Rust format/clippy/tests, UI typecheck/test/build when initialized, lockfile and security scan, Windows build runner without driver installation. Privileged tests separately labeled/manual. Evidence record: OS, commit, versions, command, exit code, summary, log path, skipped reasons. No test result may be fabricated. Release requires clean VM, known issues and documented rollback.
