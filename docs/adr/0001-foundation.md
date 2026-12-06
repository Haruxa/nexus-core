# ADR-0001 — Process-based integration first
Status: accepted (validated by F00-01 and F00-02 on 2026-12-04).

Context: Flowseal 2.0.0 uses Zapret2. Rewriting packet processing risks correctness, performance and upstream divergence. Need independent Rust management/API and optional proxy backend.

Decision: preserve verified upstream engine as separately managed process initially. Rust control plane, minimal privileged broker, backend capability contracts, config transactions, modular platform layer. No claim of transparent mixed data plane in 0.1. Keep UI as nonprivileged API client; use GPL-3.0 for own code and preserve third-party licenses. Explicitly verify process boundary, packaging and licenses; separate processes alone do not settle legal obligations.

Alternatives: full Rust rewrite (reject for 0.1 due to cost/regressions); link C engine directly (defer until ABI/security/performance evidence); pure BAT/GUI wrapper (reject as final architecture, insufficient independent core).

Consequences: upstream compatibility achievable incrementally; some desired per-flow and hot reload features need deeper engine work later. New ADR required for packet data plane rewrite, privileged API redesign, mandatory cloud, license change or substantial UI changes. F00 validates source versions and capabilities before implementation.
