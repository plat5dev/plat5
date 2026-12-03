# Gateway

Rust reverse proxy built on Pingora: routes requests, verifies JWTs and API keys via `identity`, enforces built-in RBAC or external AuthZEN 1.0 policy, applies Valkey rate limits, signs upstream requests (`X-Plat5-Signature` v2), and emits audit events.

- **Ports:** `PORT` (`5001`, public proxy) and `INTERNAL_PORT` (`8000`, `/health/live`, `/health/ready`, `/metrics`).
- **Probe:** `gateway --healthcheck` (defaults to `/health/ready`; pass `--live` for `/health/live`).
- **Tests:** `cargo test` and `cargo clippy --all-targets -- -D warnings`.
- **Docs:** [Docs index](../../docs/README.md) · [Gateway reference](../../docs/reference/gateway.md) · [Headers & signing](../../docs/reference/headers.md) · [Environment](../../docs/reference/env.md#gateway)
