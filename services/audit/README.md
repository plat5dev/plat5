# Audit

Go service (Fiber + Postgres) storing month-partitioned, append-only gateway and service-outbox audit logs, serving node and user read APIs plus the commit-ordered SIEM export feed.

- **Commands:** `audit migrate [--strict]`, `audit serve`, `audit prune --before YYYY-MM|--older-than <N>m [--dry-run]`, `audit healthcheck [--live|--ready]`.
- **Ports:** `PORT` (`3002`, read API) and `INTERNAL_PORT` (`3003`, `/health/*`, `/metrics`, `/internal/events`).
- **Tests:** `go test -race ./...` (set `TEST_DATABASE_URL` or `AUDIT_TEST_DATABASE_URL` to run Postgres-backed tests).
- **Docs:** [Docs index](../../docs/README.md) · [Audit API](../../docs/reference/api/audit.md) · [Internal APIs](../../docs/reference/api/internal.md#audit) · [Storage](../../docs/internals/audit-storage.md) · [Environment](../../docs/reference/env.md#audit)
