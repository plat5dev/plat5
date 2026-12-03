# Control Plane

Go service validating, planning, storing, and long-polling deployment configs (`plat5.yml` and `services/*.yml`) to `gateway`, `identity`, and non-gateway front doors using the shared [`pkg/config/`](../../pkg/config/) library.

- **Commands:** `control-plane migrate [--strict]`, `control-plane serve`, `control-plane healthcheck [--live|--ready]`.
- **Ports:** `PORT` (`5002`, Admin API) and `INTERNAL_PORT` (`5003`, `/health/*`, `/metrics`, `/internal/{gateway,identity,services}`).
- **Tests:** `go test -race ./...` (set `TEST_DATABASE_URL` for Postgres-backed tests; `UPDATE_FIXTURES=1 go test -run TestCatalogFixtures .` to refresh golden fixtures).
- **Docs:** [Docs index](../../docs/README.md) · [Control plane API](../../docs/reference/api/control-plane.md) · [Internal feeds](../../docs/reference/api/internal.md#control-plane-feeds) · [Environment](../../docs/reference/env.md#control-plane)
