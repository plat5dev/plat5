# Control plane

The deployment's config: settings, kinds, roles/authorizer, rate limits, declarative built-in `identity`/`audit` routes, and services, applied as one whole config. A dry run answers the plan and every expanded service; an apply recomputes the plan and writes one revision if its precondition holds: the source as sent, and the stored feed bodies (`gateway`, `identity`, `services`), expanded with defaults filled in. Serves the head's stored bodies over long-poll; a feed read expands nothing.

Contract: [`../../docs/concepts/config.md`](../../docs/concepts/config.md), [`../../docs/reference/api/control-plane.md`](../../docs/reference/api/control-plane.md), the feeds in [`../../docs/reference/api/internal.md`](../../docs/reference/api/internal.md#control-plane-feeds). The config's JSON Schemas live in [`../../schema/`](../../schema/) and are embedded into [`../../pkg/config/`](../../pkg/config/) via `go:embed`.

## Commands & ports

Commands: `control-plane migrate` (schema owner role, grants `APP_ROLE`) and `control-plane serve` (least-privilege runtime role).

| Port | Env | Purpose |
|------|-----|---------|
| 5002 | `PORT` | Admin API (`AUTH_CONFIG_FILE` OIDC JWTs and/or `ADMIN_TOKEN`; `GET /schema` and `GET /auth/info` open) |
| 5003 | `INTERNAL_PORT` | `/internal/gateway`, `/internal/identity`, `/internal/services`, `/health/live`, `/health/ready`, `/metrics`. No token: keep it inside the deployment's network |

`IDENTITY_INTERNAL_URL` is required: a plan that removes a kind or changes a kind's parent asks identity for counts. A fresh control plane has no config until the first `plat5 apply`.

## Layout

| Path | Purpose |
|------|---------|
| `../../pkg/config/` | Shared Go library: embedded `schema/`, config parsing, declarative `identity`/`audit` expansion, rules, plan diff, served feed projection, auth/IdP schema validation (also imported by `plat5dev/cli`) |
| `api/` | Admin API & internal feed HTTP handlers |
| `auth/` | Multi-issuer OIDC JWT verification (`AUTH_CONFIG_FILE`) and static `ADMIN_TOKEN` auth |
| `counts/` | HTTP client for identity's `POST /internal/plan` counts |
| `db/` | Postgres pool, migrations, and least-privilege `migrate` / `serve` setup |
| `feed/` | Long-poll head watcher for `/internal/gateway`, `/internal/identity`, and `/internal/services` |
| `store/` | Revision persistence, serialized head locking, and gateway/identity replica status |
| `fixtures/`, `fixtures_test.go` | Golden catalog and plan fixtures shared with `gateway`, `identity`, and `audit` tests |
| `telemetry/` | Structured JSON logging, Prometheus `/metrics`, and optional OTLP tracing/metrics |

## Fixtures

Other services' tests read `fixtures/catalog/{gateway,identity}-feed.json`, so `fixtures_test.go` keeps them fresh: a stale derived file fails `go test ./...`, and `UPDATE_FIXTURES=1 go test ./...` rewrites them.

## Local Go

```bash
cd services/control-plane
export DATABASE_URL=postgres://plat5:plat5@localhost:5432/plat5?sslmode=disable
export ADMIN_TOKEN=dev-admin-token
export IDENTITY_INTERNAL_URL=http://localhost:3001
go run . migrate
go run . serve
go test ./...                    # TEST_DATABASE_URL=… also runs Postgres-backed store/API tests
UPDATE_FIXTURES=1 go test ./...  # rewrite derived fixtures
```
