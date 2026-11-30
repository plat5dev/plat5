# identity

Plat5 **identity**: the tree of nodes, and the users, service accounts, members, bindings, groups, roles, keys and invites in it.

Contracts: [identity API](../../docs/reference/api/identity.md), [internal APIs](../../docs/reference/api/internal.md), [lifecycle](../../docs/concepts/lifecycle.md), [schema](../../docs/internals/identity-schema.md). Its gateway routes are the ones `services/identity.yml` lists, as `plat5 routes generate` writes them ([generated routes](../../docs/reference/config/generated-routes.md#identitys-routes)); the control plane serves the file as written.

## Layout

| Package | Role |
|---------|------|
| `feed/` | The config from the control plane's `GET /internal/identity`: kinds with their `list_permission`, roles with their includes resolved, `creator_role`, `deletion_grace`, `reserved_slugs`. Identity doesn't listen until it has one, and long-polls for changes |
| `nodes/` | Nodes, the closure table, ancestors on the node shape, slugs and root tombstones, soft delete, restore, purge, and the sweeper that runs purge. `POST /internal/plan` on the internal port: the control plane's counts for a plan that removes a kind or changes its parent |
| `members/` | Layer A tenancy: users (names and IdP links), service accounts, tree members, API keys, invites and redeem, root security policies, creating nodes with optional creator bindings, and filtered node lists |
| `rbac/` | Layer B built-in RBAC: predefined and custom roles, permission catalog, direct and group bindings, groups, plus `GET /nodes/{node_id}/memberships/{member_id}` (Layer A self-membership enriched with Layer B bindings/permissions when built-in RBAC is active) |
| `access/` | `POST /internal/admit` (credential validation, chain resolution, security policy, and RBAC permission resolution) and `POST /access/v1/{evaluation,evaluations,search/resource}` (AuthZEN 1.0 access evaluation & resource search) |
| `lifecycle/` | The lifecycle log on the internal port, `GET /internal/events`: `node.*`, `member.*` and `user.*` in one sequence, written in the change's transaction, after its other writes |
| `db/` | The schema, one migration. Boot refuses a database that records migrations this build doesn't know |

Boot: wait for the first config, then listen. The sweeper runs every minute: nodes past `purge_after` are purged, and invites past their expiry are marked expired.

## Tests

```bash
docker run -d --rm --name identity-pg -e POSTGRES_PASSWORD=test -p 55999:5432 postgres:17
TEST_DATABASE_URL='postgres://postgres:test@localhost:55999/postgres?sslmode=disable' go test ./...
```

Without `TEST_DATABASE_URL`, tests that need Postgres are skipped.

`members/catalog_test.go` walks every identity route the gateway serves the way the gateway sends it: the routes from the control plane's `fixtures/catalog/gateway-feed.json`, the config from `fixtures/catalog/identity-feed.json`. Regenerate those there (`UPDATE_FIXTURES=1 cargo test`) when `fixtures/catalog/` changes.

## Local

```bash
cd ../../compose && docker compose up --build identity
```
