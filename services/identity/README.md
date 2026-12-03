# Identity

Go service (Fiber + Postgres) owning the node tree, users, service accounts, members, API keys, invites, root security policies, built-in RBAC, admit decisions, AuthZEN evaluation, and the commit-ordered lifecycle log.

- **Commands:** `identity migrate [--strict]`, `identity serve`, `identity healthcheck [--live|--ready]`.
- **Ports:** `PORT` (`3000`, service API) and `INTERNAL_PORT` (`3001`, `/health/*`, `/metrics`, `/internal/*`, `/access/v1/*`).
- **Tests:** `go test -race ./...` (set `TEST_DATABASE_URL` or `IDENTITY_TEST_DATABASE_URL` to run Postgres-backed tests; run `make fixtures` from the repo root if control-plane catalog fixtures change).
- **Docs:** [Docs index](../../docs/README.md) · [Identity API](../../docs/reference/api/identity.md) · [Internal APIs](../../docs/reference/api/internal.md) · [Schema](../../docs/internals/identity-schema.md) · [Environment](../../docs/reference/env.md#identity)
