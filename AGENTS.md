# Plat5: agent contract

Plat5 is a standalone, thin platform runtime for multi-tenant APIs: gateway, identity, audit, and control plane. Sibling repos (`cli`, `operator`, `auth`, `registry`, `templates`) are optional modules or clients built on top of Plat5's documented APIs.

## Where truth lives

- **Hard law (model, invariants, wire & config shapes):** `docs/concepts/`, `schema/`, and `docs/reference/` (`gateway`, `headers`, `env`, `idp`, `config/*`, `api/*`).
- **Opt-in standards for user services:** `docs/reference/{standards,telemetry}.md` and `docs/guides/write-a-service.md` — Plat5's own services follow them; user services can follow them for the documented benefits, never forced.
- **Internals:** `docs/internals/` (storage invariants and audit storage).
- **Index:** [`docs/README.md`](docs/README.md).

## Working here

1. Read `docs/concepts/model.md` and the relevant concept/reference doc before editing.
2. Don't implement past the contract. If code and contract disagree, fix the wrong one — and propose doc changes first for any principle in `concepts/model.md`.
3. One place per rule or shape; link instead of restating. Describe the current contract, not past shapes or migrations.
4. Keep `plat5` self-contained: don't couple runtime docs or code to optional siblings (`cli`, `operator`, `auth`, `registry`, `templates`).
5. **Module boundaries inside `plat5`:**
   - Root `go.mod` (`github.com/plat5dev/plat5`) holds ONLY lightweight schema/config contracts (`schema/`, `pkg/config/...`) imported by `control-plane`, `cli`, and `operator` — never add DB, OTel, or HTTP framework dependencies to root `go.mod`.
   - Shared Go service runtime infrastructure (`telemetry`, `apierr`, `redact`, `feedhead`, `dbmigrate`, `signing`, `healthcheck`) lives in the nested internal module `internal/svc/` (`github.com/plat5dev/plat5/internal/svc`), imported by `services/{control-plane,identity,audit}` and compiler-blocked from external repos.
   - Each service keeps its own binary module (`services/{control-plane,identity,audit}` Go modules and `services/gateway` Cargo crate) and `Dockerfile` (receiving the repo root as the `plat5` BuildKit build context).
6. Run `make test` and `make lint` from the repo root (accepts `TEST_DATABASE_URL` for Postgres-backed tests). Don't commit unless asked.
