# Plat5

Open-source **API platform runtime** for secure, compliant products. Plat5 sits in front of your services and owns authentication (multi-issuer `IDP_CONFIG_FILE` or single-issuer JWTs plus narrowed API keys), edge authorization, tiered rate limits, Ed25519 upstream request signing, lifecycle events, and two-tier tamper-resistant audit logs. Services stay plain HTTP — never validating IdP credentials or rebuilding perimeter auth.

Compose only the layers your product needs:

- **Core user-first runtime (always on):** OIDC/JWT auth, personal API keys, credential narrowing (`credential_permissions`), rate limits, upstream signing, and audit — with zero multi-tenant boilerplate when you don't need trees.
- **External AuthZEN 1.0 authorization (opt-in `authorizer`):** enforce record-level permissions at the edge on both `scope: user` routes (`subject: user:<id>`) and multi-tenant tree routes (`subject: member:<id>`) with any OpenID AuthZEN 1.0 PDP (such as Topaz, OpenFGA, Cerbos, or OPA).
- **Multi-tenant trees (opt-in `tenancy:`):** declare `1..N` root kinds (`workspace`, `organization`, …) and optional nested child kinds (`organization → project → …`) for tenant isolation boundaries, slug routing, members, invites, org security policies, and built-in RBAC (`tenancy.roles`, groups, and custom roles) or AuthZEN + Plat5 roles.

Point the gateway at any issuer of signed JWT access tokens ([`docs/reference/idp.md`](docs/reference/idp.md)), including Plat5 Auth if you run it separately.

Conceptual model: [`docs/concepts/model.md`](docs/concepts/model.md).

## Get started

```bash
brew install plat5dev/tap/plat5   # or: curl -fsSL https://plat5.com/install.sh | sh
plat5 init my-app --example tasks-saas -y
cd my-app && plat5 start
```

Full walkthrough (creating a project, calling the starter API, and inspecting audit logs and traces): [`docs/quickstart.md`](docs/quickstart.md). `plat5 init` composes a project from IdPs, authorizers, and templates in [`plat5dev/registry`](https://github.com/plat5dev/registry) and [`plat5dev/templates`](https://github.com/plat5dev/templates).

## Layout

| Path | Purpose |
|------|---------|
| `services/gateway/` | Reverse proxy, auth, routing, rate limits, upstream signing v2 (Rust / Pingora) |
| `services/control-plane/` | The deployment's config: validation, plans, admin API, revisions, feeds (Go) |
| `services/identity/` | Nodes, users, service accounts, members, bindings, keys, admit, lifecycle log (Go) |
| `services/audit/` | Two-tier append-only audit log store, outbox ingest, and read/export API (Go) |
| `pkg/config/` | Shared Go config validation, built-in route expansion, and plan diff library |
| `internal/svc/` | Shared Go runtime infrastructure (`telemetry`, `apierr`, `redact`, `feedhead`, `dbmigrate`, `signing`, `healthcheck`) |
| `schema/` | JSON Schema contracts for `plat5.yml` (`plat5-file.json`), `idp_auth.json`, and control-plane auth |
| `compose/` | Self-contained dev and prod Compose stacks, waiting for the first `plat5 apply` |
| `docs/` | Contracts, guides, playbooks, and internals |

## Documentation

| Doc | Contents |
|-----|----------|
| [`docs/quickstart.md`](docs/quickstart.md) | **Run it locally** in 5 minutes with the starter API and consoles |
| [`docs/README.md`](docs/README.md) | **Start here.** Map of concepts, reference, guides, playbooks, and topology |
| [`docs/concepts/model.md`](docs/concepts/model.md) | Kinds, nodes, users, service accounts, members, bindings, the principles |
| [`docs/concepts/access.md`](docs/concepts/access.md) | Who can do what, and how a request is decided |
| [`docs/guides/deploy.md`](docs/guides/deploy.md) | Self-hosting: images, TLS, rolling upgrades, PITR/DR, audit pruning |
| [`docs/guides/write-a-service.md`](docs/guides/write-a-service.md) | What a service behind Plat5 must do, and optional standards to follow |
| [`docs/reference/config/plat5-yml.md`](docs/reference/config/plat5-yml.md) | `plat5.yml` reference: settings, kinds, roles, authorizer, rate limits, built-in services |
| [`docs/reference/standards.md`](docs/reference/standards.md) | Runtime standards: error envelope, list pagination & event cursors, health checks |
| [`AGENTS.md`](AGENTS.md) | How to work in this repo |

## Telemetry

Stdout JSON logs and `/metrics` are always enabled; OTLP export is opt-in via standard `OTEL_*` env vars ([`docs/reference/telemetry.md`](docs/reference/telemetry.md)).

## License

Apache-2.0 — see [LICENSE](LICENSE).
