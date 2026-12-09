# Plat5

Open-source **platform runtime** for multi-tenant APIs. Plat5 sits in front of your services and owns authentication (multi-issuer `IDP_CONFIG_FILE` or single-issuer JWTs plus narrowed API keys), isolation boundaries, per-root security policies (IP allowlists, required IdP claims, key restrictions), access enforcement, tiered rate limits, lifecycle events, and two-tier tamper-resistant audit logs. Services stay plain HTTP: they receive verified node IDs and the caller's member ID — never an IdP credential or another root's ID — leaving perimeter auth to the gateway.

Configure as much or as little hierarchy and authorization in Plat5 as fits your product:

- **One level or many:** declare a single root kind (such as `workspace` or `organization`) when your services or external policy engine own arbitrary inner hierarchies, or declare nested kinds (`organization → project → …`) for built-in slug routing and inherited access.
- **Built-in RBAC or external AuthZEN 1.0:** use Plat5's built-in roles, groups, and custom roles; keep Plat5 roles while delegating policy decisions to an external AuthZEN 1.0 PDP (such as Cerbos or OPA); or let an external PDP (such as Topaz or OpenFGA) own both relationships and decisions, including record-level checks.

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
