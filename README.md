# Plat5

Open-source **platform runtime** for multi-tenant APIs. Plat5 sits in front of your services and owns authentication (multi-issuer `IDP_CONFIG_FILE` or single-issuer JWTs plus narrowed API keys), isolation boundaries, per-root security policies (IP allowlists, required IdP claims, key restrictions), access enforcement, tiered rate limits, lifecycle events, and two-tier tamper-resistant audit logs. Services stay plain HTTP: they receive verified node ids and the caller's member id, never an IdP credential or another root's id, and leave perimeter auth to the gateway.

Configure as much or as little hierarchy and authorization in Plat5 as fits your product:

- **One level or many:** declare a single root kind (such as `workspace` or `organization`) when your services or external policy engine own arbitrary inner hierarchies, or declare nested kinds (`organization → project → …`) for built-in slug routing and inherited access.
- **Built-in RBAC or external AuthZEN 1.0:** use Plat5's built-in roles, groups, and custom roles; keep Plat5 roles while delegating policy decisions to an external AuthZEN 1.0 PDP (such as Cerbos or OPA); or let an external PDP (such as Topaz or OpenFGA) own both relationships and decisions, including record-level checks.

Point the gateway at any issuer of signed JWT access tokens ([`docs/reference/idp.md`](docs/reference/idp.md)), including Plat5 Auth if you run it separately.

The model: [`docs/concepts/model.md`](docs/concepts/model.md).

## Get started

Start with the [CLI](https://github.com/plat5dev/cli): `plat5 init` composes a project from IdPs, authorizers, and templates/examples in [`plat5dev/registry`](https://github.com/plat5dev/registry) and [`plat5dev/templates`](https://github.com/plat5dev/templates) (`plat5.yml`, `services/*.yml`, local compose files), and `plat5 start` runs it on your machine. Then read the [docs](docs/README.md).

## Layout

| Path | Purpose |
|------|---------|
| `services/gateway/` | Reverse proxy, auth, routing (Rust / Pingora) |
| `services/control-plane/` | The deployment's config: validation, plans, admin API, revisions, feeds (Go) |
| `services/identity/` | Nodes, users, service accounts, members, bindings, keys, admit (Go) |
| `services/audit/` | Two-tier append-only audit log store, outbox ingest, and read/export API (Go) |
| `pkg/config/` | Shared Go config validation, built-in route expansion, and plan diff library |
| `schema/` | JSON Schema contracts for `plat5.yml`, `idp_auth.json`, and control-plane auth |
| `compose/` | Self-contained Plat5 stack, waiting for its first `plat5 apply` |
| `docs/` | Contracts |

## Documentation

| Doc | Contents |
|-----|----------|
| [`docs/README.md`](docs/README.md) | **Start here.** The map of concepts, reference, guides, and internals |
| [`docs/concepts/model.md`](docs/concepts/model.md) | Kinds, nodes, users, service accounts, members, bindings, the principles |
| [`docs/concepts/access.md`](docs/concepts/access.md) | Who can do what, and how a request is decided |
| [`docs/guides/deploy.md`](docs/guides/deploy.md) | Self-hosting: images, TLS, optional modules, attaching services |
| [`docs/guides/write-a-service.md`](docs/guides/write-a-service.md) | What a service behind Plat5 must do, and optional standards to follow |
| [`docs/reference/`](docs/reference/) | Config shapes, APIs, headers, env, errors, telemetry |
| [`AGENTS.md`](AGENTS.md) | How to work in this repo |

## Telemetry

Stdout JSON logs + `/metrics` always. OTLP opt-in via standard `OTEL_*` env vars. [`docs/reference/telemetry.md`](docs/reference/telemetry.md).

## License

Apache-2.0 — see [LICENSE](LICENSE).
