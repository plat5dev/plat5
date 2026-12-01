# Module map

Internal dependency structure of the four Plat5 services (`services/gateway` and `services/control-plane` in Rust, `services/identity` and `services/audit` in Go) and `schema/`. Layering follows: wiring → handlers → domain → infrastructure leaves.

## 1. Services (runtime)

```mermaid
flowchart LR
  client([clients]) --> gateway
  gateway -->|admit, invalidations<br/>IDENTITY_INTERNAL_URL| identity
  gateway -->|"/internal/gateway feed<br/>CONTROL_PLANE_URL"| cp[control-plane]
  gateway -->|audited writes<br/>AUDIT_URL| audit
  gateway --> valkey[(Valkey<br/>rate limits)]
  gateway -.->|optional AuthZEN 1.0<br/>authorizer| pdp([external PDP])
  identity -->|identity feed: kinds, roles, authorizer| cp
  identity -.->|optional AuthZEN 1.0<br/>authorizer| pdp
  cp -.->|plan counts, only when a plan<br/>removes a kind or changes a parent| identity
  identity --> pg[(Postgres)]
  audit --> pg
  cp --> pg
  schema[/schema/*.json/] -->|build.rs, compiled in| cp
```

The dotted `control-plane → identity` edge closes a cycle with `identity → control-plane`. It is deliberate and documented: `docs/concepts/config.md#blocked-changes`.

## 2. gateway (Rust crate)

```mermaid
flowchart TD
  main --> lib --> gw[gateway<br/>request handler]
  gw --> pipeline & route_map & rate_limit & error & audit & control_plane & config & auth & authorizer & cors & client_ip & telemetry & internal_http & net
  pipeline --> route_map & auth & authorizer & rate_limit & control_plane & error & kinds
  route_map --> kinds & duration
  error --> route_map
  auth --> error & internal_http & client_ip & time
  authorizer --> internal_http & route_map & net
  audit --> auth & error & internal_http & time
  control_plane --> route_map & auth & authorizer & kinds
  config --> auth & client_ip & duration & rate_limit & gw
  health --> auth & rate_limit
  telemetry --> metrics
```

`metrics` is used by `auth`, `gateway`, `pipeline`, `audit`, `control_plane` and `telemetry` (omitted from the graph for readability). `config` imports `gateway::signing::UpstreamSigner` for upstream request signing configuration. `route_map` holds `upstream` (each route's compiled upstream template), and `pipeline` fills it per request.

## 3. control-plane (Rust crate)

```mermaid
flowchart TD
  main --> api & store & feed & counts
  api --> apply & served & store & schema & error & telemetry & counts & feed
  apply --> plan & store & served & rules & schema & counts & config
  plan --> served & expand & schema & counts & config
  store --> served
  served --> expand & config
  rules --> expand & schema & config
  expand --> config
  feed --> store
  error --> schema
  telemetry --> metrics
```

No cycles. Test-only modules (`api_tests`, `docgen`, `fixtures`, `plan/tests`) are omitted. `served` projects a validated config into the two feed bodies; `apply` orchestrates validation, planning and commit; `plan` compares two `Served` snapshots; `store` persists revisions.

## 4. identity (Go module), packages grouped

`infra` = `config`, `db`, `errors`, `metrics`, `middleware`, `telemetry`. `internal` = `internal/httpx`, `internal/dbx`, `internal/id`, `internal/auditx`, `internal/secret` (`internal/testdb` is test-only).

```mermaid
flowchart TD
  main[identity main] --> members & rbac & access & nodes & lifecycle & feed & infra
  members --> rbac & access & nodes & lifecycle & feed & internal & infra
  rbac --> access & nodes & lifecycle & feed & internal & infra
  access --> nodes & feed & internal & infra
  nodes --> lifecycle & feed & internal & infra
  lifecycle --> internal & infra
  internal --> infra
```

## 5. audit (Go module)

```mermaid
flowchart TD
  main[audit main] --> events & config & db & middleware & telemetry
  events --> errors & metrics & id[internal/id] & dbx[internal/dbx] & httpx[internal/httpx]
  dbx --> metrics
  httpx --> errors
  middleware --> errors & metrics & telemetry
```

No cycles. `events` is the only domain package.

## Modules

| Module | Responsibility | Depends on | Used by |
|---|---|---|---|
| **gateway** (service) | The public edge: routing, auth, outbound AuthZEN, rate limits, CORS, upstream signing, audit emission | identity, control-plane, audit, Valkey, optional AuthZEN PDP | clients |
| gw `gateway` | Pingora request handler, route checks, request logging, Ed25519 request signing | nearly every module | `lib`, `config` (`signing`) |
| gw `pipeline` | Per-request decision: admit, permissions, outbound authorizer, rate limits, route checks, upstream fill | route_map, auth, authorizer, rate_limit, control_plane, error, kinds, metrics | gateway |
| gw `route_map` | Route table built from the control-plane snapshot and compiled upstream templates | kinds, duration | gateway, pipeline, control_plane, error |
| gw `auth` | JWT validation (including scope and policy claims), admit calls and cache, admit invalidation follower/epochs, IP allowlist checks | error, internal_http, client_ip, time, metrics | gateway, pipeline, audit, config, health |
| gw `authorizer` | Outbound OpenID AuthZEN 1.0 client and TTL response cache | internal_http, route_map, net, metrics | gateway, pipeline |
| gw `net`, `time` | Shared cached DNS resolver (`PeerResolver`) and RFC 3339 parsing/formatting | none | gateway, authorizer, auth, audit |
| gw `control_plane` | Follows the control-plane feed, swaps snapshots atomically, and advances admit invalidation's `config_revision` floor | route_map, auth, authorizer, kinds, metrics | gateway, pipeline |
| gw `cors` | CORS policy compiled from gateway env (`CORS_ALLOWED_ORIGINS`, `CORS_ALLOWED_HEADERS`) | none | gateway, config |
| gw `client_ip` | Trusted proxies, CIDR parsing, client IP and scheme extraction | none | gateway, auth, config |
| gw `duration` | Duration format shared by env and config documents | none | config, route_map, control_plane |
| gw `audit` | Sends audited intent and outcome writes to audit | auth, error, internal_http, time, metrics | gateway |
| gw `rate_limit`, `kinds`, `config`, `error`, `health`, `internal_http`, `metrics`, `telemetry` | Leaves and infrastructure | mostly none (`config` → auth, client_ip, duration, rate_limit, gateway; `error` → route_map) | many |
| **control-plane** (service) | Stores and validates the deployment's config, serves feeds | identity (counts), Postgres, `schema/` | gateway, identity |
| cp `api`, `middleware` | HTTP API (plan, apply, revisions, status, feeds) and request logging/auth middleware | apply, served, store, schema, error, telemetry, counts, feed, metrics | main |
| cp `apply` | Checks a config, plans it against the head, writes the revision | plan, store, served, rules, schema, counts, config | api |
| cp `served` | Builds the gateway and identity feed bodies from a checked config | expand, config | api, apply, plan, store |
| cp `plan` | Compares the head's served bodies with the new ones; checks blocked changes | served, expand, schema, counts, config | apply |
| cp `rules`, `expand`, `schema`, `config` | Config validation and expansion | schema, config, expand | apply, plan |
| cp `store` | Postgres storage of revisions and replica status | served | api, apply, feed, main |
| cp `feed`, `counts` | Long-poll feeds; HTTP client for identity's plan counts | store / none | main, api, apply, plan |
| **identity** (service) | Tree of nodes, users, service accounts, members, security policies, keys, invites, built-in RBAC (bindings, groups, custom roles), lifecycle log, access decisions | control-plane (feed), Postgres, optional AuthZEN PDP | gateway, control-plane |
| id `access` | Read/decision plane: gateway admit, AuthZEN evaluation and resource search, outbound AuthZEN PDP client (`pdp.go`), role-to-permission resolution | nodes, feed, internal/*, errors, metrics | main, members, rbac |
| id `rbac` | Layer B role & binding management: bindings, groups, custom roles, permission catalog, membership view (returns 404 on custom-role/permission routes when `authorizer` is configured, and on all RBAC routes when `roles` is omitted) | access, nodes, lifecycle, feed, internal/*, errors, metrics | main, members |
| id `members` | Layer A tenancy: users, members, service accounts, security policies, invites, keys, node creation orchestration | rbac, access, nodes, lifecycle, feed, internal/*, errors, metrics | main |
| id `nodes` | Node tree, slugs, root rate-limit tier sub-resource, purge sweeper, plan counts | lifecycle, feed, internal/*, errors, metrics | main, members, rbac, access |
| id `lifecycle` | Commit-ordered lifecycle event log and admit invalidations feed | errors, internal/dbx, internal/httpx | main, members, rbac, nodes |
| id `feed` | Follows the control plane's identity feed | none | main, members, rbac, access, nodes |
| id `internal/*` | HTTP and DB helpers, ids, audit details, secrets | errors, metrics | members, rbac, access, nodes, lifecycle |
| id infra | config, db, errors, metrics, middleware, telemetry | none (middleware → errors, metrics, telemetry) | everything |
| **audit** (service) | Month-partitioned append-only audit log | Postgres | gateway |
| au `events` | Write, list, and long-poll export audit events | errors, metrics, internal/* | main |
| **schema/** | Config JSON Schemas | none | control-plane (build time) |

## Deliberate boundaries

1. **Standalone services, no shared runtime library.** Each service owns its own Go module or Cargo crate and standalone `Dockerfile` build context (`services/<name>`). Infrastructure packages (`telemetry`, `middleware`, `errors`, `metrics`, `internal/dbx`, `internal/httpx`, `internal/id` in Go; `telemetry.rs` in Rust) stay local to each service rather than living in a shared workspace or external library repo. That keeps Docker builds self-contained, avoids multi-language library release overhead while iterating, and keeps optional siblings (`operator`, `templates`) decoupled. Keep shared behavior aligned via tests and standard-conformance checks when touching it.

2. **The `identity ⇄ control-plane` service cycle.** Identity binds its internal `/health/*` port immediately and waits for the control plane's first snapshot before binding its public port; the control plane queries identity for plan counts. Only identity owns node existence, so this is real ownership rather than a tangle. Boot cannot deadlock because plan counts are queried only when a plan removes a kind or changes a parent (`docs/concepts/config.md#blocked-changes`).
