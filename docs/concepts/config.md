# Config

The deployment's desired state—settings, optional multi-tenant `tenancy` (`kinds`, `roles`, `creator_role`, `custom_roles`, `deletion_grace`, `reserved_slugs`, `policy_claims`), optional external `authorizer`, rate limits, and services—submitted as one config. Each apply sends the whole config to the control plane: a dry run returns the plan, and an apply carries a precondition that rejects stale plans. The control plane validates everything together, writes a revision in Postgres alongside the expanded feed bodies, and serves them to the gateway and identity. It is Plat5's only supported write path for deployment config.

The runtime reads no config files from disk — it accepts JSON or YAML over the control plane's [admin API](../reference/api/control-plane.md). Teams managing config in Git typically use the [`plat5` CLI](https://github.com/plat5dev/cli) (`plat5.yml` plus one file per service); an API client or control UI can call `POST /apply` directly.

## Four-bucket config placement

Plat5 splits configuration into four buckets so portable application design stays in Git and hot-applies through the control plane, while environment wiring and secrets never enter config revisions:

| Bucket | Lives in | Holds | Mutated by |
|---|---|---|---|
| **Customer platform model** | `plat5.yml` + `services/*.yml` (submitted to control plane `POST /apply`) | `permission_separator`, `defaults`, `rate_limits`, optional `authorizer`, optional `tenancy:` (`kinds`, `roles`, `creator_role`, `custom_roles`, `deletion_grace`, `reserved_slugs`, `policy_claims`), declarative `identity:` / `audit:`, and custom `services:` | `plat5 plan` / `plat5 apply` (revisioned in Postgres, hot-reloaded by `gateway` & `identity`) |
| **Operator platform model** | `operator.yml` (if running [Plat5 Operator](https://github.com/plat5dev/operator)) | Staff gateway services, route overrides, and `allow_unlisted_routes` (portable across environments — no secrets or URLs) | Deployed alongside operator |
| **Trust files & process env** | `IDP_CONFIG_FILE`, `AUTH_CONFIG_FILE`, `.env` / `.env.local` | IdP issuers & claim maps, control-plane OIDC trust, DB/Valkey/PDP URLs, `ADMIN_TOKEN`, `UPSTREAM_SIGNING_KEY`, `AUTHORIZER_*`, `AUDIT_MODE`, `RATE_LIMIT_ENABLED`, `CORS_*`, `SECRET_BRAND`, `TRUSTED_PROXIES`, cache TTLs | Deployment runtime / secrets manager (requires restart; outside the config API) |
| **Local dev orchestration** | `plat5.local.yml` (used by `plat5` CLI only) | Laptop-only compose services, ports, plugins, `idp_config` / `operator_idp_config` paths, and custom containers | Local developer workstation |

## What it holds

The control plane holds the deployment's typed, deployment-wide state that changes while the deployment runs. Everything that belongs to a tree (nodes, members, bindings, custom roles, security policies, keys) stays in identity.

| Document | Read by | Contract |
|----------|---------|----------|
| Settings: `permission_separator`, `defaults` | gateway | [settings](../reference/config/plat5-yml.md#settings) |
| `tenancy` (`kinds`, `roles`, `creator_role`, `custom_roles`, `deletion_grace`, `reserved_slugs`, `policy_claims`) | gateway, identity | [tenancy](../reference/config/plat5-yml.md#tenancy) |
| `authorizer` | gateway, identity | [authorizer](../reference/config/plat5-yml.md#authorizer) |
| `rate_limits` | gateway | [rate limits](../reference/config/plat5-yml.md#rate-limits) |
| Built-in `identity` and `audit` | gateway | [built-in services](../reference/config/plat5-yml.md#built-in-services) |
| `services` | gateway, operator (`GET /internal/services`) | [services](../reference/config/services.md) |

Each document has a published schema ([below](#schema)), and the [rules at apply](#validation-at-apply) check them together. There is no free-form key. Both `tenancy` and `authorizer` are optional: omit `tenancy` for a user-first deployment (with or without an external `authorizer`); when `tenancy` is present, `tenancy.kinds` is required and the deployment must specify at least one of `tenancy.roles` + `tenancy.creator_role` or top-level `authorizer`. Everything else is optional.

The boundary between **process env / trust files** and **control-plane config** is the security boundary: process env holds per-instance infrastructure wiring, secrets, boot-time plumbing, and IdP trust anchors; control-plane config holds the declarative platform model shared across replicas.

| Kept in process env / trust files | Why |
|---------------------|-----|
| Wiring and module switches: URLs, ports, `AUDIT_MODE` / `AUDIT_URL`, `RATE_LIMIT_ENABLED` / `VALKEY_URL`, `AUTHORIZER_URL` | Infrastructure plumbing needed to boot and connect services, and outside the config API so an admin token can't weaken audit, rate limiting, or policy enforcement ([audit](audit.md#on-and-off), [gateway](../reference/gateway.md#rate-limits)) |
| Secrets: `ADMIN_TOKEN`, `AUTH_CONFIG_FILE`, `UPSTREAM_SIGNING_KEY`, `AUTHORIZER_TOKEN` | Credentials never live in config revisions |
| IdP trust anchors and claim mappings: `IDP_CONFIG_FILE` or single-issuer `AUTH_ISSUER`, `AUTH_JWKS_URI`, `AUTH_ALLOWED_AUDIENCES`, `AUTH_SUBJECT_CLAIM`, `AUTH_NAME_CLAIMS`, `AUTH_EMAIL_*`, `AUTH_SCOPE_CLAIM` | Trust root for authentication; kept outside the config API |
| Environment plumbing: `CORS_ALLOWED_ORIGINS`, `CORS_ALLOWED_HEADERS`, `SECRET_BRAND`, `ADMIT_CACHE_TTL`, `ADMIT_NEGATIVE_CACHE_TTL`, `TRUSTED_PROXIES` | Per-environment or boot-time runtime parameters (e.g. `localhost` vs production origins; changing `SECRET_BRAND` invalidates minted keys) |
| Per-tree data | Owned by identity's API and Postgres |

## The config shape

The control plane validates and stores one object (`schema/config.json`): top-level settings (`permission_separator`, `defaults`), optional `authorizer`, optional `tenancy` (`kinds`, `roles`, `creator_role`, `custom_roles`, `deletion_grace`, `reserved_slugs`, `policy_claims`), optional `rate_limits`, declarative `identity` and `audit` blocks, and `services` as a map of service name to service.

```yaml
tenancy:
  deletion_grace: 30d
  reserved_slugs: [new, settings, api, admin]
  kinds: { … }
  roles: { … }       # optional when top-level authorizer: { mode: authzen } is set
  creator_role: admin
rate_limits: { … }
identity: true     # expanded natively by the control plane (or object with url/exclude/overrides)
audit: true        # expanded natively by the control plane
services:
  api:
    url: http://api:3000
    scopes:
      project:
        upstream_prefix: /projects/{project.id}
        routes: [ … ]
```

**The config is the whole desired state.** Each apply replaces everything: a service missing from `services` is removed, and the plan shows it. There is no per-document or per-service write, because rules tie kinds, roles and routes together.

The config is parsed strictly at apply and dry run: any unknown key is **422**. Historical revisions returned by `GET /config` and `GET /revisions/{rev}` are returned as stored so operators can still inspect or roll back revisions written by an older version.

Identity's and audit's public routes are declared via top-level `identity:` and `audit:` (`true`, `false`, or an options object with `url`, `timeouts`, `max_body_bytes`, `exclude`, and `overrides`) and expanded natively by the control plane at plan/apply time. Any `(method, path)` declared in your own `services:` automatically takes precedence over the matching built-in route ([built-in services](../reference/config/plat5-yml.md#built-in-services)).

## Validation at apply

The control plane is the one validator: it checks the schema, then these rules, on every apply. The gateway and identity trust what it serves and don't check it again. Each error names the field path, such as `services.api.scopes.project.routes[2].path` or `tenancy.kinds.project.parent`.

1. When `tenancy` is present, `tenancy.kinds` is non-empty, every `parent` is a kind, and there are no cycles. Kind names are lowercase identifiers and not `public`, `member` or `user`.
2. Authorization rules:
   - **When `tenancy` is omitted:** `authorizer` is optional. If `authorizer` is set, `authorizer.roles_property` and `authorizer.require_roles` are forbidden (they require `tenancy.roles`).
   - **When `tenancy` is present:** at least one of `tenancy.roles` or `authorizer` is declared:
     - **`tenancy.roles` only** (built-in RBAC): `tenancy.creator_role` is required and `tenancy.custom_roles` is allowed.
     - **`authorizer` + `tenancy.roles`**: `tenancy.creator_role` is required, `tenancy.roles.*.permissions` and `tenancy.custom_roles` are forbidden, `authorizer.roles_property` (default `roles`) cannot collide with `root_id` or `member_type`, and `authorizer.require_roles` (default `false`) is allowed.
     - **`authorizer` only** (full external): `tenancy.creator_role`, `tenancy.custom_roles`, `authorizer.roles_property`, `authorizer.require_roles`, and `tenancy.kinds.*.bind_creator` are forbidden.
   Whenever `tenancy.roles` is declared, every `bindable_at` kind (on roles and, in built-in RBAC mode, `tenancy.custom_roles.permissions` metadata) exists, every role in `includes` exists without cycles, and `creator_role` is bindable at every kind.
3. Every route's scope is a declared kind, `user` or `public`, and its path, methods, `permissions`, `credential_permissions`, `require_jwt`, `resource`, and upstream follow the [route rules](../reference/config/services.md#validation).
4. Route `resource: { type, id }` templates require top-level `authorizer` and policy `permissions` (never `any_member`), and every `{placeholder}` in `resource.id` must exist in the route's scope/path (`{user.id}` and route `{param}`s on `scope: user`; `{<kind>.id}` and route `{param}`s on `scope: <kind>`).
5. No two routes, in one service or across services, have the same method and shape ([route matching](../reference/config/services.md#matching)), and `services` cannot declare entries named `identity` or `audit` (use top-level `identity:` / `audit:` instead). No route matches `/access/routes`, where the gateway answers [route checks](../reference/gateway.md#route-checks), in any method.
6. Every policy `defaults.rate_limit` names is in `rate_limits` and has no `count_at`. Every route's `rate_limit` names a policy in `rate_limits`, and a policy's `count_at` is the route's kind or an ancestor.

A role may grant any permission, whether or not a route requires it (a service can check permissions via identity's evaluation API), and a route may require one no role grants (accessible only to `"*"` roles).

A kind with nodes can't be removed or change parent: those are [blocked](#blocked-changes) at plan time. Shape errors (a malformed duration, a reserved slug that isn't a slug, an unknown key) are reported by the [schema](#schema) before these run.

## Schema

One JSON Schema per document, and `schema/config.json` for the whole config, in `schema/` and served at `GET /schema` (no token required). It is the single definition of each document's shape, used by the control plane on every apply and by clients for offline validation.

## Plan and apply

Two calls on one endpoint (`POST /apply`). A dry run computes the plan and writes nothing; an apply recomputes the same plan and writes it only if its precondition holds. The server keeps no stored plans.

```
POST /apply?dry_run=true
{ "tenancy": { "kinds": {…}, "roles": {…}, "creator_role": "admin" }, …, "services": {…} }
→ 200 the plan

POST /apply
{ "tenancy": { "kinds": {…}, "roles": {…}, "creator_role": "admin" }, …, "services": {…},
  "expect": { "revision": 41 } }
→ 200 { "revision": 42, "summary": {…} }
```

A dry run ignores `expect`. The apply recomputes the plan and fails with **409** `PLAN_STALE` if anyone applied since the dry run, so a stale plan never lands.

### The plan

```json
{
  "revision": 41,
  "summary": { "add": 1, "change": 3, "remove": 0, "blocked": 1 },
  "changes": [
    { "op": "add", "what": "kind", "name": "environment",
      "after": { "parent": "project", "path": "/envs/{environment}", "list_permission": "environment:read" } },
    { "op": "remove", "what": "kind", "name": "folder",
      "before": { "parent": "organization", "path": "/folders/{folder}", "list_permission": "folder:read" },
      "blocked": { "reason": "kind_not_empty", "in_the_way": { "nodes": 3, "sample": ["01jbx…"] } } },
    { "op": "change", "what": "role", "name": "admin",
      "before": { "bindable_at": ["organization", "project", "folder"] },
      "after": { "bindable_at": ["organization", "project", "environment"] } },
    { "op": "change", "what": "role", "name": "developer",
      "before": { "permissions": ["project:read"] }, "after": { "permissions": ["project:read", "project:write"] } },
    { "op": "change", "what": "service", "name": "identity",
      "routes": [
        { "op": "add", "method": "GET", "path": "/orgs/{organization}/projects/{project}/envs",
          "after": { "scope": "project", "upstream": "/nodes/{project.id}/children/environment", "permissions": "any_member", "rate_limit": ["standard"] } }
      ] }
  ]
}
```

Changes are ordered kinds, settings, roles, authorizer, rate limits, services, then by name.

- `revision` is the config revision the plan was made against, `0` before the first apply. The apply sends it back as `expect.revision`.
- `what` is `kind`, `setting` (`deletion_grace`, `reserved_slugs`, `policy_claims`, `defaults`, `creator_role`, or `custom_roles`), `role`, `authorizer`, `rate_limit`, or `service`. `op` is `add`, `change` or `remove`.
- `before` and `after` show what changed, field by field: `before` comes from what readers are served now (the head's stored bodies); `after` is the new config expanded by the running control plane. After an upgrade, a plan of unchanged config shows exactly what the new version would serve differently ([upgrading](#upgrading)).
- A service line lists its `routes`, expanded as the gateway will match them, each with its own `op`, `before` and `after`.
- `summary` counts lines. A `blocked` line counts only in `blocked`, and any `blocked` line stops the whole apply.

### Blocked changes

| Change | Blocked while |
|--------|---------------|
| A kind removed | It has nodes |
| A kind's parent changed | It has nodes |

This counts every non-purged node of that kind, including soft-deleted ones, so deleted nodes stay restorable through their grace period. The blocked line reports the count and up to five sample ids. Delete them through the node routes and wait for purge before removing or reparenting the kind.

Identity supplies the counts ([`reference/api/internal.md`](../reference/api/internal.md#plan-counts)), queried only when a plan removes a kind or changes a parent. Plans that do neither never call identity, so a fresh stack's first apply works before identity is running.

Everything else is safe:

| Change | Effect |
|--------|--------|
| Kind added | Its nodes can be created at once, through the routes the config gives it |
| `deletion_grace` changed | Applies to new deletes only: identity stores `purge_after` on each node when it's deleted ([lifecycle](lifecycle.md#deleting-restoring-and-purging)) |
| Role added, changed or removed; a kind added to or dropped from `bindable_at` | Bindings keep the role's name. A role that's gone, or not bindable at that kind, grants nothing, and grants again if a role with that name comes back. Don't reuse a removed role's name for something else |
| Service or route added, changed or removed | A removed service's routes stop matching; its data stays in the service |
| `defaults` or a reserved slug changed | Take effect on the readers' next poll |

A kind renamed reads as a remove plus an add. Tightened rules (a new reserved slug) apply to new values only: a node whose slug became reserved keeps it.

### Preconditions

| Apply sends | Refused when | Response |
|-------------|--------------|----------|
| `expect.revision`, always | The config revision isn't that one: someone applied since the dry run | **409** `PLAN_STALE` |
| — | The recomputed plan has a `blocked` line | **422** |

`details` names the precondition and the current value. Nothing is written; dry-run again. The first apply of a deployment sends `expect.revision: 0`.

## Revisions

Each apply writes one revision, in one Postgres transaction, with the plan's summary. A revision stores:

- **the source**: the whole config as sent, for readback and rollback;
- **the served bodies**: the gateway's feed and identity's feed, expanded, with defaults filled in.

A revision means the same thing to every reader: the feeds serve its stored bodies without re-expanding them, so a control-plane upgrade never silently alters what gateways serve for an existing revision. An apply with no changes writes nothing and returns the current revision. Revisions are kept, and there is no separate restore endpoint: to roll back, fetch an older revision (`GET /revisions/{rev}`) and apply it through the same plan.

The current revision is the **head**. Writes are serialized on it, so head order is commit order, and readers long-poll it.

A fresh deployment has no config: identity and the gateway wait for the first apply, which goes through the same plan as every later change.

## How a change reaches readers

The gateway and identity long-poll the control plane's feeds ([`reference/api/internal.md`](../reference/api/internal.md#control-plane-feeds)), so an apply reaches every replica within about a second. Each feed serves the head's stored body: the control plane expanded every service's routes at apply, and the gateway parses the feed and builds its route table, nothing more.

| | Gateway | Identity |
|--|--|--|
| Boot | Binds `/health/*` immediately (`ready` is **503** until first snapshot and JWKS load); public routes answer **503** until the first snapshot arrives | Binds `/health/*` immediately (`ready` is **503** until Postgres and the first snapshot load); public port binds once the first snapshot arrives |
| Running | Long-polls; swaps routes, kinds, and rate limits whole on each change | Long-polls; swaps settings, kinds and roles whole on each change |
| Control plane down | Keeps serving the last snapshot | Keeps serving the last snapshot |
| A snapshot it can't parse or build | Keeps the current one, logs, counts it, and reports the refusal and its reason on its next poll | Keeps the current one, logs, moves its cursor past it, and reports the refusal and its reason on its next poll |

Each gateway and identity replica reports the revision it loaded, or the one it refused and why, on every long poll, so the control plane knows where each replica stands ([`reference/api/control-plane.md`](../reference/api/control-plane.md#reader-status)).

A reader never treats "nothing loaded" as an empty state: no routes would answer **404** for everything, and no roles would grant nothing to everyone.

## Upgrading

Upgrade the gateway with or before the control plane, then plan and apply. A new control plane serves the stored bodies as they are, so nothing changes for readers until then. A plan on unchanged config shows what the new version expands differently; an empty plan writes nothing. A body a newer control plane writes can be one an older gateway can't build: that gateway refuses it, keeps its last snapshot, and reports why, until it's upgraded. Steps: [rolling upgrades and rollbacks](../guides/deploy.md#rolling-upgrades-and-rollbacks).
