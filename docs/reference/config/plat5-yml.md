# `plat5.yml` reference

The root deployment configuration applied to the control plane: settings, optional multi-tenant `tenancy:` (`kinds`, `roles`, `creator_role`, `custom_roles`, `deletion_grace`, `reserved_slugs`, `policy_claims`), optional external `authorizer`, rate limits, declarative built-in `identity` / `audit` routes, and your services. Concept: [config](../../concepts/config.md). Service route definitions: [services](services.md). Control-plane Admin API OIDC auth: [control-plane auth](control-plane-auth.md).

> **IDE authoring schema:** Point your editor (VS Code YAML, JetBrains, YAML Language Server) at [`schema/plat5-file.json`](../../../schema/plat5-file.json) (`https://plat5.com/schema/plat5-file.json`). It matches `schema/config.json` while allowing top-level `services` to be either a list of relative service YAML file paths (such as `["services/api.yml"]`) or an inline service map.

## Settings

Deployment-wide settings beside `tenancy`, `authorizer`, `rate_limits`, and `services`. All fields here are optional.

```yaml
permission_separator: ":"
defaults:
  rate_limit: [standard]
  timeouts: { connect: 10s, read: 30s }
  max_body_bytes: 10485760
```

| Field | Rule |
|-------|------|
| `permission_separator` | Separator joining permission segments in built-in `identity` and `audit` routes (`:` default, or `_`, `.`, `-`). Example: `:` produces `organization:read`, `_` produces `organization_read` |
| `defaults` | What a route or service gets for a field it leaves out |
| `defaults.rate_limit` | One or more policies from `rate_limits` (single policy name or list), unique, none with `count_at`: what a route without `rate_limit` uses, and what the gateway counts `/access/routes` against ([on a route](#on-a-route)). Omitted: routes without `rate_limit` are unlimited |
| `defaults.timeouts` | `{ connect, read }`, each a duration. Default `10s` and `30s` |
| `defaults.max_body_bytes` | The largest request body the gateway forwards, in bytes. Default `10485760` (10 MiB) |

A route's own `rate_limit`, and a service's own `timeouts` and `max_body_bytes`, override these ([services](services.md#service-fields)).

IdP trust anchors and claim mappings (`IDP_CONFIG_FILE` or single-issuer `AUTH_*`) and module switches (`AUDIT_MODE`, `RATE_LIMIT_ENABLED`) live in the gateway's environment ([`reference/env.md`](../env.md#gateway)), never in control-plane config revisions.

## Tenancy

Optional multi-tenant tree configuration (`tenancy:`). Omit `tenancy:` for a user-first deployment without multi-tenant trees (`scope: user` and `scope: public` routes only, optionally backed by top-level `authorizer`). When `tenancy:` is set, `tenancy.kinds` is required and the deployment must configure at least one of `tenancy.roles` or top-level `authorizer`.

```yaml
tenancy:
  deletion_grace: 30d
  reserved_slugs: [new, settings, api, admin]
  policy_claims: [acr, amr]
  kinds: { … }
  roles: { … }
  creator_role: admin
```

| Field | Rule |
|-------|------|
| `tenancy.deletion_grace` | How long a deleted node stays restorable before it's purged. One value for every kind. A duration: a whole number and `s`, `m`, `h`, or `d` (`30d`, `12h`). Default `30d`. A change applies to new deletes only |
| `tenancy.reserved_slugs` | Slugs no node may take, deployment-wide |
| `tenancy.policy_claims` | Logical JWT claim keys (exact top-level key or dot-separated path, e.g. `amr`, `acr`, `org.sso`, `https://app.example/roles`, `cognito:groups`) extracted by the gateway for root security policy `required_idp_claims` checks. Identity rejects `required_idp_claims` keys not listed here. Applies to JWTs only; set `allow_personal_keys: false`, `allow_member_keys: false`, and/or `allow_service_account_keys: false` on the root security policy to restrict API keys as well |
| `tenancy.kinds` | Required when `tenancy` is set ([kinds](#kinds)) |
| `tenancy.roles`, `tenancy.creator_role`, `tenancy.custom_roles` | Built-in RBAC or Plat5-managed roles forwarded to `authorizer` ([roles](#roles)) |

### Kinds

The tree's levels under `tenancy.kinds`. Every node in identity is one of these kinds. Concept: [the model](../../concepts/model.md).

```yaml
tenancy:
  kinds:
    organization:
      path: /orgs/{organization}
      list_permission: organization:read
    project:
      parent: organization
      path: /projects/{project}
      list_permission: project:read
    environment:
      parent: project
      path: /envs/{environment}
      list_permission: project:read   # listed to whoever can read its project
```

| Field | Rule |
|-------|------|
| kind name | Lowercase identifier, `[a-z][a-z0-9_]*`, max 32. Not `public`, `member`, or `user`. Names the kind in route scopes, path params, placeholders (`{project.id}`), headers (`X-Plat5-Project-Id`), events (`kind: project`), and audit. Fixed once nodes exist: a rename reads as a remove plus an add |
| `parent` | The one kind a node sits under. Omitted for a root |
| `path` | Required. The kind's piece of every public path: `/<collection>/{<kind name>}`, such as `/projects/{project}`. The collection has the slug shape. Plat5 joins the pieces root first, so a project's routes sit under `/orgs/{organization}/projects/{project}` |
| `list_permission` | Required. The permission that shows a node of this kind in a list, live or deleted ([lists](../../concepts/access.md#lists)) |
| `bind_creator` | Whether creating a node of this kind binds its creator with the subtree's effective creator role (`kinds.<root>.creator_role`, falling back to top-level `creator_role`) when `roles` is configured (forbidden when `authorizer` is configured without `roles`, [assigning](../../concepts/access.md#assigning)). Default `true`. On a root kind, a caller with `X-Plat5-User-Id` always gets a member in the new tree |
| `creator_role` | Optional, root kinds only (forbidden on child kinds and when `authorizer` is configured without `roles`). Overrides top-level `creator_role` for this root and all descendant kinds whose `bind_creator` is `true`; must be bindable at every such kind in the root's subtree |

Plat5 derives no permission names from a kind: routes name theirs literally. A kind reached through another kind's permissions says so in its routes and its `list_permission`, as `environment` does above with `project:*`.

Each kind has one chain of kinds, so each node has one public path. Slugs are unique only within their parent, which is why the pieces nest in parent order. The kind's param, `{project}`, takes a slug or an id; it never reaches a service. Slug shape, uniqueness, and reuse are fixed rules, not config ([`concepts/model.md`](../../concepts/model.md#ids-and-slugs)).

### Roles

What each role grants and where it can be bound under `tenancy.roles`. Concept: [access](../../concepts/access.md#roles-and-bindings). Identity follows each change without a restart.

```yaml
tenancy:
  roles:
    admin:
      permissions: ["*"]
      bindable_at: [organization, project, environment]
    member:
      permissions: [organization:read]
      bindable_at: [organization]
    developer:
      includes: [member]
      permissions: [project:read, project:write, project:bindings:read]
      bindable_at: [organization, project, environment]
    viewer:
      includes: [member]
      permissions: [project:read]
      bindable_at: [organization, project, environment]
  creator_role: admin
```

An example role set for `organization > project > environment`, where an environment's routes require `project:*` permissions and its `list_permission` is `project:read`. It's honest about grants: whoever holds `bindings:write` can grant any role, so the one role that holds it is `admin`, with `*`. `admin` also shapes the tree, creating and deleting projects and environments; `developer` and `viewer` work inside it.

| Field | Rule |
|-------|------|
| `roles` | Map of slug → role. At least one role |
| `creator_role` | Default role bound to the creator of a node where `bind_creator` is `true` (forbidden when `authorizer` is configured without `roles`). Required whenever `roles` is configured unless every root whose subtree binds creators declares its own `kinds.<root>.creator_role`. Must be bindable at every `bind_creator: true` kind that does not inherit a per-root `kinds.<root>.creator_role` override |
| `custom_roles` | Optional. Enables root-scoped custom roles managed through identity's API alongside predefined roles (`true`, or `{ permissions: { … } }` with catalog metadata and guardrails). Default `false`. Forbidden when `authorizer` is set |
| `custom_roles.permissions` | Optional map of permission → metadata (`description`, `bindable_at`, `assignable`) augmenting the permission catalog derived from routes, kinds, and predefined roles |

### Role fields

| Field | Rule |
|-------|------|
| slug | `[a-z][a-z0-9:._-]*`, max 64. Starts with a letter so predefined slugs never collide with custom role ULIDs. Opaque to Plat5 |
| `display_name` | Optional human-readable name returned by identity's roles API. Defaults to the role slug when omitted |
| `description` | Optional human-readable description returned by identity's roles API |
| `permissions` | `[a-z0-9:._-]+`, max 64 chars, unique, max 64 permissions. `["*"]` grants every permission; `*` is valid only alone. Forbidden when `authorizer` is configured, where the external PDP evaluates role permissions |
| `includes` | Other roles included by this role, transitively. Without `authorizer`, this unions their permissions; with `authorizer`, the included role slugs are added to the resolved roles sent to the PDP. `bindable_at` stays the role's own |
| `bindable_at` | Required. The kinds this role can be bound at |

### Custom role permission metadata

Under `custom_roles.permissions.<name>`:

| Field | Rule |
|-------|------|
| `description` | Optional human-readable description shown by the permissions catalog API |
| `bindable_at` | Optional kinds where custom roles holding this permission may be bound. Omitted allows any kind |
| `assignable` | Whether root custom roles may include this permission. Default `true` |

A role grants its own `permissions` plus those of every role it includes. An included role that isn't in `roles`, or a cycle of includes, is **422**. A role may grant any permission, whether or not a route requires it: a service can check a permission no route names through identity's [evaluation API](../api/internal.md#access-evaluation), and a misspelt one grants nothing.

Joining a root optionally binds a role stated on the add or invite, so default-deny below the root is the role you give new members: with `member` above, org members see no projects until a role is bound at a project, or at the org for all of them.

Built-in identity routes enabled by `identity: true` ([default permissions](#default-permissions)) check `<kind>:read`, `<kind>:write`, `<kind>:delete`, and `<kind>:bindings:read` / `<kind>:bindings:write`. In particular, listing members (`GET /<roots>/{root}/members`), bindings, groups, service accounts, and security policy requires `<kind>:bindings:read`, so a role with only `<kind>:read` cannot call them unless you grant `<kind>:bindings:read` or override the route in `identity.overrides` (for author/assignee display names, any member can call `POST /<roots>/{root}/members/lookup`).

The rules that tie roles to kinds and routes are checked at apply ([`concepts/config.md`](../../concepts/config.md#validation-at-apply)). Removing a role, or dropping a kind from its `bindable_at`, is safe: bindings keep the name and grant nothing, and grant again if a role with that name comes back. Don't reuse a removed role's name for something else.

When `custom_roles` is enabled (`custom_roles: true` or `custom_roles: { permissions: { … } }`), each root can also define its own ULID-keyed custom roles through identity's API ([`reference/api/identity.md`](../api/identity.md#roles)). Custom roles coexist with predefined roles and can hold any assignable permission from the catalog (never `*`). Use `custom_roles.permissions` to add descriptions, restrict `bindable_at` kinds, or exclude specific permissions from custom roles with `assignable: false`.

## Authorizer

Optional external **OpenID AuthZEN 1.0** policy decision point (PDP) such as Topaz, Cerbos, OpenFGA (with AuthZEN adapter), or a custom PDP.

Authorization in Plat5 composes cleanly across user-first and multi-tenant deployments:

- **User-first without `authorizer`** (`tenancy` omitted, `authorizer` omitted) — pure core runtime: JWT/API key auth, `credential_permissions` narrowing, `require_jwt`, rate limits, upstream signing, and audit.
- **User-first with `authorizer`** (`tenancy` omitted, `authorizer: { mode: authzen }`) — edge record-level AuthZEN enforcement on `scope: user` routes declaring `resource: { type, id }` + `permissions` (`subject: { type: "user", id: "<user_id>" }`).
- **`tenancy.roles` only** — `tenancy.roles` (with `permissions`) + `tenancy.creator_role`. Plat5 stores role bindings and evaluates decisions.
- **`authorizer` + `tenancy.roles`** — `authorizer` + `tenancy.roles` (with `bindable_at` and optional `includes`, **no** `permissions`, **no** `custom_roles`) + `tenancy.creator_role`. Plat5 stores bindings, groups, invites, and `creator_role`, resolves the member's roles at the target node, and delegates policy evaluation to the external AuthZEN PDP (such as Cerbos or OPA).
- **`authorizer` + `tenancy` without `roles`** — no `roles`, `creator_role`, `custom_roles`, `roles_property`, `require_roles`, or `kinds.<k>.bind_creator`. The external PDP (such as Topaz, OpenFGA, or SpiceDB) owns both assignments/relationships and decisions.

In all configurations, Plat5 handles authentication, admission, credential narrowing, rate limiting, upstream signing, and audit.

Runtime PDP wiring (`AUTHORIZER_URL`, `AUTHORIZER_TOKEN`, `AUTHORIZER_TIMEOUT`, `AUTHORIZER_CACHE_TTL`, `AUTHORIZER_NEGATIVE_CACHE_TTL`) belongs to the gateway and identity process environment ([`reference/env.md`](../env.md)), never control-plane config revisions.

```yaml
# External PDP owning assignments and policy (user-first or multi-tenant, e.g. Topaz / OpenFGA)
authorizer:
  mode: authzen

# External PDP with Plat5-stored `tenancy.roles` (e.g. Cerbos)
authorizer:
  mode: authzen
  roles_property: cerbos.roles
  require_roles: true
```

| Field | Rule |
|-------|------|
| `authorizer` | External OpenID AuthZEN 1.0 PDP configuration. Works standalone (user-first without `tenancy`, or full-external `tenancy`) or combined with `tenancy.roles` + `tenancy.creator_role` (without `permissions` or `custom_roles`) |
| `authorizer.mode` | External authorization protocol. Currently only `authzen` (OpenID AuthZEN 1.0) |
| `authorizer.roles_property` | Optional property key inside AuthZEN `subject.properties` where Plat5 places the member's resolved role slugs on tree routes when `authorizer` is combined with `tenancy.roles`. Defaults to `roles`. Example: `cerbos.roles` produces `{"cerbos.roles": [...]}`. Valid only when `tenancy.roles` is configured; cannot collide with `root_id` or `member_type` |
| `authorizer.require_roles` | Optional adapter guardrail on tree routes when `authorizer` is combined with `tenancy.roles`. Default `false`: Plat5 always calls the AuthZEN PDP even when the member holds no roles at the node. Set `true` for PDPs (such as Cerbos) whose schema rejects empty role lists; Plat5 then denies locally without calling the PDP when resolved roles are empty. Applies strictly to `scope: <kind>` routes (never `scope: user`). Valid only when `tenancy.roles` is configured |

### Record-level resources

On `scope: <kind>` routes, the gateway defaults to checking the scope node (`{ "type": "<scope_kind>", "id": "<leaf_node_id>" }`) unless `resource: { type, id }` is set. On `scope: user` routes, declaring both `resource: { type, id }` and `permissions` enables record-level AuthZEN enforcement at the edge:

| Field | Rule |
|-------|------|
| `type` | AuthZEN `resource.type` name (e.g. `todo`, `document`) |
| `id` | AuthZEN `resource.id` template (e.g. `{todo_id}`, `{user.id}`, or `{project.id}:{doc_id}`) |

```yaml
# scope: user
- path: /todos/{todo_id}
  resource: { type: todo, id: "{todo_id}" }
  methods:
    GET:    { permissions: todos_read }
    PATCH:  { permissions: todos_write }
    DELETE: { permissions: todos_delete }
```

### Wire contract

Plat5 calls `POST {url}/access/v1/evaluation` for a single action and `POST {url}/access/v1/evaluations` for multi-permission OR routes (`evaluations_semantic: "permit_on_first_permit"`), `POST /access/routes` UI checks, and identity node-list filtering (`evaluations_semantic: "execute_all"`).

- **Subject (kind routes):** `{ "type": "member", "id": "<member_id>", "properties": { "root_id": "<root_id>", "member_type": "user" | "service_account" } }`. When `tenancy.roles` is also configured, Plat5 places the member's resolved role slugs at `roles_property` (default `roles`), and short-circuits empty roles to deny only when `require_roles: true` is opted in.
- **Subject (user routes):** `{ "type": "user", "id": "<user_id>" }` (no `properties`; never carries `root_id`, `member_type`, or `roles_property`).
- **Resource (kind routes):** Defaults to `{ "type": "<scope_kind>", "id": "<leaf_node_id>" }` (or the route's `resource: { type, id }` template filled with resolved IDs and route params), with `properties` carrying `root_id`, `<kind>_id` for each chain node, and `nodes`.
- **Resource (user routes):** `{ "type": "<resource.type>", "id": "<expanded resource.id>" }` (no `properties`).
- **Action:** Each permission in the route's `permissions` (for kind list filtering in identity, the kind's `list_permission`). Gateway requests also include `action.properties: { "method": "<HTTP_METHOD>", "route": "<route_template>" }`.
- **Context:** Gateway requests include `client_ip`, `request_id`, and matched route `params`.
- **Fail closed:** Timeouts, transport errors, HTTP redirects, non-2xx responses, or invalid JSON return **503** `SERVICE_UNAVAILABLE`. A `decision: false` takes the same uniform **403** path (and failed-auth IP limiter) as built-in RBAC.
- **Credential narrowing:** If a key or JWT has narrowed permissions, only actions permitted by that credential can succeed; an external PDP can never widen a narrowed credential.
- **Caching:** `AUTHORIZER_CACHE_TTL` and `AUTHORIZER_NEGATIVE_CACHE_TTL` default to `0s` (immediate consistency, no cache). Set short TTLs (for example `2s`–`5s`) on high-traffic read endpoints when a few seconds of staleness is acceptable.

## Rate limits

Optional named policies shared by every route that names them. How the gateway enforces them (and how to turn rate limiting off with `RATE_LIMIT_ENABLED=false`): [`reference/gateway.md`](../gateway.md#rate-limits).

```yaml
rate_limits:
  standard:      { requests: 60, window: 60s }
  evals-project: { requests: 100, window: 1s, count_at: project }
  evals-org:     { requests: 300, window: 1s, count_at: organization }

defaults:
  rate_limit: [standard]
```

```yaml
# a route in a service definition
- path: /subscribers/{subscriber_id}/entitlements/check
  methods:
    POST: { permissions: check, rate_limit: [evals-project, evals-org] }
```

| Field | Rule |
|-------|------|
| `rate_limits` | Map of policy name → policy |
| policy name | `[a-z0-9:._-]+`, max 64. No name is special |
| `requests` | Required. Greater than 0 |
| `window` | Required. Fixed window length as a duration (`60s`, `1m`) |
| `count_at` | Optional. A kind: everyone at that kind's node shares one budget. Omitted: each caller has their own budget at the route's node |
| `tiers` | Optional. Map of opaque root `rate_limit_tier` name to `{ requests, window }` overrides. Used on kind routes when the resolved root carries a matching tier; falls back to the policy's base `requests` and `window` |

### On a route

A route's `rate_limit` accepts a single policy name (shorthand for `[name]`) or a list. When omitted, the route inherits `defaults.rate_limit` ([settings](#settings)), or is unlimited if `defaults.rate_limit` is unset. Set `rate_limit: false` to opt a route out of `defaults.rate_limit`.

Each policy `defaults.rate_limit` names must have no `count_at`: defaults apply to routes in every scope, and `user` or `public` routes have no node to count at (**422** otherwise).

Every route that names a policy shares its bucket: two routes, in one service or two, share a limit by naming the same policy. Separate budgets with the same numbers are two policies.

All policies on a route are checked together and incremented only if every one passes, so a rejected request spends nothing from the others. `X-RateLimit-*` headers report the tightest policy (fewest requests remaining), and **429** carries the longest `Retry-After` among exceeded policies.

### Buckets

| Policy | Route scope | One bucket per |
|--------|-------------|----------------|
| No `count_at` | A kind | Policy, the route's node, and the caller's member: each caller has their own budget at that node, so one busy caller can't spend another's |
| `count_at: <kind>` | A kind | Policy and the node of that kind in the chain: everyone in it shares one budget |
| No `count_at` | `user` | Policy and the caller's user id |
| No `count_at` | `public` | Policy and the client IP |
| Each policy `defaults.rate_limit` names | `POST /access/routes` | Policy and the credential (a key's hash, or a JWT's issuer and subject): [gateway](../gateway.md#rate-limits) |

`count_at` must be the route's kind or an ancestor, and only on routes in a kind scope (**422** otherwise). A `count_at: project` bucket means a sandbox project can't spend a live project's budget; a `count_at: organization` bucket caps the org as a whole. A route can carry both.

Fixed window: the first increment opens the window; the key's TTL is `window`. Counters live in Valkey under a fixed Plat5 key prefix (`VALKEY_KEY_PREFIX`), so a Valkey shared with other software is safe. When Valkey is unreachable or times out, rate limiting fails open (requests are allowed and `X-RateLimit-*` headers are omitted) and resumes automatically once Valkey recovers. When `RATE_LIMIT_ENABLED=false` on the gateway, `rate_limits` and route `rate_limit` fields are still accepted at apply and ignored at request time.

## Built-in services

Declarative top-level `identity:` and `audit:` blocks in `plat5.yml` expose Plat5's built-in `identity` and `audit` service APIs through the gateway. The control plane expands them natively at plan/apply time from your optional `tenancy` block, authorization mode (`tenancy.roles` / `authorizer`), and top-level `permission_separator` — no route generation step or separate `services/identity.yml` / `services/audit.yml` files are required. When `tenancy:` is omitted, `identity: true` expands only the core user profile and personal API key routes (`/user`, `/user/keys`, `/user/keys/{key_id}`), and `audit: true` expands only `GET /user/audit-events`.

### Syntax

```yaml
# Simplest form — default internal URLs (http://identity:3000, http://audit:3002)
identity: true
audit: true

# Or customize URL, timeouts, max_body_bytes, exclusions, or per-route overrides:
identity:
  url: http://identity:3000
  timeouts: { connect: 5s, read: 30s }
  max_body_bytes: 1048576
  exclude:
    - "DELETE /orgs/{organization}"
  overrides:
    "GET /orgs/{organization}/members":
      permissions: organization:read
    "POST /orgs":
      rate_limit: [strict]
```

- Set `identity: false` or omit it to keep identity's API private (not exposed at the gateway). Same for `audit:`.
- Default URLs when `true` (or when `url` is omitted in the object form): `http://identity:3000` and `http://audit:3002`.
- `exclude` and `overrides` key routes by `"<METHOD> /public/path"` matched by HTTP method and path shape (param names need not match). Each selector must match a generated route (**422** otherwise).
- **Automatic user-service precedence:** Any `(method, path)` declared in your own `services:` automatically replaces the matching built-in `identity` or `audit` route with no collision error — use this to wrap lifecycle routes like `POST /orgs` or `DELETE /orgs/{organization}/projects/{project}` with custom business logic ([write a service](../../guides/write-a-service.md#wrapping-identity-routes-for-custom-orchestration)).
- Built-in routes inherit `defaults.rate_limit`, `defaults.timeouts`, `defaults.max_body_bytes`, and the HTTP method audit defaults (except `POST /{root}/members/lookup`, which defaults to `audit: false`). Inspect every expanded route and its permissions with `plat5 routes list` (which reads `POST /apply?dry_run=true`).

### Identity's routes

For each kind `K` with parent `P`: `<p>` is `K`'s permission prefix (`K`'s name, or its `list_permission` without `<sep>read` when it ends in `<sep>read`). `<sep>` is top-level `permission_separator` (`:` by default, `_` for Topaz, configurable to `:`, `_`, `.`, or `-` in `plat5.yml`). `<collection>` is the literal in `K`'s `path` (`/projects` for `/projects/{project}`). Paths below are relative to the scope's node.

#### Layer A — Core tenancy routes (all authz modes)

Expanded in every authorization configuration (`roles` only, `authorizer` + `roles`, and standalone `authorizer`):

| Scope | Path | Methods and permissions | Upstream on identity |
|---|---|---|---|
| `K` | `/` | `GET` `<p>:read`; `PATCH` `<p>:write`; `DELETE` `<p>:delete` | `/nodes/{K.id}` |
| `K` | `/restore` | `POST` `<p>:delete`, with `allow_deleted: true` | `/nodes/{K.id}/restore` |
| `P`, for a non-root `K` | `<collection>` | `GET` `any_member` + `credential_permissions: [<K.list_permission>]`, [filtered](../../concepts/access.md#lists); `POST` `<p>:create` | `/nodes/{P.id}/children/K` |
| `K`, a root | `/membership` | `GET` `any_member` (caller's `Member`); `DELETE` `any_member` (leave tree) | `/nodes/{K.id}/members/{member.id}` |
| `K`, a root | `/membership/keys` | `GET`, `POST` `any_member` (`require_jwt: true`) | `/nodes/{K.id}/members/{member.id}/keys` |
| `K`, a root | `/membership/keys/{key_id}` | `PATCH`, `DELETE` `any_member` (`require_jwt: true`) | `/nodes/{K.id}/members/{member.id}/keys/{key_id}` |
| `K` | `/service-accounts` | `GET` `<p>:bindings:read`; `POST` `<p>:bindings:write` | `/nodes/{K.id}/service-accounts` |
| `K` | `/service-accounts/{service_account_id}` | `GET` `<p>:bindings:read`; `PATCH`, `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/service-accounts/{service_account_id}` |
| `K` | `/service-accounts/{service_account_id}/keys` | `GET`, `POST` `<p>:bindings:write` | `/nodes/{K.id}/service-accounts/{service_account_id}/keys` |
| `K` | `/service-accounts/{service_account_id}/keys/{key_id}` | `PATCH`, `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/service-accounts/{service_account_id}/keys/{key_id}` |
| `K`, a root | `/invites` | `GET`, `POST` `<p>:bindings:write` | `/nodes/{K.id}/invites` |
| `K`, a root | `/invites/{invite_id}` | `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/invites/{invite_id}` |
| `K`, a root | `/security-policy` | `GET` `<p>:bindings:read`; `PATCH` `<p>:bindings:write` | `/nodes/{K.id}/security-policy` |
| `K`, a root | `/members` | `GET` `<p>:bindings:read` | `/nodes/{K.id}/members` |
| `K`, a root | `/members/lookup` | `POST` `any_member` (`audit: false`) | `/nodes/{K.id}/members/lookup` |
| `K`, a root | `/members/{member_id}` | `GET` `any_member`; `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/members/{member_id}` |
| `K`, a root | `/members/{member_id}/status` | `PATCH` `<p>:bindings:write` | `/nodes/{K.id}/members/{member_id}/status` |
| `K`, a root | `/members/{member_id}/keys` | `GET` `<p>:bindings:read` | `/nodes/{K.id}/members/{member_id}/keys` |
| `K`, a root | `/members/{member_id}/keys/{key_id}` | `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/members/{member_id}/keys/{key_id}` |
| `user`, for a root `K` (requires `tenancy`) | `<collection>` | `POST` | `/roots/K` |
| `user` | `/user` | `GET`, `PATCH`, `DELETE` (`DELETE` has `require_jwt: true`) | `/users/{user.id}` |
| `user` (requires `tenancy`) | `/user/nodes` | `GET` | `/users/{user.id}/nodes` |
| `user` (requires `tenancy`) | `/user/memberships` | `GET` | `/users/{user.id}/memberships` |
| `user` | `/user/keys` | `GET`, `POST` (`require_jwt: true`) | `/users/{user.id}/keys` |
| `user` | `/user/keys/{key_id}` | `PATCH`, `DELETE` (`require_jwt: true`) | `/users/{user.id}/keys/{key_id}` |
| `user` (requires `tenancy`) | `/user/invites/redeem` | `POST` | `/users/{user.id}/invites/redeem` |

#### Layer B — Role & binding routes (when `roles` is configured)

Expanded only when `roles` is declared (`roles` only or `authorizer` + `roles`); omitted in standalone `authorizer` mode:

| Scope | Path | Methods and permissions | Upstream on identity |
|---|---|---|---|
| `K` | `/membership/bindings` | `GET` `any_member` | `/nodes/{K.id}/memberships/{member.id}` |
| `K` | `/bindings` | `GET` `<p>:bindings:read`; `POST` `<p>:bindings:write` | `/nodes/{K.id}/bindings` |
| `K` | `/bindings/{binding_id}` | `PATCH`, `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/bindings/{binding_id}` |
| `K` | `/roles` | `GET` `any_member` | `/nodes/{K.id}/roles` |
| `K`, a root | `/roles/{role_id}` | `GET` `any_member` | `/nodes/{K.id}/roles/{role_id}` |
| `K`, a root | `/groups` | `GET` `<p>:bindings:read`; `POST` `<p>:bindings:write` | `/nodes/{K.id}/groups` |
| `K`, a root | `/groups/{group_id}` | `GET` `<p>:bindings:read`; `PATCH`, `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/groups/{group_id}` |
| `K`, a root | `/groups/{group_id}/members` | `GET` `<p>:bindings:read`; `POST` `<p>:bindings:write` | `/nodes/{K.id}/groups/{group_id}/members` |
| `K`, a root | `/groups/{group_id}/members/{member_id}` | `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/groups/{group_id}/members/{member_id}` |

#### Custom role & permission catalog routes (`roles`-only mode with `custom_roles`)

Expanded only when `authorizer` is omitted (built-in RBAC) **and** `custom_roles` is enabled (`custom_roles: true` or `custom_roles: { permissions: { … } }`):

| Scope | Path | Methods and permissions | Upstream on identity |
|---|---|---|---|
| `K`, a root | `/roles` | `POST` `<p>:bindings:write` | `/nodes/{K.id}/roles` |
| `K`, a root | `/roles/{role_id}` | `PATCH`, `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/roles/{role_id}` |
| `K`, a root | `/permissions` | `GET` `<p>:bindings:read` | `/nodes/{K.id}/permissions` |

Operator-oriented routes (`POST /nodes/{root_id}/members`, `GET/PATCH /nodes/{root_id}/rate-limit-tier`, `GET/PATCH /users/{user_id}/rate-limit-tier`, `GET/POST/DELETE /users/{user_id}/idp-links`, `PATCH /users/{user_id}/status`, `POST /nodes/{node_id}/release-slug`) are intentionally not exposed in customer built-in routes; use [Plat5 Operator](https://github.com/plat5dev/operator) or declare them explicitly in a service file if needed. What each upstream does: [identity's API](../api/identity.md).

### Audit's routes

| Scope | Path | Methods and permissions | Upstream on audit |
|---|---|---|---|
| `K` | `/audit-events` | `GET` `audit<sep>read` | `/nodes/{K.id}/audit-events` |
| `user` | `/user/audit-events` | `GET` | `/users/{user.id}/audit-events` |

A node's events include everything below it ([`reference/api/audit.md`](../api/audit.md#reading)).

### Default permissions

| Permission | Checked at | Allows |
|------------|------------|--------|
| `<p>:read` | The node | Getting the node; also the kind's `list_permission` by default |
| `<p>:create` | The parent | Creating one under the parent |
| `<p>:write` | The node | Changing the display name |
| `<p>:delete` | The node | Deleting and restoring |
| `<p>:bindings:read` / `:write` | The node | Listing or changing who has access here, service accounts and their keys included. On a root, also listing and removing members, managing groups, custom roles, security policy, and invites to join |
| `audit:read` | The node or an ancestor | Reading audit for the node and below |

**These are defaults, not rules.** Use `permission_separator` to switch `:` to `_`, `.`, or `-`, or use `identity.overrides` / `audit.overrides` to rename permissions, opt built-in `user` routes (such as `GET /user` or `GET /user/memberships`, which default to no `credential_permissions` and fail closed for narrowed credentials) into `credential_permissions` for narrowed personal keys and JWTs, or drop routes via `exclude`. Identity's code hardcodes no permission names: lists use each kind's `list_permission` ([lists](../../concepts/access.md#lists)). Roles grant them like any permission; `*` grants all.

> **Common gotcha:** The default starting `plat5.yml` gives the `member` role only `<p>:read` (not `<p>:bindings:read`), so calling `GET /<roots>/{root}/members`, `GET …/bindings`, or `GET …/groups` as a `member` returns **403**. Either add `<p>:bindings:read` to the role in `plat5.yml`, override the route in `identity.overrides`, or use `POST /<roots>/{root}/members/lookup` (which requires only `any_member`) for author/assignee display names.

Whoever holds `<p>:bindings:write` can create a service account with any role bindable there, and bind themselves any role: it's as strong as the strongest role ([who may assign](../../concepts/access.md#who-may-assign)).
