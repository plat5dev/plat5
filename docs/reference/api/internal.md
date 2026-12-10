# Internal APIs

Endpoints on each service's `INTERNAL_PORT`, never exposed through the gateway: used between Plat5 services and by your services for identity's lifecycle log and access evaluation. They require no token — keep internal ports strictly inside the deployment network. Exposing one gives away the deployment.

## Identity

### Admit

One call that turns a credential and the route's node chain into the member and permissions for this request. The gateway calls it on a cache miss ([`reference/gateway.md`](../gateway.md#cache)), at `{IDENTITY_INTERNAL_URL}/internal/admit`.

```
POST /internal/admit
{
  "credential": "e10s-uk-1-…",         // or "e10s-mk-1-…", "e10s-sa-1-…", or "idp": { "issuer", "subject", "name"?, "email"?, "scopes"?, "claims"? }
  "chain": [ { "kind": "organization", "ref": "gruow" }, { "kind": "project", "ref": "gatheroom" } ],
  "allow_deleted": false
}
→ 200
{
  "valid": true,
  "key_id": "01jbz…",
  "key_type": "user_key",
  "jwt_authenticated": false,
  "allowed_cidrs": ["203.0.113.0/24"],
  "root_allowed_cidrs": ["198.51.100.0/24"],
  "nodes": [ { "kind": "organization", "id": "01jbw…" }, { "kind": "project", "id": "01jbx…" } ],
  "member_id": "01jby…",
  "member_type": "user",
  "user_id": null,
  "permissions": ["catalog:write", "project:read"],
  "roles": ["admin", "developer", "member"],
  "credential_permissions": null,
  "allowed_roots": null,
  "rate_limit_tier": "enterprise",
  "expires_at": "2026-12-01T00:00:00Z",
  "invalidation_seq": 42,
  "config_revision": 7
}
```

1. **Credential.** Hash the key or look up the IdP link. A new IdP subject creates the user. `name` (the first non-empty claim of the issuer's `name_claims`) seeds the user's name when currently empty ([a user's name](../idp.md#a-persons-name)); `email` (forwarded only when verified by the IdP or explicitly trusted via `trust_email_claim`) syncs `principals.email` on first and subsequent sign-ins. `valid` means only that the credential is good: a known, unrevoked, unexpired key (`user_key`, `member_key`, or `service_account_key`), or an IdP subject of an active user. A suspended user, an unknown, revoked or expired key, a key identity can't read, or a service account whose node is deleted is `valid: false`, on any chain.
2. **Nodes.** Resolve each `ref` (slug or id) under the previous node, by kind. A missing, purged or deleted node ends here. With `allow_deleted`, the last node may be deleted (not purged), and its own bindings still count. Nothing else ever counts a deleted node's bindings.
3. **Root security policy & member.** For a personal `user_key` with `allow_tree_scope: false`, admit refuses access before touching any tree (`member_id: null`). Otherwise load the resolved root's security policy (`root_allowed_cidrs`, `allow_personal_keys`, `allow_member_keys`, `allow_service_account_keys`, `required_idp_claims`). For a personal `user_key` when `allow_personal_keys` is `false`, a human `member_key` when `allow_member_keys` is `false`, a `service_account_key` when `allow_service_account_keys` is `false`, or a JWT whose forwarded `idp.claims` fail `required_idp_claims`, admit refuses access in this tree (`member_id: null`, empty `nodes` and `permissions`). Otherwise find the caller's active, unsuspended member in the chain's tree (for a `member_key` or `service_account_key`, specifically that key's `member_id` in that root; for a `user_key`, checking `allowed_roots`).
4. **Permissions & roles.** Whenever `roles` is configured, `roles` contains the member's sorted, deduplicated predefined role slugs held on the chain (direct bindings, group bindings, and transitive `includes`). Without `authorizer`, `permissions` is the union of those roles' permissions (plus custom roles when `custom_roles` is enabled, [`concepts/access.md`](../../concepts/access.md#resolution)). When `authorizer` is configured, `permissions` is empty and the gateway consults the external PDP (passing `roles` at `authorizer.roles_property` when `roles` is also configured; only short-circuiting empty `roles` to deny when `authorizer.require_roles: true` is opted in). `member_type` is `"user"` or `"service_account"` (`null` when not admitted as a member). The gateway intersects route permissions with `credential_permissions` identically across all configurations (`*` is never a wildcard on credential permissions). `rate_limit_tier` is the resolved root's tier on kind routes or the user's tier on user routes (`null` when unset). `expires_at` is the earliest RFC 3339 UTC expiration among the key and the counting bindings (`null` when none expire), used by the gateway to cap its admit cache TTL.

An empty `chain` is a user route: `nodes`, `member_id`, and `permissions` are empty, and `rate_limit_tier` is the user's `rate_limit_tier` (`null` when unset). For any valid user credential with `allow_user_scope: true` (any JWT, or any personal `user_key` with `allow_user_scope: true` — including narrowed or root-restricted keys), admit returns `user_id`, `credential_permissions`, and `allowed_roots` (`[]` when `allow_tree_scope: false`, the root IDs when `allowed_roots` is non-empty, or `null` when unrestricted). A valid service account, `member_key`, or personal `user_key` with `allow_user_scope: false` always returns `valid: true` with `user_id: null`, which the gateway rejects with **403** on user routes.

The gateway forwards `X-Plat5-Allowed-Roots` and `X-Plat5-Credential-Permissions` only to built-in `identity`. On `scope: user` routes declaring `resource` + `permissions`, the gateway intersects `permissions` with `credential_permissions` and evaluates `subject: user:<user_id>` against the external AuthZEN `authorizer`. On `scope: user` routes without `resource`, narrowed credentials pass only when the route declares a matching `credential_permissions` entry (otherwise **403**).

Routes with per-method `require_jwt: true` (valid on both `kind` and `user` scopes) also require `jwt_authenticated: true` and `credential_permissions: null` (interactive unscoped JWT only; any API key or scoped JWT returns **403**). On a tree route, `user_id` and `allowed_roots` are always `null`.

Every field is in every answer, so the gateway never sees a missing one. With `valid: false`, `key_id`, `key_type`, `member_id`, `user_id`, `credential_permissions`, and `allowed_roots` are `null`, `jwt_authenticated` is `false`, and `allowed_cidrs`, `root_allowed_cidrs`, `nodes`, and `permissions` are empty. `key_type` is `"user_key"`, `"member_key"`, or `"service_account_key"` for a key, `null` for a JWT. `credential_permissions` is the credential's permission allowlist when narrowed by key `allowed_permissions` or JWT `scope_claim` (`null` when unscoped). `invalidation_cursor` is the commit-ordered head of identity's invalidation log as of this read, and `config_revision` is the control-plane revision identity used to resolve permissions.

Identity resolves `chain` by kind name only and doesn't check it against its kinds: a gateway a revision ahead or behind gets `member_id: null`, not an error. A body identity can't read is **422**: neither or both of `credential` and `idp`, or an `idp` without `issuer` or `subject`.

#### What the gateway answers

| Admit result | Status |
|--------------|--------|
| `valid: false`, or `allowed_cidrs` non-empty and doesn't contain the [client IP](../gateway.md#client-ip) | **401** |
| `user_id: null` on a user route (service account, `member_key`, or `user_key` with `allow_user_scope: false`), a narrowed credential on an un-authorized `user` route without matching `credential_permissions`, an AuthZEN `user` route denial, or a non-JWT / narrowed token on a `require_jwt: true` route | **403** |
| `root_allowed_cidrs` non-empty and doesn't contain the [client IP](../gateway.md#client-ip) | **403** |
| `member_id: null` on a kind route | **403** |
| Built-in `permissions` share none with the route (or external `authorizer` denies), and the route isn't `any_member` | **403** |
| Otherwise | Forwarded |
| Transport error, non-2xx, missing fields | **503** |

The order of these steps, and which answers the failed-auth IP limiter counts: [access](../../concepts/access.md#how-a-request-is-decided).

### Admit invalidations

Long-poll feed of commit-ordered access invalidations for gateway admit caches (`GET {IDENTITY_INTERNAL_URL}/internal/admit-invalidations`). Never exposes a `principal_id`; every target is an id the gateway already receives from admit.

```
GET /internal/admit-invalidations?after=9b3c…:1042:41&config_revision=7
→ 200
{
  "head": "9b3c…:1044:43",
  "config_revision": 7,
  "reset": false,
  "events": [
    { "id": "9b3c…:1043:42", "scope": "key", "target": "01jbz…" },
    { "id": "9b3c…:1044:43", "scope": "member", "target": "01jby…" }
  ]
}
```

| Field | |
|-------|--|
| `head` | Opaque Postgres 17 commit-visibility cursor (`<timeline_id>:<xid8>:<seq>`) of the newest visible invalidation in identity |
| `config_revision` | Control-plane revision this identity replica currently serves |
| `reset` | `true` when `after` has a mismatched `timeline_id` (PITR restore), is behind the pruned watermark, or is ahead of `head`; gateway flushes cached entries and advances its cursor to `head` |
| `events` | Invalidation entries past `after`, ascending in commit visibility order, up to `limit` (default 500, max 1000). Each carries opaque `id`, `scope` (`key`, `user`, `member`, `root`), and `target` (`key_id`, `user_id`, `member_id`, `root_id`) |

- Without `after`: answers immediately with `head`, `config_revision`, `reset: false`, and empty `events` (initial sync).
- With `after` (and optional `config_revision`): waits up to 25 seconds until either an invalidation past `after` commits or identity's `config_revision` differs from the caller's. Nothing in that time is **204**.
- Excluded from traces and request metrics, like health checks. Postgres unavailable: **503**.

### Batch user lookup

Internal service-to-service display-name and status resolution for user-scoped services (`POST {IDENTITY_INTERNAL_URL}/internal/users/lookup`). Never exposed on the public port.

```
POST /internal/users/lookup
{ "user_ids": ["01j9zx7u…", "01j9zx8v…"] }
→ 200
{
  "users": [
    { "id": "01j9zx7u…", "name": "Alice", "email": "alice@example.com", "status": "active" },
    { "id": "01j9zx8v…", "name": "Bob",   "email": null,                "status": "suspended" }
  ]
}
```

- Accepts `1` to `100` lowercase ULIDs (deduplicated; invalid or out-of-range input returns **422**).
- Returns matching `active` and `suspended` users ordered by `id`. Unknown or deleted user IDs are omitted cleanly (matching `DeleteAccount`'s hard-delete of `principals`).

### Plan counts

```
POST /internal/plan
{ "kinds": ["folder"] }
→ { "kinds": { "folder": { "nodes": 5, "sample": ["01jbx…"] } } }
```

The control plane calls it on dry runs and applies only when the plan removes a kind or changes a kind's parent ([`concepts/config.md`](../../concepts/config.md#blocked-changes)). A plan that does neither never calls identity. `nodes` counts live and deleted nodes of each kind (never purged). `sample` returns up to five counted node ids, live first, in id order. Every requested kind has an entry, including zeros. All counts come from one snapshot. An invalid body (such as an empty kind name) returns **422**.

### Lifecycle events

Identity's one log of what's created and what ends. When each event is written, what the log guarantees, and what a service does with it: [lifecycle](../../concepts/lifecycle.md#lifecycle-events).

```
GET /internal/events?after=9b3c…:1040:812&limit=50&types=node.purged,member.removed,user.deleted
→ 200
{
  "events": [
    { "id": "9b3c…:1041:813", "type": "node.purged", "kind": "project", "node_id": "01jbx…", "root_id": "01jbw…", "occurred_at": "2026-10-27T09:14:03Z" },
    { "id": "9b3c…:1042:815", "type": "member.removed", "member_id": "01jby…", "root_id": "01jbw…", "occurred_at": "2026-10-27T09:15:40Z" },
    { "id": "9b3c…:1042:816", "type": "user.deleted", "user_id": "01jbz…", "occurred_at": "2026-10-27T09:15:40Z" }
  ],
  "has_more": false
}
```

| Field | |
|-------|--|
| `id` | Opaque Postgres 17 commit-visibility cursor (`<timeline_id>:<xid8>:<seq>`) |
| `type` | `node.created`, `node.deleted`, `node.restored`, `node.purged`, `member.created`, `member.suspended`, `member.reactivated`, `member.removed`, `user.created`, `user.suspended`, `user.reactivated`, or `user.deleted` |
| `kind`, `node_id`, `parent_id` | Node events only: the node's kind, id, and nullable parent id (`null` on roots) |
| `member_id`, `member_type` | Member events only: the member id and `"user"` or `"service_account"` |
| `root_id` | Node and member events: the root of the event's tree |
| `user_id` | User events only: the user's id |
| `occurred_at` | The time of the transaction that wrote the event, RFC 3339 in UTC |

A field an event doesn't carry is absent, not `null`. A node or member event never carries a user id, and a user event carries no tree. No event carries a name or a role.

| Param | |
|-------|--|
| `after` | Optional. Last opaque `id` cursor returned by a previous response; omitted, the log starts from its first event. Malformed → **422** |
| `limit` | Optional. Default **50**, max **100**; over the max is clamped. Below 1, or not an integer: **422** |
| `types` | Optional. A comma-separated list of types; only those are answered, and only those end a wait. Omitted, every type. A type not in the list above, or an empty item: **422** |

A **422** is `VALIDATION_ERROR` in the [error envelope](../standards.md#error-responses), naming the param. A **409** `CURSOR_AHEAD` carries `details.reason` (`ahead` or `timeline_mismatch` with `details.timeline`; [standards](../standards.md#standard-codes)).

`events` are in ascending commit-visibility order (`(txid, id)`). Treat `id` as an opaque cursor string: never parse or modify it. `has_more` is `true` when more matching events follow the last item in `events`; poll again immediately with its `id` as `after`.

With or without `after`, a read with no matching events waits up to 25 seconds for one to commit. If none arrives, it returns **204** and the reader polls again with the same `after`. Every **200** contains at least one event, so readers need no backoff of their own — poll again immediately after a **200** or **204**. Committed events reach waiting readers on every identity replica within about a second.

An `after` cursor past the newest event (`details.reason: "ahead"`) or carrying a mismatched database `timeline_id` (`details.reason: "timeline_mismatch"`, e.g. after a PITR restore) returns **409** `CURSOR_AHEAD` immediately. The reader resets its cursor and replays from the first event ([lifecycle](../../concepts/lifecycle.md#following-the-log)).

Excluded from traces and request metrics, like health checks (5xx responses are still logged). Postgres unavailable: **503** `SERVICE_UNAVAILABLE`.

### Access evaluation

Whether a member holds a permission on a node—or, when top-level `authorizer` is configured, whether a user holds a permission on a resource—for a service checking access outside a request, or about a subject other than the caller ([access](../../concepts/access.md#outside-a-request)). The paths and shapes of the [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html), on identity's `INTERNAL_PORT` only, at `/access/v1/…`. Never a gateway route.

```
POST /access/v1/evaluation
{
  "subject": { "type": "member", "id": "01jby…" },     // or { "type": "user", "id": "01j9z…" }
  "resource": { "type": "project", "id": "01jbx…" },   // arbitrary <type>/<id> for "user" subjects
  "action": { "name": "project:read" },
  "context": { … }
}
→ 200
{ "decision": true }
```

| Field | |
|-------|--|
| `subject` | `type` is `"member"` (`id` a member ULID) or `"user"` (`id` a user ULID) |
| `resource` | For `"member"`: `type` is a kind name, `id` a node ULID. For `"user"`: `type` (1–64 visible ASCII chars without `/`) and `id` (1–256 visible ASCII chars without `/`) |
| `action` | `name` is a permission |
| `context` | Optional. Accepted and ignored |

`properties` on `subject`, `resource` or `action`, and any other field, are ignored.

`decision` is `true` only when every step holds. Admit's resolution decides each one ([admit](#admit)):

- **For `subject.type: "member"`:**
  1. **Node.** The node exists, its kind is `resource.type`, and it and every node above it are live.
  2. **Member.** The member is active and unsuspended in the node's tree, and admit would accept its owner: a user who isn't suspended, or a service account whose node is live.
  3. **Permission.** In built-in RBAC mode, the union of the roles (predefined and, when `custom_roles` is enabled, custom) of the member's unexpired direct bindings and group bindings on the node and its ancestors grants `action.name`: `includes` resolved, `*` granting every permission ([resolution](../../concepts/access.md#resolution)). When top-level `authorizer` is configured ([authorizer](../config/plat5-yml.md#authorizer)), identity evaluates `(member, action.name, resource)` against the external AuthZEN PDP instead of built-in bindings, batching multiple items.
- **For `subject.type: "user"`:**
  1. **Authorizer.** Top-level `authorizer` is configured (without `authorizer`, always `false`).
  2. **User.** The user principal exists and has `status = "active"`.
  3. **PDP.** Identity forwards `{ subject: { type: "user", id }, action: { name }, resource: { type, id } }` (no tree properties; `require_roles` never applies) to the external AuthZEN PDP.

Anything else is `false`, never an error: a deleted, purged or unknown node, a `resource.type` that isn't the node's kind, a removed, suspended or unknown member or user, a member of another tree, or no binding/authorizer grant. Identity keeps no cache for these answers: each one reads the bindings as they are, and roles as identity has them ([config](../../concepts/config.md#how-a-change-reaches-readers)). An unavailable external authorizer answers **503** `SERVICE_UNAVAILABLE`.

#### Batch

```
POST /access/v1/evaluations
{
  "subject": { "type": "member", "id": "01jby…" },
  "action": { "name": "project:read" },
  "options": { "evaluations_semantic": "execute_all" },
  "evaluations": [
    { "resource": { "type": "project", "id": "01jbx…" } },
    { "resource": { "type": "project", "id": "01jbz…" }, "action": { "name": "project:write" } }
  ]
}
→ 200
{ "evaluations": [ { "decision": true }, { "decision": false } ] }
```

- **Defaults.** The top-level `subject`, `action`, `resource` and `context` are defaults. A key in an item replaces the default whole. Every item must end up with a `subject`, an `action` and a `resource`.
- **Order.** `evaluations` in the answer are in request order, one per item answered.
- **No items.** Without `evaluations`, or with an empty list, the call is one evaluation of the top-level keys, and the answer is `{ "decision": … }`.
- **Size.** At most 100 items.
- **Semantics.** `options.evaluations_semantic`; other options are ignored.

| `evaluations_semantic` | Answers |
|------------------------|---------|
| `execute_all` (the default) | Every item |
| `deny_on_first_deny` | Items up to and including the first `false` |
| `permit_on_first_permit` | Items up to and including the first `true` |

Each item is decided as a single evaluation would decide it. A call resolves each distinct node's chain once.

#### Resource search

<a id="resource-search"></a>Which live nodes of a kind a member holds a permission on, within a scope node or across their whole tree. Built on the AuthZEN Resource Search shape, on identity's `INTERNAL_PORT` only, at `POST /access/v1/search/resource`. Never a gateway route.

```
POST /access/v1/search/resource
{
  "subject":  { "type": "member", "id": "01jby…" },
  "action":   { "name": "project:read" },
  "resource": { "type": "project" },
  "scope":    { "node_id": "01jbw…" },
  "page":     { "limit": 100, "token": "01jbx…" },
  "options":  { "allow_wildcard": false }
}
→ 200 (default strict AuthZEN 1.0)
{
  "results": [
    { "type": "project", "id": "01jbx…" },
    { "type": "project", "id": "01jcz…" }
  ],
  "page": { "next_token": "01jcz…" }
}
// or, ONLY when options.allow_wildcard: true and built-in RBAC ancestor bindings grant action.name:
{ "all": true, "results": [] }
```

| Field | |
|-------|--|
| `subject` | Required. `type` is `member`, `id` a member id |
| `action` | Required. `name` is a permission, as roles grant it |
| `resource` | Required. `type` is a kind name (`id` and `properties` accepted and ignored) |
| `scope` | Optional. `{ node_id }`: a live node in the member's tree to search at or below. Omitted: the member's root |
| `page` | Optional. `{ limit?, token? }`: `limit` 1 to 1000 (default 100); `token` is a lowercase ULID cursor (`id > token`) |
| `options` | Optional. `{ allow_wildcard?: bool }` (default `false`). When `true`, built-in RBAC ancestor grants return `{ "all": true, "results": [] }` without enumerating descendants |
| `context` | Optional. Accepted and ignored |

- **Default (strict AuthZEN 1.0):** Always returns paginated concrete `results` (and `page.next_token` when more follow), omitting `all`.
- **Opt-in wildcard (`options.allow_wildcard: true`):** In built-in RBAC mode, when the member's unexpired direct or group bindings on `scope` or its ancestors already grant `action.name`, identity answers `{ "all": true, "results": [] }` without enumerating descendants. In external `authorizer` mode, no built-in short-circuit runs because the PDP can decide per node.
- **No matches.** An unknown, removed, suspended, or inadmissible member, a missing/deleted/purged scope, a scope in another tree, or an unknown/unreachable kind answers `{ "results": [] }`, never an error. Identity keeps no cache for these answers.

#### Errors

| Result | Response |
|--------|----------|
| Answered | **200**, whatever the decisions |
| A body identity can't read: not sent as `application/json`, or not a JSON object; a `subject`, `resource` or `action` missing, after defaults; a `subject.type` other than `member` or `user` (or other than `member` on `/search/resource`); a malformed id; an invalid `resource.type`, `resource.id`, or empty `action.name`; a field of the wrong type; an unknown `evaluations_semantic`; more than 100 items; or invalid `scope.node_id`, `page.limit` (outside 1–1000) or `page.token` | **400** `INVALID_REQUEST`, in the [error envelope](../standards.md#error-responses). `message` says which field, with its path (`evaluations[2].subject.id`) |
| Postgres or external authorizer unavailable | **503** `SERVICE_UNAVAILABLE`. No decision: the caller acts as if it were `false`, and retries later |

AuthZEN specifies an error status and message without a body schema; Plat5 returns its standard error envelope with the detail in `message`, and echoes `X-Request-ID` on the response.

## Control plane feeds

On `INTERNAL_PORT`. Each is one read, at one head, in one Postgres snapshot. Each answers the body stored with that revision at apply, as it was expanded then ([revisions](../../concepts/config.md#revisions)); a feed read expands nothing.

| Path | Reader | `200` body |
|------|--------|------------|
| `GET /internal/gateway` | gateway | `{ "revision", "required_features"?, "kinds", "services", "rate_limits", "defaults", "policy_claims"?, "authorizer"? }`. **404** before the first apply. `kinds` is `{}` when `tenancy` is omitted. `defaults` is `{ "rate_limit" }` (empty array when `defaults.rate_limit` is unset), used to rate-limit `POST /access/routes`. `policy_claims` is included when non-empty; `authorizer` (`{ "mode", "roles_property"?, "require_roles"? }`) is included when top-level `authorizer` is configured |
| `GET /internal/identity` | identity | `{ "revision", "required_features"?, "deletion_grace", "reserved_slugs", "policy_claims"?, "kinds", "rate_limit_tiers"?, "roles"?, "creator_role"?, "custom_roles"?, "permission_catalog"?, "authorizer"? }`. **404** before the first apply. `kinds` is `{}` when `tenancy` is omitted. Consumers derive authz behavior from `kinds`, `roles`, and `authorizer` |
| `GET /internal/services` | other front doors (e.g. operator) | `{ "revision", "services": { "<name>": { "url", "timeouts", "routes": [{ "method", "upstream", "scope", "node_param"?, "user_param"?, "permissions" }] } } }`. Long-polled structured service catalog for non-gateway front doors; excludes `identity` and `audit` (which self-describe via `GET /internal/routes`). **404** before the first apply |

### Service route manifest (`GET /internal/routes`)

Both `identity` and `audit` expose `GET /internal/routes` on `INTERNAL_PORT` (excluded from traces and metrics, matching health probes) so other front doors can auto-discover their service API routes without maintaining manual route lists:

```json
{
  "service": "audit",
  "routes": [
    { "path": "/nodes/{node_id}/audit-events", "methods": ["GET"], "node_param": "node_id" },
    { "path": "/users/{user_id}/audit-events", "methods": ["GET"], "user_param": "user_id" },
    { "path": "/resources/{type}/{id}/audit-events", "methods": ["GET"] }
  ]
}
```

The gateway's `services` are expanded: each service's `url`, and its own `timeouts` and `max_body_bytes` with the config's `defaults` filled in, and its `routes` as the gateway matches them, one per method:

```json
{ "path": "/orgs/{organization}/projects/{project}/plans/{plan_id}/versions", "method": "POST",
  "scope": "project", "upstream": "/projects/{project.id}/plans/{plan_id}/versions",
  "permissions": ["catalog:write"], "rate_limit": ["standard"], "audit": true,
  "allow_deleted": false }
```

`rate_limit` is resolved (`defaults.rate_limit` for a route that names none, or `[]` when `defaults.rate_limit` is unset or the route says `false`), `audit` is the method default filled in (`false` in `public`, which is never audited), `resource` (`{ "type", "id" }`) is included when set on a route/verb in external `authorizer` mode, `policy_claims` is included only when non-empty, `permissions` is a list of strings or `"any_member"` (`null` on un-authorized `user` or `public` routes), and `credential_permissions` is included when declared on an un-authorized `user` or `any_member` route. Roles are served as written, with `includes`; identity resolves them. Other keys have defaults filled in: `deletion_grace` `30d`, `reserved_slugs` `[]`, and `rate_limits` `{}` (each policy including `tiers` when set).

Without `after`, the answer is immediate. With `?after={revision}`, the control plane waits until the head is past `after`, for up to 25 seconds. Nothing newer in that time is **204**, and the reader asks again. A cursor ahead of the head (the store was reset) is answered at once.

Both the gateway and identity report where they stand on each poll:

```
GET /internal/gateway?after=42&replica=gw-1&loaded=42&refused=43&reason=…
GET /internal/identity?after=42&replica=id-1&loaded=42
```

`replica` is the replica's id (`service.instance.id` from `OTEL_RESOURCE_ATTRIBUTES`, falling back to hostname), `loaded` is the active revision (`0` before first load), and `refused` + `reason` report the latest revision the replica rejected and why. The control plane keeps the latest report per `(reader, replica)` for [`GET /status`](control-plane.md#reader-status).

Excluded from traces and request metrics, like health checks (5xx responses are still logged). Each control-plane replica polls Postgres every second, so an apply through any replica reaches readers within about a second.

How readers boot and keep state: [config](../../concepts/config.md#how-a-change-reaches-readers).

## Audit

### Intent (gateway tier)

```
PUT /internal/events/{request_id}
{
  "occurred_at": "…", "nodes": [ … ], "resource": "todo:01k…",
  "actor": { "type": "member", "member_id": "…", "user_id": null, "auth_type": "member_key", "key_id": "…", "ref": null },
  "service": "…", "method": "…", "route": "…", "params": { … },
  "ip": "…", "user_agent": "…"
}
```

| Result | Response |
|--------|----------|
| Written | **201** |
| An event for this `request_id` exists | **200**, unchanged |
| A field it can't store: a missing `request_id`, `occurred_at` or `service`, or a value of the wrong type | **422** |
| Postgres unavailable | **503**. The gateway retries |

Audit stores what it's sent and doesn't repeat the gateway's or identity's rules. Unknown fields are ignored, so a newer gateway can send more.

### Service outbox event (opt-in tier)

<a id="service-outbox-event"></a>Services shipping transactional outbox or background-job audit events call `POST /internal/events` on audit's `INTERNAL_PORT`:

```
POST /internal/events
{
  "idempotency_key": "outbox-01ja2z6q…",
  "occurred_at": "2026-10-08T18:30:00.123Z",
  "service": "billing",
  "action": "invoice.finalized",
  "nodes": [ { "kind": "organization", "id": "01jbw…" } ],
  "actor": { "type": "system", "member_id": null, "user_id": null, "auth_type": null, "key_id": null, "ref": "billing-worker" },
  "request_id": null,
  "details": { "amount_cents": 4200 },
  "created_id": "01jinv…",
  "resource": "invoice:01jinv…"
}
→ 201 { "id": "01j…" }   // or 200 { "id": "01j…" } on idempotent retry within ±1 day
```

Service events are written finalized (`source: "service"`, `outcome: "recorded"`, `finalized_seq` assigned immediately), indexed into every node log in `nodes` (plus `created_id`, `named_node_ids`, `user:<user_id>`, and `resource:<type>:<id>` when applicable), immutable under the append-only trigger, and streamed on `GET /internal/events` in commit order alongside gateway events.

### Outcome

```
PATCH /internal/events/{request_id}
{ "occurred_at": "…", "outcome": "responded", "status": 200, "details": { … }, "created_id": "…", "resource": "todo:01k…", "named_node_ids": ["…"], "named_member_id": "…" }
```

`occurred_at` is optional; when sent (the gateway echoes the intent's timestamp), audit uses it to prune to the single monthly partition instead of scanning every partition. `resource` is attached only on `responded` outcomes when the intent had `resource: null` (immutable once set at intent). `named_node_ids` and `named_member_id` only for a user-route event, from the service's [named nodes](../../concepts/audit.md#named-nodes), and only with `responded`. Sent for a tree route's event, they're ignored.

| Result | Response |
|--------|----------|
| Applied, or the event is already final | **204** |
| No event for this `request_id` | **404**. The gateway stops retrying |
| A field it can't store, or `outcome: pending` | **422** |
| Postgres unavailable | **503**. The gateway retries |

### Completed and rejected (single write)

A gateway refusal after admit (a permission **403**, a **400** on a param, a **500**) — and any forwarded audited request when `AUDIT_MODE=async` — is sent as one background `PUT /internal/events/{request_id}` carrying the intent fields plus the final outcome fields (`outcome`, `status`, and optionally `details`, `created_id`, `named_node_ids`, `named_member_id`). Audit inserts the row already final and adds the corresponding `audit_log_keys` (`created_id`, and `named_node_ids` on user routes) in one transaction. It answers as an intent does.

### Export

Deployment-wide long-polled cursor feed of finalized audit events in strictly monotonic commit order, for external SIEM shipping and WORM archival (`GET {AUDIT_URL}/internal/events`). Follows the same long-poll contract as identity's [lifecycle events](#lifecycle-events) (excluded from traces and request metrics; 5xx responses are logged).

```
GET /internal/events?after=7a4f…:2010:40&limit=100
→ 200
{
  "audit_events": [
    { "seq": "7a4f…:2011:41", "id": "01ja2z6q…", "occurred_at": "…", "request_id": "…", "outcome": "responded", ... }
  ],
  "has_more": false
}
```

| Param | |
|-------|--|
| `after` | Optional. Last opaque `seq` cursor (`<timeline_id>:<xid8>:<seq>`) returned by a previous export response; omitted starts from the beginning. Malformed → **422** |
| `limit` | Optional. Default **100**, max **1000** (over-max clamped). Below 1 or non-integer → **422** |

- Only finalized events (`responded`, `rejected`, `no_response`, `recorded`) are exported; `pending` events appear once finalized, ordered by Postgres 17 commit visibility `(finalized_xid, finalized_seq)` so slow requests that finish after faster ones are never missed.
- Each item carries all fields of the [audit event](audit.md#event) plus opaque `"seq"` (`<timeline_id>:<xid8>:<seq>`). A **200** always has at least one event; pass the last item's `seq` unchanged as the next `after`.
- When nothing newer has finalized past `after`, the server waits up to 25 seconds for a new event and answers **204 No Content** if none arrives; poll again with the same `after`.
- Returns **409** `CURSOR_AHEAD` immediately with structured `details.reason` ([standards](../standards.md#standard-codes)) when `after` is ahead of the head (`ahead`), carries a different database timeline after PITR restore (`timeline_mismatch`, with `details.timeline`), or points behind the `audit prune` retention watermark (`pruned`, with `details.pruned_through`).
- Unknown or repeated query params → **422**. Postgres unavailable → **503**.
