# Services

Each service in the control-plane config sits under `services` keyed by its name, holding its upstream URL, settings, and routes grouped by scope ([config](../../concepts/config.md#the-config-shape), [`plat5.yml`](plat5-yml.md)). How the gateway uses them: [access](../../concepts/access.md#how-a-request-is-decided), [`reference/gateway.md`](../gateway.md).

Plat5's own `identity` and `audit` APIs are enabled via declarative top-level `identity:` and `audit:` blocks rather than entries under `services` ([built-in services](plat5-yml.md#built-in-services)). Any `(method, path)` declared in your own service file automatically takes precedence over a matching built-in route.

## Format

```yaml
# services/e10s.yml
e10s:
  url: http://e10s:3000
  timeouts: { connect: 2s, read: 30s }
  scopes:
    project:
      upstream_prefix: /projects/{project.id}
      routes:
        - path: /subscribers/{subscriber_id}/entitlements/check
          methods:
            POST: { permissions: check, rate_limit: [evals-project, evals-org], audit: false }
        - path: /plans/{plan_id}/versions
          permissions: project:read
          methods:
            GET:
            POST: { permissions: catalog:write }
    user:
      path_prefix: /user
      upstream_prefix: /users/{user.id}
      routes:
        - path: /notification-settings
          methods:
            GET: { permissions: user:notifications:read }
            PUT: { permissions: user:notifications:write }
    public:
      routes:
        - path: /health
          methods: [GET]
```

With the kinds in [`plat5.yml` (kinds)](plat5-yml.md#kinds), the versions route is `GET` and `POST /orgs/{organization}/projects/{project}/plans/{plan_id}/versions`, forwarded to `/projects/{project.id}/plans/{plan_id}/versions`. It doesn't need the author in its path: the service reads `X-Plat5-Member-Id` ([`reference/headers.md`](../headers.md)).

### Service fields

| Field | Type | Rule |
|-------|------|------|
| service name | `string` | Lowercase identifier, `[a-z][a-z0-9-]{0,63}`, max 64 characters (`identity` and `audit` are reserved for top-level built-in blocks). Matches the `service` recorded on audit events and operator service routing |
| `url` | `string` | Upstream, `http://host[:port]` (default port `80`) or `https://host[:port]` (default port `443`), no path or query, from the **gateway's** network view. Credentials in the URL, a port outside 1–65535, or any other form is **422** |
| `timeouts` | `{connect, read}?` | Upstream timeouts, each a duration. One left out uses `defaults.timeouts` ([settings](plat5-yml.md#settings)) |
| `max_body_bytes` | `integer?` | The largest request body forwarded to this service. Larger is **413**. Omitted uses `defaults.max_body_bytes` |
| `scopes` | `map<scope, scope block>` | One block per scope: a kind name, `user`, or `public`. At least one route in all |

### Scope fields

| Field | Type | Rule |
|-------|------|------|
| `path_prefix` | `string?` | Optional literal public path prefix prepended to each route's `path` in this scope (`/` adds nothing). Must be a canonical path with no `{params}`. Never prepended to upstream |
| `upstream_prefix` | `string?` | Prepended to each route's `path` to make its default upstream (`path_prefix` is not included). Placeholders with a dot only ([below](#upstream)) |
| `routes` | `array<route>` | At least one |

### Route fields

| Field | Type | Rule |
|-------|------|------|
| `path_prefix` | `string?` | Optional literal public path prefix override for this route, replacing the scope's `path_prefix` (`""` opts out of the scope's prefix — useful when wrapping a built-in route in the same scope block; must be canonical with no `{params}` when non-empty; never prepended to upstream) |
| `path` | `string` | In a kind scope, relative to the node (and optional `path_prefix`): `/` is the node (or `path_prefix`) itself. In `user` and `public`, absolute unless `path_prefix` is set on the scope or route |
| `upstream` | `string?` | A full upstream template, replacing `upstream_prefix` plus `path` |
| `methods` | `array<string> \| map<string, null \| method>` | The verbs: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`. A list is a map with no overrides. In a map, each verb's `permissions`, `rate_limit`, `audit`, `require_jwt`, and `resource` override the route's |
| `permissions` | `string \| array<string> \| "any_member"?` | Any one of these permissions admits (single permission string or list), or `any_member` for any active member of the tree (kind scopes only; authorizer not consulted). Required for every verb in a kind scope, from the route or the verb. Optional in `user` scope (permission string or list only, never `any_member`, and cannot be combined with `require_jwt: true`) to gate narrowed credentials ([below](#permissions)). Not in `public` |
| `rate_limit` | `string \| array<string> \| false?` | Policies from `rate_limits` (single policy name or list; [rate limits](plat5-yml.md#rate-limits)). Omitted: `defaults.rate_limit` if set, else unlimited. `false`: unlimited |
| `audit` | `bool?` | Omitted: the method default. Not in `public` |
| `allow_deleted` | `bool?` | Default `false`. `true` lets the route's node be deleted (not purged); its own bindings are kept until purge and still count here, so whoever managed the node can restore it. For identity's restore route ([`reference/api/internal.md`](../api/internal.md#admit)). Kind scopes only |
| `require_jwt` | `bool?` | Default `false`. `true` requires an un-narrowed interactive IdP JWT (`jwt_authenticated: true`) and refuses all API keys (`user_key`, `member_key`, `service_account_key`) and narrowed tokens. Valid in `kind` and `user` scopes; forbidden in `public` |
| `resource` | `resource?` | Optional AuthZEN resource override (`{ type, id }`) when top-level `authorizer` is configured (kind scopes only, [authorizer](plat5-yml.md#authorizer)) |

Unknown fields are **422**.

## Scopes and paths

| Scope | Public path | Placeholders | Permissions |
|-------|-------------|--------------|-------------|
| A kind, e.g. `project` | Each kind's `path` piece, root first, then optional `path_prefix`, then the route's `path`: `/orgs/{organization}/projects/{project}` + `/plans/{plan_id}/versions` | `{<kind>.id}` for the node and each ancestor; `{member.id}`, the caller in that tree | Required |
| `user` | Optional `path_prefix` plus the route's `path` | `{user.id}`, the caller | Optional (gates narrowed credentials) |
| `public` | Optional `path_prefix` plus the route's `path` | None | None |

- **Kind params.** The kind pieces' params (`{organization}`, `{project}`) take a slug or a node id; the gateway resolves each under the previous node ([`concepts/access.md`](../../concepts/access.md#how-a-request-is-decided)). They never reach a service, so they never appear in an upstream.
- **The route's own params** are free: letters, digits, and `_`, not starting with a digit, at most 64 characters. They can't be a kind name. Each param is a whole segment: `/files/{name}.json` is **422**.
- **A child kind's collection.** A route in a kind's scope may be exactly a child kind's collection (`/projects` in `organization`), but nothing under it (`/projects/archived` is **422**): a project named `archived` would be shadowed by the literal. Use `/archived-projects`, or `/projects?status=archived`.
- **Other overlaps** are the config author's to avoid; the rule above covers only literals under a kind's collection. A public `/orgs/pricing` beside a root kind's `/orgs/{organization}` shadows the org whose slug is `pricing`, and root slugs are deployment-wide. A root kind's path under `/user` (`/user/{organization}`) is shadowed by the user's own routes, such as `/user/nodes`.

A user route is for the user's own data, keyed by the user id. Service accounts can't call user routes: their keys are **403** there ([how a request is decided](../../concepts/access.md#how-a-request-is-decided)).

## `upstream`

A route's upstream defaults to the scope's `upstream_prefix` plus the route's `path` (`/` adds nothing), with the route's own params sent as matched. `upstream` on a route replaces it with a full template. Both are absolute paths the gateway fills at request time.

| Placeholder | Value | In |
|-------------|-------|----|
| `{<kind>.id}` | The id of that kind's node in the chain: `{organization.id}`, `{project.id}` | Kind scopes |
| `{member.id}` | The caller's member id in this tree | Kind scopes |
| `{user.id}` | The caller's user id | `user` |
| `{<param>}` | One of the route's own params, as matched | `upstream` |

Only `.id` exists, so slugs never reach a service. A dot always means a resolved value, and params can't be kind names, so nothing is ambiguous. The query string is preserved.

Apply-time **422**:

- A placeholder the scope doesn't provide: a kind outside the chain, `{member.id}` outside a kind scope, `{user.id}` outside `user`.
- A bare `{param}` that isn't one of the route's own params, or one in `upstream_prefix`.
- An upstream that isn't an absolute path (starts with `/`, no `?` or `#`).

## `permissions`

Permissions follow role hygiene: `[a-z0-9:._-]+`, max 64 chars, max 32 per route, unique. Permissions are opaque: `catalog:write` does not imply `project:read`. A single permission may be written as a string shorthand (`permissions: docs:read`), which expands canonically to `["docs:read"]`.

After admit, and before the rate limit, in built-in RBAC mode the caller's permissions on the node (the union of the roles of its bindings on the node and its ancestors) must hold `*` or one of the route's; in external `authorizer` mode, the gateway queries the external AuthZEN PDP for any of the route's permissions (using the route's `resource` template when set, or the route's target node). Otherwise the gateway answers **403** "permission denied, or it may not exist" with `details.permissions`. `[a, b]` means a or b. `any_member` admits any active member of the tree (a Layer A tenancy check; an external authorizer is not consulted): to restrict an org-level route to members with a specific permission, require that permission (such as `organization:read`). A route can't require `*` itself. `[]` is **422**: write `any_member`. Roles and bindings: [`concepts/access.md`](../../concepts/access.md).

A route permission that no role grants is legal in built-in RBAC mode: only `*` grants it, which is deliberate for routes meant for admins alone.

On a **`user`** route, `permissions` is optional (a single permission string or non-empty list; never `any_member`, and cannot be combined with `require_jwt: true`). Un-narrowed user credentials (unscoped JWTs and unrestricted personal `user_key`s with `allow_user_scope: true`) pass every non-`require_jwt` `user` route regardless of `permissions`. A personal `user_key` narrowed by `allowed_permissions` (with `allow_user_scope: true`, regardless of `allow_tree_scope` or `allowed_roots`) or a scoped JWT may call a `user` route **only** when the route declares `permissions` and the credential's `allowed_permissions` / scopes share at least one permission (exact match; `*` is never a wildcard). Un-permissioned `user` routes refuse narrowed credentials with **403**. `user`-scope permissions are checked solely against credential permissions (never node bindings or an external `authorizer`) and do not enter root custom-role `permission_catalog`.

## `audit`

Whether the gateway records this route and method in the audit log ([`concepts/audit.md`](../../concepts/audit.md)).

| YAML | Effect |
|------|--------|
| omitted | Method default: `POST`, `PUT`, `PATCH`, `DELETE` audited; `GET`, `HEAD` not |
| `true` | Audited. Use it on a read worth recording, such as one that returns secrets |
| `false` | Not audited. Use it on a high-volume write nobody needs in the log |

In `public` → **422**. With audit off for the deployment, the gateway ignores the field.

## Matching

The gateway matches the expanded public paths of every service. Two routes with the same method and the same **shape** (each param matches any other param, a literal only the same literal) are **422** at apply, naming both field paths, within one service or across services. When a request matches several shapes, a literal segment beats a param, segment by segment from the left: `/orgs/{organization}/projects` beats `/orgs/{organization}/{thing}`.

`OPTIONS` isn't a route method (**422**): the gateway answers every `OPTIONS` as a CORS preflight.

No route may match `/access/routes`, in any method: the gateway answers [route checks](../gateway.md#route-checks) there. A route that does is **422** at apply, naming it.

## Validation

The [schema](../../concepts/config.md#schema) defines the shape, and the control plane checks it on every apply, with the [rules](../../concepts/config.md#validation-at-apply) that tie the documents together. Route rules:

- Paths (and optional scope/route `path_prefix`) are canonical and refused, not rewritten: no trailing `/` (except `/`), no uppercase outside `{params}`, no empty segment; `path_prefix` takes no `{params}` (`""` on a route opts out of the scope's `path_prefix`)
- A path is visible ASCII, at most 1024 bytes, at most 32 params
- `methods` not empty; map keys are uppercase verbs other than `OPTIONS`
- Placeholders and upstreams as [above](#upstream)
- `permissions` stated for every verb in a kind scope; optional in `user` (no `any_member`, not combined with `require_jwt: true`); absent in `public`
- `allow_deleted` and `resource` only in kind scopes; `audit` not in `public`
- `resource` (`{ type, id }`) requires top-level `authorizer` in config and `permissions != "any_member"`, and any `{placeholder}` in `resource.id` must exist in the scope's chain or route params
- Every `rate_limit` name is a policy; a policy with `count_at` only in a kind scope, at that kind or an ancestor
- Timeouts are durations; `max_body_bytes` at least 1
