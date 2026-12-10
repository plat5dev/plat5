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
            GET: { credential_permissions: user:notifications:read }
            PUT: { credential_permissions: user:notifications:write }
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
| `scopes` | `map<scope, scope block>` | One block per scope: a kind name, `user`, or `public`. At least one route across all scopes |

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
| `methods` | `array<string> \| map<string, null \| method>` | The verbs: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`. A list is a map with no overrides. In a map, each verb's `permissions`, `credential_permissions`, `rate_limit`, `audit`, `require_jwt`, and `resource` override the route's |
| `permissions` | `string \| array<string> \| "any_member"?` | Enforced authorization permissions (any one of them admits, plus credential narrowing), or `any_member` for any active member of the tree (kind scopes only; authorizer not consulted). Required for every verb in a kind scope, from the route or the verb. In `user` scope, valid **only** when top-level `authorizer` and route/method `resource` are configured (single permission string or list; never `any_member`; [below](#permissions)). Not in `public` |
| `credential_permissions` | `string \| array<string>?` | Optional opt-in narrowing allowlist for permission-narrowed credentials (`allowed_permissions` / scoped JWTs) on un-authorized routes (`scope: user` without `resource`, or `scope: <kind>` with `permissions: any_member`). Forbidden with policy `permissions`, `require_jwt: true`, or `public` ([below](#credential-permissions)) |
| `rate_limit` | `string \| array<string> \| false?` | Policies from `rate_limits` (single policy name or list; [rate limits](plat5-yml.md#rate-limits)). Omitted: `defaults.rate_limit` if set, else unlimited. `false`: unlimited |
| `audit` | `bool?` | Omitted: the method default. Not in `public` |
| `allow_deleted` | `bool?` | Default `false`. `true` lets the route's node be deleted (not purged); its own bindings are kept until purge and still count here, so whoever managed the node can restore it. For identity's restore route ([`reference/api/internal.md`](../api/internal.md#admit)). Kind scopes only |
| `require_jwt` | `bool?` | Default `false`. `true` requires an un-narrowed interactive IdP JWT (`jwt_authenticated: true`) and refuses all API keys (`user_key`, `member_key`, `service_account_key`) and narrowed tokens. Valid in `kind` and `user` scopes (including `user` routes with AuthZEN `resource` + `permissions`); forbidden in `public` or with `credential_permissions` |
| `resource` | `resource?` | Optional AuthZEN resource (`{ type, id }`) when top-level `authorizer` is configured (valid in `kind` and `user` scopes, requires policy `permissions` != `any_member`, [authorizer](plat5-yml.md#authorizer)) |

Unknown fields are **422**.

## Scopes and paths

| Scope | Public path | Placeholders | Permissions |
|-------|-------------|--------------|-------------|
| A kind, e.g. `project` | Each kind's `path` piece, root first, then optional `path_prefix`, then the route's `path`: `/orgs/{organization}/projects/{project}` + `/plans/{plan_id}/versions` | `{<kind>.id}` for the node and each ancestor; `{member.id}`, the caller in that tree | Required |
| `user` | Optional `path_prefix` plus the route's `path` | `{user.id}`, the caller | `permissions` + `resource` (with `authorizer`), or optional `credential_permissions` |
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

After admit and before rate limiting, built-in RBAC checks that the caller's effective permissions on the node (the union of bindings on the node and its ancestors) include `*` or one of the route's permissions. In external `authorizer` mode, the gateway queries the AuthZEN PDP for any of the route's permissions (using the route's `resource` template when set, or the target node). Otherwise, the gateway returns **403** ("permission denied, or it may not exist") with `details.permissions`.

`[a, b]` means `a` or `b`. `any_member` admits any active member of the tree (a Layer A check; an external authorizer is not consulted) — to require a specific permission on an org-level route, name it explicitly (such as `organization:read`). A route cannot require `*`, and `[]` is **422** (use `any_member`). Roles and bindings: [`concepts/access.md`](../../concepts/access.md).

A route permission that no role grants is legal in built-in RBAC mode: only `*` grants it, which is deliberate for routes meant for admins alone.

On a **`user`** route, `permissions` always means enforced AuthZEN authorization: it requires both top-level `authorizer` and a `resource: { type, id }` template on the route or verb (and may combine with `require_jwt: true`). The gateway intersects `permissions` with any credential narrowing and evaluates `subject: { type: "user", id: "<user_id>" }` against the external PDP. Setting `permissions` on a `user` route without `authorizer` + `resource` is **422** — use `credential_permissions` instead when you only want to opt an un-authorized route into narrowed credentials.

## Credential permissions

Explicit credential-narrowing opt-in for un-authorized routes (`scope: user` without `resource`, or `scope: <kind>` with `permissions: any_member`). Same syntax as `permissions` (single permission string or unique list of 1–32 permissions; never `*` or `any_member`).

- **Un-narrowed credentials** pass without checking `credential_permissions`.
- **Narrowed credentials** (personal/member/SA keys with `allowed_permissions`, or scoped JWTs) may call an un-authorized route **only** when the route declares `credential_permissions` and the credential's allowlist shares at least one exact match (`*` is never a wildcard). Un-authorized routes without `credential_permissions` fail closed with **403** for narrowed credentials.
- `credential_permissions` never consults RBAC bindings or an external `authorizer`, and does not enter root custom-role `permission_catalog`. It is forbidden alongside policy `permissions` (non-`any_member`), `require_jwt: true`, or in `scope: public` (**422**).

## `audit`

Whether the gateway records this route and method in the audit log ([`concepts/audit.md`](../../concepts/audit.md)).

| YAML | Effect |
|------|--------|
| omitted | Method default: `POST`, `PUT`, `PATCH`, `DELETE` audited; `GET`, `HEAD` not |
| `true` | Audited. Use it on a read worth recording, such as one that returns secrets |
| `false` | Not audited. Use it on a high-volume write nobody needs in the log |

In `public` → **422**. With audit off for the deployment, the gateway ignores the field.

## Matching

The gateway matches expanded public paths across all services. Two routes with the same method and **shape** (any param matches any param; a literal matches only the same literal) fail apply with **422**, naming both field paths, whether in one service or across services. When multiple shapes match a request, literal segments beat params left to right: `/orgs/{organization}/projects` beats `/orgs/{organization}/{thing}`.

`OPTIONS` isn't a route method (**422**): the gateway answers every `OPTIONS` as a CORS preflight.

No route may match `/access/routes` for any method — the gateway reserves it for [route checks](../gateway.md#route-checks) and rejects conflicts with **422** at apply.

## Validation

The [schema](../../concepts/config.md#schema) defines the shape, and the control plane checks it on every apply, with the [rules](../../concepts/config.md#validation-at-apply) that tie the documents together. Route rules:

- Paths (and optional scope/route `path_prefix`) are canonical and refused, not rewritten: no trailing `/` (except `/`), no uppercase outside `{params}`, no empty segment; `path_prefix` takes no `{params}` (`""` on a route opts out of the scope's `path_prefix`)
- A path is visible ASCII, at most 1024 bytes, at most 32 params
- `methods` not empty; map keys are uppercase verbs other than `OPTIONS`
- Placeholders and upstreams as [above](#upstream)
- `permissions` stated for every verb in a kind scope; in `user` scope requires both top-level `authorizer` and `resource` (no `any_member`); absent in `public`
- `credential_permissions` allowed only on `user` routes without `resource` and `kind` routes with `permissions: any_member`; forbidden with `require_jwt: true` or in `public`
- `allow_deleted` only in kind scopes; `audit` not in `public`
- `resource` (`{ type, id }`) valid in `kind` and `user` scopes; requires top-level `authorizer` and policy `permissions` (`!= "any_member"`), and any `{placeholder}` in `resource.id` must exist in the scope's chain (`{<kind>.id}`), `{user.id}` (in `user` scope), or route `{param}`s
- Every `rate_limit` name is a policy; a policy with `count_at` only in a kind scope, at that kind or an ancestor
- Timeouts are durations; `max_body_bytes` at least 1
