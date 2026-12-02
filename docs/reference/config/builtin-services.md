# Built-in services (`identity` and `audit`)

Declarative top-level `identity:` and `audit:` blocks in `plat5.yml` expose Plat5's built-in `identity` and `audit` service APIs through the gateway. The control plane expands them natively at plan/apply time from your `kinds`, authorization mode (`roles` / `authorizer`), and top-level `permission_separator` — no route generation step or separate `services/identity.yml` / `services/audit.yml` files are required. Concept: [access](../../concepts/access.md), [config](../../concepts/config.md).

## Syntax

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

## Identity's routes

For each kind `K` with parent `P`: `<p>` is `K`'s permission prefix (`K`'s name, or its `list_permission` without `<sep>read` when it ends in `<sep>read`). `<sep>` is top-level `permission_separator` (`:` by default, `_` for Topaz, configurable to `:`, `_`, `.`, or `-` in `plat5.yml`). `<collection>` is the literal in `K`'s `path` (`/projects` for `/projects/{project}`). Paths below are relative to the scope's node.

### Layer A — Core tenancy routes (all authz modes)

Expanded in every authorization configuration (`roles` only, `authorizer` + `roles`, and standalone `authorizer`):

| Scope | Path | Methods and permissions | Upstream on identity |
|---|---|---|---|
| `K` | `/` | `GET` `<p>:read`; `PATCH` `<p>:write`; `DELETE` `<p>:delete` | `/nodes/{K.id}` |
| `K` | `/restore` | `POST` `<p>:delete`, with `allow_deleted: true` | `/nodes/{K.id}/restore` |
| `P`, for a non-root `K` | `<collection>` | `GET` `any_member`, [filtered](../../concepts/access.md#lists); `POST` `<p>:create` | `/nodes/{P.id}/children/K` |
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
| `user`, for a root `K` | `<collection>` | `POST` | `/roots/K` |
| `user` | `/user` | `GET`, `PATCH`, `DELETE` (`DELETE` has `require_jwt: true`) | `/users/{user.id}` |
| `user` | `/user/nodes` | `GET` | `/users/{user.id}/nodes` |
| `user` | `/user/keys` | `GET`, `POST` (`POST` has `require_jwt: true`) | `/users/{user.id}/keys` |
| `user` | `/user/keys/{key_id}` | `PATCH`, `DELETE` (`require_jwt: true`) | `/users/{user.id}/keys/{key_id}` |
| `user` | `/user/invites/redeem` | `POST` | `/users/{user.id}/invites/redeem` |

### Layer B — Role & binding routes (when `roles` is configured)

Expanded only when `roles` is declared (`roles` only or `authorizer` + `roles`); omitted completely in standalone `authorizer` mode:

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

### Custom role & permission catalog routes (`roles`-only mode)

Expanded only when `authorizer` is omitted (built-in RBAC):

| Scope | Path | Methods and permissions | Upstream on identity |
|---|---|---|---|
| `K`, a root | `/roles` | `POST` `<p>:bindings:write` | `/nodes/{K.id}/roles` |
| `K`, a root | `/roles/{role_id}` | `PATCH`, `DELETE` `<p>:bindings:write` | `/nodes/{K.id}/roles/{role_id}` |
| `K`, a root | `/permissions` | `GET` `<p>:bindings:read` | `/nodes/{K.id}/permissions` |

Operator-oriented routes (`POST /nodes/{root_id}/members`, `GET/PATCH /nodes/{root_id}/rate-limit-tier`, `GET/POST/DELETE /users/{user_id}/idp-links`, `PATCH /users/{user_id}/status`, `POST /nodes/{node_id}/release-slug`) are intentionally not exposed in customer built-in routes; use [Plat5 Operator](https://github.com/plat5dev/operator) or declare them explicitly in a service file if needed. What each upstream does: [identity's API](../api/identity.md).

## Audit's routes

| Scope | Path | Methods and permissions | Upstream on audit |
|---|---|---|---|
| `K` | `/audit-events` | `GET` `audit<sep>read` | `/nodes/{K.id}/audit-events` |
| `user` | `/user/audit-events` | `GET` | `/users/{user.id}/audit-events` |

A node's events include everything below it ([`reference/api/audit.md`](../api/audit.md#reading)).

## Default permissions

| Permission | Checked at | Allows |
|------------|------------|--------|
| `<p>:read` | The node | Getting the node; also the kind's `list_permission` by default |
| `<p>:create` | The parent | Creating one under the parent |
| `<p>:write` | The node | Changing the display name |
| `<p>:delete` | The node | Deleting and restoring |
| `<p>:bindings:read` / `:write` | The node | Listing or changing who has access here, service accounts and their keys included. On a root, also listing and removing members, managing groups, custom roles, security policy, and invites to join |
| `audit:read` | The node or an ancestor | Reading audit for the node and below |

**These are defaults, not rules.** Use `permission_separator` to switch `:` to `_`, `.`, or `-`, or use `identity.overrides` / `audit.overrides` to rename permissions or drop routes via `exclude`. Identity's code depends on no permission name: lists use each kind's `list_permission` ([lists](../../concepts/access.md#lists)). Roles grant them like any permission; `*` grants all.

> **Common gotcha:** The default starting `plat5.yml` gives the `member` role only `<p>:read` (not `<p>:bindings:read`), so calling `GET /<roots>/{root}/members`, `GET …/bindings`, or `GET …/groups` as a `member` returns **403**. Either add `<p>:bindings:read` to the role in `plat5.yml`, override the route in `identity.overrides`, or use `POST /<roots>/{root}/members/lookup` (which requires only `any_member`) for author/assignee display names.

Whoever holds `<p>:bindings:write` can create a service account with any role bindable there, and bind themselves any role: it's as strong as the strongest role ([who may assign](../../concepts/access.md#who-may-assign)).
