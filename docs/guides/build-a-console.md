# Build a console

A console is a client of the gateway's routes, like a CLI or a script. It holds the user's IdP token and calls routes by slug. The paths below follow identity's [built-in routes](../reference/config/plat5-yml.md#built-in-services).

## Signing in and the user

Send the IdP's access token as `Authorization: Bearer`. There are no Plat5 sessions: the same token reaches every tree the user is in ([access](../concepts/access.md#credentials)).

- `GET /user` returns the user (`name` is `null` until known; `email` is read-only and synced automatically from the IdP's verified email claim).
- `PATCH /user { name }` sets or clears their display name ([a user's name](../reference/idp.md#a-persons-name)).
- `GET /user/nodes?kind=organization` lists every org they can see, for an org switcher. Each node carries its `ancestors`, so the console builds its own URLs from the chain.
- `POST /orgs { display_name, slug? }` creates a new org and returns `{ ...node, creator_member_id }` so callers immediately know the creator's `member_id` in the new tree.

## Navigating the tree

Paths carry slugs: `/orgs/acme/projects/web/…`. Lists return only what the caller can see, so a project-only member sees their projects rather than a 403 ([lists](../concepts/access.md#lists)). A filtered page can return fewer than `limit` items with `has_more: true`; keep walking until `has_more` is `false` ([list pagination](../reference/standards.md#list-pagination)).

## What to show

Each page or action maps to the request it needs. Ask the gateway once per page or navigation in a single batch at `POST /access/routes`:

```json
POST /access/routes
{ "checks": [
  { "method": "GET", "path": "/orgs/acme/bindings" },
  { "method": "POST", "path": "/orgs/acme/projects" },
  { "method": "DELETE", "path": "/orgs/acme/projects/web" }
] }
→ { "checks": [ { "allowed": false }, { "allowed": true }, { "allowed": false } ] }
```

Ask by route rather than permission name so permission renames in config don't break the UI (up to 100 checks per call, [`reference/gateway.md`](../reference/gateway.md#route-checks)).

- **`GET /orgs/{organization}/membership`** (Layer A, always available in every authz mode) returns the caller's `Member` (`{ id, type, name, email, status }`) — use it to identify "you" in member lists and show account status.
- **`GET …/membership/bindings`** on any node (Layer B, available whenever `roles` is configured — built-in RBAC or `authorizer` + `roles`) returns `{ member_id, status, bindings }` plus `permissions` in built-in RBAC mode (`permissions` is omitted when an external `authorizer` is configured). When `authorizer` is used without `roles`, this route returns **404**.

Both answers are advisory: the gateway still enforces every request when it is made.

## Errors

Display `error.message` ([error responses](../reference/standards.md#error-responses)). Through the gateway, a missing node and a denied one return the same **403**; on permission-gated routes, `details.permissions` lists which permissions would have admitted the call.

## Nodes with service fields

When a creation form includes product-specific fields owned by one of your services, submit in two steps: create the node through identity (`POST /orgs/acme/projects { display_name }`), then `PUT` the service's fields to your service's route for the new node. If the second call fails, keep the form open and retry only the idempotent `PUT`.

## Who has access

> **Default identity permissions:** Built-in access-management reads (`GET …/members`, `GET …/bindings`, `GET …/groups`, `GET …/service-accounts`, `GET …/security-policy`) require `<kind>:bindings:read` (and writes require `<kind>:bindings:write`). The default starting `plat5.yml` grants the `member` role only `<kind>:read`, so a `member` calling `GET /<roots>/{root}/members` receives **403** unless you grant `<kind>:bindings:read` to that role in `plat5.yml` or override that route in `identity.overrides`. Inspect every expanded route and required permission with `plat5 routes list`.

- `GET /orgs/{organization}/members` lists the org's non-removed members (active and suspended), with `type: "user" | "service_account"`, `name`, and `email` (filterable via `?type=`). For batch author/assignee display names without requiring `bindings:read`, any member can call `POST /orgs/{organization}/members/lookup` with `{ "member_ids": [...] }`. Use `PATCH /orgs/{organization}/members/{member_id}/status` to reversibly suspend or reactivate a member without rotating their `member_id`, and `DELETE /orgs/{organization}/members/{member_id}` to remove a member (works on both users and service accounts).
- `GET`/`PATCH /orgs/{organization}/security-policy` configures org-wide `allow_personal_keys`, `allow_member_keys`, `allow_service_account_keys`, `allowed_cidrs`, and `required_idp_claims`.
- **API keys (three classes):**
  - `GET`/`POST`/`PATCH`/`DELETE /user/keys` manages personal user keys (`"{brand}-uk-1-…"`, with optional `allowed_roots`; mutations require an interactive unscoped JWT via `require_jwt: true`).
  - `GET`/`POST`/`PATCH`/`DELETE /orgs/{organization}/membership/keys` manages the caller's own org-scoped member keys (`"{brand}-mk-1-…"`, interactive unscoped JWT only via `require_jwt: true`); `GET`/`DELETE /orgs/{organization}/members/{member_id}/keys` lets org admins inspect and revoke a human member's keys.
  - `GET`/`POST`/`PATCH`/`DELETE …/service-accounts/{id}/keys` manages service account keys (`"{brand}-sa-1-…"`).
  All three key classes support optional `allowed_cidrs`, `allowed_permissions`, and `expires_at` / `expires_in`. On `POST` (201), the one-time secret is returned in `"key"`; subsequent `GET` responses omit `"key"` and return `"key_prefix"` instead.
- **When `roles` is configured (`roles` only or `authorizer` + `roles`)** — when `authorizer` is used without `roles`, these routes return **404**:
  - `GET …/bindings` lists every active binding that counts at the node (member and group) by ID (`member_id` / `group_id`, `role`, `inherited`, `expires_at`). A member or group can hold multiple distinct roles on the same node. Removing bindings does **not** remove the member; they stay active with zero permissions/roles until explicitly removed.
  - `GET /orgs/{organization}/groups` and `…/groups/{group_id}/members` manage in-tree groups; bind a group on any node just like a member.
  - `GET …/roles` lists roles bindable at that node, for role pickers (`GET /orgs/{organization}/roles?all=true` returns every role in the org). In `roles`-only mode with `custom_roles` enabled, `GET /orgs/{organization}/permissions` populates a custom-role editor and `POST`/`PATCH`/`DELETE /orgs/{organization}/roles` manage custom roles (these custom-role and permission-catalog routes return **404** whenever `authorizer` is configured).
- Adding a member by IdP subject (`POST /orgs/{organization}/members`) is not exposed in the built-in routes; offer it only when `POST /access/routes` answers `true` for it.

## Inviting

- Invites live at the root: `POST /orgs/{organization}/invites`. Pass an optional `email` to bind the invite to a single verified recipient email (`403 INVITE_EMAIL_MISMATCH` if redeemed by another address). Whenever `roles` is configured (`roles` only or `authorizer` + `roles`), you may pass `role` (bound at the org), `grants` (roles bound on specific child nodes, for project-only access), both, or neither. When `authorizer` is used without `roles`, omit both `role` and `grants`. On `POST` (201), the one-time invite secret is returned in `"token"` (`"{brand}-i-1-…"`), while subsequent `GET` responses return `"token_prefix"`.
- The invitee redeems with `POST /user/invites/redeem` sending `{ "token": "…" }`; the response returns `{ member_id, node }` (the root node). Plat5 sends no email.

## Deleting, restoring, and leaving

- Node deletes are soft until `purge_after`. List deleted nodes with `?status=deleted`, and restore with `POST …/restore` ([lifecycle](../concepts/lifecycle.md#deleting-restoring-and-purging)). Find deleted orgs with `GET /user/nodes?kind=organization&status=deleted`.
- `DELETE /orgs/{organization}/membership` leaves an org. `DELETE /user` deletes the account (`require_jwt: true` — interactive unscoped JWT only).
