# Identity service API

What identity's [built-in routes](../config/plat5-yml.md#built-in-services) point at, and what any other front door calls. Every path is ids; nothing here resolves slugs. Concepts: [access](../../concepts/access.md), [lifecycle](../../concepts/lifecycle.md).

The service is a function of the URL. Its own API addresses everything by id: `/nodes/{node_id}/…`, `/users/{user_id}/…`. Slugs exist only at the gateway; declarative `identity: true` in `plat5.yml` maps public paths onto these.

Who may call is primarily the front door, backed by defense-in-depth checks inside identity:

- **Plane enforcement:** When `X-Plat5-Signature` v2 verification is enabled, operator-only routes (`GET /nodes`, `POST /nodes/{root_id}/members`, `GET/PATCH /nodes/{root_id}/rate-limit-tier`, `POST /nodes/{node_id}/release-slug`, `GET /members/{member_id}/user`, `GET /users`, `PATCH /users/{user_id}/status`, `GET/PATCH /users/{user_id}/rate-limit-tier`, `GET/POST/DELETE /users/{user_id}/idp-links`) require an operator-plane signature (`PlaneOperator`) and reject customer-plane signatures with **403** `FORBIDDEN`.
- **Layer B permission ceilings:** On customer-plane privilege mutations (creating/updating bindings, creating/updating custom roles, adding group members, creating invites with roles/grants, creating service accounts with roles, and creating/updating API keys with `allowed_permissions`), identity compares what is being granted against the caller's effective permissions (and any `X-Plat5-Credential-Permissions` narrowing) and rejects privilege escalation with **403** `FORBIDDEN`. Operator-plane calls bypass customer ceilings.
- **Credential scope headers:** Identity reads caller identity and narrowing headers as follows:

| Route(s) | Reads | For |
|----------|-------|-----|
| `POST /nodes/{node_id}/children/{kind}` | `X-Plat5-Member-Id` | That member gets the subtree's creator role on the new node in built-in RBAC mode, if the kind binds its creator |
| `GET /nodes/{node_id}/children/{kind}` | `X-Plat5-Member-Id` | The list is filtered to what that member can read |
| `POST /roots/{kind}` | `X-Plat5-User-Id`, `X-Plat5-Allowed-Roots` | That user always gets a member in the new tree (and the subtree's creator role in built-in RBAC mode if the kind binds its creator). Rejected with **403** `FORBIDDEN` if `X-Plat5-Allowed-Roots` is present on a customer-plane request (a root-restricted credential cannot create new roots) |
| `GET /users/{user_id}/nodes`, `GET /users/{user_id}/memberships` | `X-Plat5-Credential-Permissions`, `X-Plat5-Allowed-Roots` | Filters results to roots and permissions permitted by the caller's credential |
| `POST /users/{user_id}/invites/redeem` | `X-Plat5-Allowed-Roots` | Rejected with **403** `FORBIDDEN` if the invite's root is not permitted by the caller's `X-Plat5-Allowed-Roots` restriction |
| Customer-plane Layer B privilege mutations (bindings, custom roles, group members, invites, service accounts, API keys) | `X-Plat5-Member-Id`, `X-Plat5-User-Id`, `X-Plat5-Credential-Permissions` | Enforces the caller's permission ceiling so a caller cannot grant permissions or roles exceeding its own effective set |

On verified customer-plane requests (`PlaneCustomer`), omitting `X-Plat5-Member-Id` on `GET /nodes/{node_id}/children/{kind}` or on ceiling-checked kind-scoped writes **fails closed with 403 `FORBIDDEN`** (`member_identity_required`) rather than returning an unfiltered list or bypassing ceiling checks. On operator-plane or unsigned internal calls, `X-Plat5-Member-Id` and `X-Plat5-User-Id` are optional (omitted → no creator binding and unfiltered list). When sent, `X-Plat5-Member-Id` must name an active member of the node's tree, and `X-Plat5-User-Id` an active user, or the request is **400**.

## Nodes

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/nodes/{node_id}` | [Node](#node) |
| `PATCH` | `/nodes/{node_id}` | `{ display_name }` |
| `DELETE` | `/nodes/{node_id}` | Soft delete. Cascades to descendants, parents before children. Revokes nothing. **204**. Already deleted or purged: **204**, no change |
| `POST` | `/nodes/{node_id}/restore` | Within `deletion_grace`. Restores the node and the descendants its delete cascaded to (same `deletion_id`). Returns the node. A live node: **200**, no change. **409** `PARENT_DELETED` if the parent is deleted, **409** `GRACE_EXPIRED` if the grace has passed |
| `GET` | `/nodes/{node_id}/children/{kind}` | Nodes. [Filtered](../../concepts/access.md#lists) when `X-Plat5-Member-Id` is sent. `?status=deleted` for deleted ones. **422** if `{kind}` isn't a kind whose parent is this node's kind |
| `POST` | `/nodes/{node_id}/children/{kind}` | `{ display_name, slug? }`. **422** if `{kind}` isn't a kind whose parent is this node's kind. **409** `PARENT_DELETED` if this node is deleted. Returns the node, **201** |
| `POST` | `/roots/{kind}` | `{ display_name, slug? }`. A root kind. Returns the node plus `creator_member_id` (nullable when `X-Plat5-User-Id` is omitted), **201** |
| `GET` | `/nodes` | Every node, unfiltered: `?kind=`, `?parent_id=`, `?status=`. For other front doors |
| `POST` | `/nodes/{node_id}/release-slug` | <a id="slug-release"></a>On a purged root: frees its slug for a new root. **409** `SLUG_NOT_RELEASABLE` on a node that isn't a purged root. For an operator plane |
| `GET` | `/nodes/{root_id}/rate-limit-tier` | Returns `{ rate_limit_tier }` (configured tier name or `null`). Root nodes only (**404** on a child node) |
| `PATCH` | `/nodes/{root_id}/rate-limit-tier` | `{ rate_limit_tier }`: configured tier name from `rate_limits.<policy>.tiers` (`422` if unknown) or `null` to clear. Root nodes only (**404** on a child node). For internal services and operator front doors; not generated in customer routes. Returns `{ rate_limit_tier }` |

## Bindings

Available whenever `roles` is configured (`roles` only or `authorizer` + `roles`). When `authorizer` is used without `roles`, `/bindings`, `/bindings/{binding_id}`, and `/memberships/{member_id}` return **404** (authorization lives in the external PDP; use `GET /nodes/{root_id}/members/{member_id}` for member status).

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/nodes/{node_id}/bindings` | Every unexpired [binding](#binding) that counts here (member and group): on this node (`inherited: false`) and on each ancestor (`true`). `?inherited=false` for this node's own |
| `POST` | `/nodes/{node_id}/bindings` | `{ member_id, role, expires_at?, expires_in? }` or `{ group_id, role, expires_at?, expires_in? }` (exactly one of `member_id` or `group_id`; at most one of `expires_at` or `expires_in`). **422** if the member isn't an active, unsuspended member of the node's tree, the group isn't in the tree, the role isn't bindable at the kind, or the expiry is invalid. Replaces an expired binding for the same `(subject, node, role)`; **409** if an unexpired one already exists. Returns the binding, **201** |
| `PATCH` | `/nodes/{node_id}/bindings/{binding_id}` | `{ role?, expires_at?, expires_in? }`, at least one required (`expires_at: null` clears expiry; `expires_at` and `expires_in` are mutually exclusive). **409** if changing `role` collides with an existing binding for that member or group here |
| `DELETE` | `/nodes/{node_id}/bindings/{binding_id}` | **204**, and again **204** once it's gone. Never removes a member (a member with zero bindings stays active until explicitly removed) |
| `GET` | `/nodes/{node_id}/memberships/{member_id}` | [Membership](#membership): member id, status, unexpired bindings, and (in `roles`-only mode) `permissions` (`permissions` is omitted when `authorizer` is set). Leaving a tree uses `DELETE /nodes/{root_id}/members/{member_id}` |

## Groups

`/nodes/{root_id}/groups…` take a root; any other node is **404**. Groups are flat collections of active members (users or service accounts) within one tree, available whenever `roles` is configured (`roles` only or `authorizer` + `roles`). When `authorizer` is used without `roles`, all `/groups…` routes return **404**.

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/nodes/{root_id}/groups` | [Groups](#group) of the tree |
| `POST` | `/nodes/{root_id}/groups` | `{ name }`. Returns the group, **201** |
| `GET` | `/nodes/{root_id}/groups/{group_id}` | [Group](#group). **404** if not in this tree |
| `PATCH` | `/nodes/{root_id}/groups/{group_id}` | `{ name }`. Returns the group |
| `DELETE` | `/nodes/{root_id}/groups/{group_id}` | Delete the group, its bindings and its memberships. Final. **204**; already deleted: **204**, no change. Never removes a member |
| `GET` | `/nodes/{root_id}/groups/{group_id}/members` | Active [members](#member) in the group |
| `POST` | `/nodes/{root_id}/groups/{group_id}/members` | `{ member_id }`. Must be an active, unsuspended member of this tree (**422** otherwise). **409** if already in the group. Returns the member, **201** |
| `DELETE` | `/nodes/{root_id}/groups/{group_id}/members/{member_id}` | Remove the member from the group. **204**; already absent: **204**, no change. Never removes a member |

## Members

`/nodes/{root_id}/members…` take a root; any other node is **404**.

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/nodes/{root_id}/members` | Non-removed [members](#member) of the tree (active and suspended). Optional `?type=user` or `?type=service_account` filter (**422** otherwise) |
| `POST` | `/nodes/{root_id}/members` | `{ idp: { issuer, subject }, role? }`. Resolves the user, creating them if the subject is new. When `roles` is configured (`roles` only or `authorizer` + `roles`), `role` is optional (bound at the root when passed); when `authorizer` is used without `roles`, `role` must be omitted (**422** if passed). **409** if already a member. Returns the member, **201** |
| `POST` | `/nodes/{root_id}/members/lookup` | `{ member_ids: [...] }` (1–100 ULIDs). Batch-resolves [members](#member) in this root (including removed members so historical authors/assignees still render cleanly); unknown or other-tree IDs are omitted |
| `GET` | `/nodes/{root_id}/members/{member_id}` | [Member](#member). A removed member answers with `status: removed`. **404** if not in this tree |
| `PATCH` | `/nodes/{root_id}/members/{member_id}/status` | `{ status: active \| suspended }`. Reversibly suspends or reactivates a member within this tree without deleting bindings or rotating `member_id`. **422** on a removed member. Returns the member |
| `DELETE` | `/nodes/{root_id}/members/{member_id}` | Remove a `user` or `service_account` member: bindings, group memberships, and member/service-account API keys deleted, `member.removed` emitted. For a `service_account` member, also deletes its service account (same effect as deleting the service account). Final. **204**; already removed: **204**, no change |
| `GET`, `POST` | `/nodes/{root_id}/members/{member_id}/keys` | Org-scoped human [member keys](#key) (`{brand}-mk-1-…`), revoked ones included. Human `user` members only (**404** on a `service_account` member; manage service-account keys under `/service-accounts/{id}/keys`). `POST { name?, allowed_cidrs?, allowed_permissions?, expires_at?, expires_in? }` mints a key for an active, unsuspended `user` member (**422** if suspended, **404** if removed) and returns the one-time secret in `"key"`, **201** |
| `PATCH`, `DELETE` | `/nodes/{root_id}/members/{member_id}/keys/{key_id}` | `PATCH { name?, allowed_cidrs?, allowed_permissions?, expires_at?, expires_in? }` updates a live key on an active, unsuspended `user` member (**409** `KEY_REVOKED` if revoked, **422** if suspended, **404** if removed or `service_account`). `DELETE` revokes a human member key, **204** |
| `GET` | `/members/{member_id}/user` | The [user](#user) behind a `user` member, removed members included. **404** for a `service_account` member or a deleted account |

## Users

End users, by user id. Not behind any built-in public route except the caller's own ([built-in services](../config/plat5-yml.md#built-in-services)); for an operator plane and other front doors.

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/users?issuer=…&subject=…` | Exact lookup by IdP link, both required. `{ users: [...], has_more: false }`, with at most one |
| `GET` | `/users/{user_id}` | [User](#user) |
| `PATCH` | `/users/{user_id}` | `{ name }`: a string sets the user's name, `null` clears it ([a user's name](../idp.md#a-persons-name)). Returns the user |
| `DELETE` | `/users/{user_id}` | [Delete the account](../../concepts/lifecycle.md#deleting-an-account). **204**; already deleted: **204** |
| `PATCH` | `/users/{user_id}/status` | `{ status: active \| suspended }` |
| `GET`, `PATCH` | `/users/{user_id}/rate-limit-tier` | Operator-only. Read or set/clear the user's opaque `rate_limit_tier` (`{ rate_limit_tier: "<tier>" \| null }`, validated against configured `rate_limits.<policy>.tiers`), applied to `scope: user` routes |
| `GET` | `/users/{user_id}/idp-links` | Lists the user's linked `(issuer, subject)` rows (`{ idp_links: [{ id, issuer, subject, created_at }] }`) |
| `POST` | `/users/{user_id}/idp-links` | `{ issuer, subject }`. Links an additional IdP subject to an existing user for zero-downtime IdP migrations (**409** `CONFLICT` if `(issuer, subject)` is already linked). Returns the link, **201** |
| `DELETE` | `/users/{user_id}/idp-links/{link_id}` | Removes an IdP link (**409** `LAST_IDP_LINK` if it is the user's only remaining link). **204** |
| `GET` | `/users/{user_id}/nodes` | `?kind=` across every tree (omitted: every kind), [filtered](../../concepts/access.md#lists) to what the user (and any `X-Plat5-Credential-Permissions` / `X-Plat5-Allowed-Roots` narrowing) can read. `?status=deleted` for deleted ones. Nodes |
| `GET` | `/users/{user_id}/memberships` | Layer A [user memberships](#user-membership) across active roots by default (`?kind=<root_kind>`, `?status=active\|suspended`, `?root_status=active\|deleted`; independent of Layer B permissions, filtered by `X-Plat5-Allowed-Roots`), paginated by `member_id` ascending |
| `GET`, `POST` | `/users/{user_id}/keys` | The user's personal [user keys](#key). `POST { name?, allowed_cidrs?, allowed_permissions?, allowed_roots?, allow_user_scope?, allow_tree_scope?, expires_at?, expires_in? }` (`allow_user_scope` and `allow_tree_scope` default to `true`) returns the one-time secret in `"key"` (`"{brand}-uk-1-…"`), **201** |
| `PATCH` | `/users/{user_id}/keys/{key_id}` | `{ name?, allowed_cidrs?, allowed_permissions?, allowed_roots?, allow_user_scope?, allow_tree_scope?, expires_at?, expires_in? }`, at least one required. `[]` or `null` clears list fields; `expires_at: null` clears expiry. Returns the key |
| `DELETE` | `/users/{user_id}/keys/{key_id}` | Revoke. **204**, again **204** |
| `POST` | `/users/{user_id}/invites/redeem` | `{ token }`. **200** `{ member_id, node }`: the user's member in the invite's tree, and the root [node](#node). **403** `INVITE_EMAIL_MISMATCH` if the invite specifies `email` and the user's verified email does not match; **403** `FORBIDDEN` if the invite's root is disallowed by `X-Plat5-Allowed-Roots` |

## Service accounts and keys

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/nodes/{node_id}/service-accounts` | [Service accounts](#service-account) that belong to this node |
| `POST` | `/nodes/{node_id}/service-accounts` | `{ name, role? }`. One transaction: service account, member (`type: "service_account"`) in the node's tree, `member.created`, and (when `roles` is configured and `role` is passed) binding at the node. In full-external `authorizer` mode (without `roles`), `role` must be omitted (**422** if passed). Returns the service account, **201** |
| `GET`, `PATCH`, `DELETE` | `/nodes/{node_id}/service-accounts/{service_account_id}` | Addressed by its member id. **404** if it doesn't belong to this node. `PATCH { name }`. Delete, **204**: snapshots the service account's `name` onto `members.removed_name`, deletes the service account principal and its keys, and removes the member with `member.removed`; historical member lookups (`GET /members/{member_id}`, `POST /members/lookup`) still show the frozen name (unlike GDPR user account deletion, which clears `removed_name` to `null`). Already deleted: **204** |
| `GET`, `POST` | `/nodes/{node_id}/service-accounts/{service_account_id}/keys` | [Service-account keys](#key) owned by the service account, revoked ones included. `POST { name?, allowed_cidrs?, allowed_permissions?, expires_at?, expires_in? }` returns the one-time secret in `"key"` (`"{brand}-sa-1-…"`), **201** |
| `PATCH` | `/nodes/{node_id}/service-accounts/{service_account_id}/keys/{key_id}` | `{ name?, allowed_cidrs?, allowed_permissions?, expires_at?, expires_in? }`, at least one required (`allowed_roots` is not accepted on member/service-account keys). `[]` or `null` clears list fields; `expires_at: null` clears expiry. Returns the key |
| `DELETE` | `/nodes/{node_id}/service-accounts/{service_account_id}/keys/{key_id}` | Revoke. **204**, again **204** |

A service account gets a member in its tree: its bindings can sit anywhere in its own tree (`POST /nodes/{node_id}/bindings` with its member id), never outside it, and it can be queried or removed through the tree's `/members` routes.

## Invites

`/nodes/{root_id}/invites…` take a root; any other node is **404**.

| Method | Path | Notes |
|--------|------|--------|
| `GET`, `POST` | `/nodes/{root_id}/invites` | [Invites](#invite). Post: `{ email?, role?, grants?, max_uses?, expires_in? }`, **201** with `token`, shown once. An empty `{}` body is valid as a Layer A membership-only invite in every authorization mode (including authorizer-only mode when no built-in `roles` are configured). When `roles` is configured (`roles` only or `authorizer` + `roles`), `role` (bound at the root) and `grants` (bound on child nodes) are both optional; when `authorizer` is used without `roles`, both `role` and `grants` must be omitted (**422** if passed). Optional `email` (lowercased) restricts redemption to a user with that verified IdP email |
| `DELETE` | `/nodes/{root_id}/invites/{invite_id}` | Revoke. **204**, again **204** |

`expires_in` is how long the token works, a duration (`7d`, `8h`: a whole number and `s`, `m`, `h` or `d`), default `7d`, from `60s` to `30d`. `max_uses` omitted is 1, a number is that many, and `null` is unlimited. `grants` are `[{ node_id, role }]`: live nodes below the root, each once, each role bindable at that node's kind.

A redeem adds the user as a member of the root if not yet in the tree, and when `roles` is configured binds what the member doesn't hold yet: `role` on the root (if set) and each grant on a node still live. Where the member already holds an unexpired binding for `(node_id, role)`, it stays as it is. A redeem that creates a member or binds anything is a use; one that changes nothing answers **200** and isn't a use. Unknown token: **404**. Redeemed, revoked or expired, an invite whose root is deleted, an invite whose target child grants are all deleted or whose referenced role is no longer valid, or a suspended user or member: **409** `INVITE_NOT_REDEEMABLE`, with `details.reason` (`redeemed`, `revoked`, `expired`, `node_deleted`, `targets_deleted`, `role_invalid`, `user_suspended`, or `member_suspended`). A deleted root's invite works again if the root is restored before the invite expires.

Tokens are `{brand}-i-1-{secret}` ([secrets](#secrets)), hashed at rest and shown once, like keys. Lists carry `token_prefix` (the wire prefix plus 4 characters). A token that isn't of the deployment's brand and shape is unknown: **404**. When `use_count` reaches `max_uses` the invite is `redeemed`. The host sends any email; identity never mails.

## Roles

- **`roles` only** (built-in RBAC): all `/roles…` and `/permissions` routes work (custom-role writes require `custom_roles` enabled).
- **`authorizer` + `roles`**: `GET /nodes/{node_id}/roles` and `GET /nodes/{root_id}/roles/{role_id}` return predefined config roles (with `permissions` omitted); custom-role mutations (`POST`, `PATCH`, `DELETE /nodes/{root_id}/roles…`) and `GET /nodes/{root_id}/permissions` return **404**.
- **Full-external `authorizer` (without `roles`)**: all `/roles…` and `/permissions` routes return **404**.

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/nodes/{node_id}/roles` | Roles bindable at this node's kind (`predefined` config roles and, when `custom_roles` is enabled, this root's `custom` roles), for role pickers. On a root, `?all=true` returns every role in the root regardless of `bindable_at` (**422** on a non-root) |
| `POST` | `/nodes/{root_id}/roles` | Create a custom role in this root (requires `custom_roles` enabled in config; root only, **404** otherwise): `{ display_name, description?, permissions, bindable_at }`. Permissions must be in the assignable catalog (never `*`). `display_name` must be unique per root (case-insensitive) across custom roles and predefined role slugs/display names (**409** `CONFLICT`). Returns the role, **201** |
| `GET` | `/nodes/{root_id}/roles/{role_id}` | Get a predefined role (by slug) or (when `custom_roles` is enabled) custom role (by id) in this root. Root only (**404** on a child node) |
| `PATCH` | `/nodes/{root_id}/roles/{role_id}` | Update a custom role (`{ display_name?, description?, permissions?, bindable_at? }`; requires `custom_roles` enabled). **422** on a predefined role; **409** if `display_name` collides |
| `DELETE` | `/nodes/{root_id}/roles/{role_id}` | Delete a custom role (requires `custom_roles` enabled; **204**; already deleted **204**). **422** on a predefined role. Removes any bindings referencing the role in this root; never removes a member |
| `GET` | `/nodes/{root_id}/permissions` | The deployment's permission catalog (`{ permissions: [{ name, description, bindable_at, assignable }], custom_roles }`), for custom role editors. Root only |

```json
{
  "roles": [
    { "id": "admin", "display_name": "admin", "source": "predefined", "bindable_at": ["organization", "project"], "permissions": ["*"] },
    { "id": "01jby…", "display_name": "Billing Auditor", "description": "Read-only billing access", "source": "custom", "bindable_at": ["organization"], "permissions": ["billing:read"], "created_at": "2026-10-08T18:30:00Z", "updated_at": "2026-10-08T18:30:00Z" }
  ],
  "creator_role": "admin"
}
```

Predefined roles appear first (sorted by `id`), followed by custom roles (sorted by `id`). `permissions` are what each role grants, with `includes` resolved for predefined roles, sorted, with `*` as written. Not paginated.

## Security policy

`/nodes/{root_id}/security-policy` takes a root; any other node is **404**.

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/nodes/{root_id}/security-policy` | The root's [security policy](#security-policy-shape) (defaults when no row exists yet) |
| `PATCH` | `/nodes/{root_id}/security-policy` | `{ allow_personal_keys?, allow_member_keys?, allow_service_account_keys?, allowed_cidrs?, required_idp_claims? }`, at least one required. `allowed_cidrs` accepts up to 50 IPv4/IPv6 addresses or CIDRs (`[]` or `null` clears). `required_idp_claims` is a map of up to 16 claim keys (each must be listed in top-level `policy_claims` in config, **422** otherwise) to non-empty arrays of allowed string values (`{}` or `null` clears). Returns the updated policy |

## Shapes

Lists are [paginated](../standards.md#list-pagination) under the plural key. Times are RFC 3339, UTC. Every field holding an id ends in `_id`, except a resource's own `id`.

#### Node

`{ id, kind, parent_id, root_id, slug, display_name, status, deleted_at, purge_after, created_at, updated_at, ancestors }`, on every response that returns a node (`POST /roots/{kind}` also includes `creator_member_id`). `status` is `active`, `deleted` or `purged`. `purge_after` is when a deleted node is purged, `null` while live. `slug` is `null` once it's freed: on a purged node below a root, and on a root whose slug was [released](#nodes), here and in `ancestors`. `ancestors` is `[{ id, kind, slug, display_name }]`, root first, without the node itself; `[]` on a root. A console builds its own URLs from it.

#### Binding

`{ id, member_id, group_id, node_id, role, inherited, expires_at, created_at, updated_at }`. Exactly one of `member_id` or `group_id` is set; the other is `null`. `node_id` is where the binding sits; `inherited` is true when that's an ancestor of the node listed. `expires_at` is RFC 3339 UTC or `null`.

#### Security policy shape

<a id="security-policy-shape"></a>`{ allow_personal_keys, allow_member_keys, allow_service_account_keys, allowed_cidrs, required_idp_claims, updated_at }`. Defaults: `allow_personal_keys: true`, `allow_member_keys: true`, `allow_service_account_keys: true`, `allowed_cidrs: []`, `required_idp_claims: {}`, `updated_at: null`.

#### Group

`{ id, name, root_id, created_at, updated_at }`. Collection key `groups`.

#### Membership

`{ member_id, status, bindings, permissions? }`: `status` is `active`, `suspended`, or `removed`, alongside every unexpired [binding](#binding) that counts for that member at the node (both direct and through groups) and — in `roles`-only mode — the `permissions` they grant (sorted, with `*` as the role wrote it; empty `[]` when suspended or removed). When `authorizer` is set, `permissions` is omitted. When `authorizer` is used without `roles`, `GET /nodes/{node_id}/memberships/{member_id}` returns **404**.

#### User membership

`{ member_id, status, root: { id, kind, slug, display_name, status } }`: one non-removed (`active` or `suspended`) tree membership of a user returned by `GET /users/{user_id}/memberships` under collection key `memberships`. Defaults to active roots (`root.status = "active"`); pass `?root_status=deleted` for soft-deleted roots, `?status=active|suspended` for membership status, and `?kind=<root_kind>` to filter by root kind. Layer A (independent of Layer B bindings and permissions).

#### Member

`{ id, type, name, email, status }`. `type` is `user` or `service_account`; `status` is `active`, `suspended`, or `removed`. `name` is `null` for a user who hasn't signed in, or whose account was deleted; `email` is `null` for service accounts, removed members, or users without a verified IdP email.

#### User

`{ id, name, email, status }`. `name` is `null` until it's known ([a user's name](../idp.md#a-persons-name)); `email` is read-only and synced from the IdP's verified email claim (`null` if absent or disabled). `status` is `active` or `suspended`.

#### Service account

`{ id, name, node_id, created_at, updated_at }`. `id` is its member id; `node_id` is the node it belongs to. Collection key `service_accounts`.

#### Key

`{ id, name, key_prefix, allowed_cidrs, allowed_permissions, allowed_roots?, allow_user_scope?, allow_tree_scope?, expires_at, created_at, revoked_at }`. `allowed_cidrs` is the canonicalized IP/CIDR allowlist (`[]` when unrestricted); `allowed_permissions` is the sorted permission allowlist (`[]` when unrestricted); `allowed_roots`, `allow_user_scope` (default `true`), and `allow_tree_scope` (default `true`) are present only on personal user keys (`allowed_roots: []` means all roots when `allow_tree_scope: true`; setting both `allow_user_scope: false` and `allow_tree_scope: false`, or `allow_tree_scope: false` with non-empty `allowed_roots`, returns **422**) and omitted on member and service-account keys; `expires_at` is RFC 3339 UTC or `null`.

On create (**201**), the response includes the one-time secret in `"key"` (never returned again on `GET` or `PATCH`):

```json
{
  "id": "01jby…",
  "name": "CI deploy key",
  "key": "plat5-uk-1-…",
  "key_prefix": "plat5-uk-1-abcd",
  "allowed_cidrs": [],
  "allowed_permissions": [],
  "allowed_roots": [],
  "allow_user_scope": true,
  "allow_tree_scope": true,
  "expires_at": null,
  "created_at": "2026-10-08T18:30:00Z",
  "revoked_at": null
}
```

#### Invite

`{ id, root_id, email, role, grants, max_uses, use_count, status, expires_at, token_prefix, created_at }`. `email` is the optional normalized recipient email (`null` when open to any user). `role` is the role bound at the root, or `null` when omitted or in full-external `authorizer` mode (without `roles`). `max_uses` is a number, or `null` for unlimited. `status` is `active`, `redeemed`, `revoked` or `expired`.

On create (**201**), the response includes the one-time invite secret in `"token"` (`"{brand}-i-1-…"`, never returned again on `GET`):

```json
{
  "id": "01jby…",
  "root_id": "01jbx…",
  "email": "alice@acme.example",
  "role": "member",
  "grants": [],
  "max_uses": 1,
  "use_count": 0,
  "status": "active",
  "expires_at": "2026-10-15T18:30:00Z",
  "token": "plat5-i-1-…",
  "token_prefix": "plat5-i-1-abcd",
  "created_at": "2026-10-08T18:30:00Z"
}
```

## Field limits

| Field | Rule |
|-------|------|
| Node `display_name`, a user's `name`, group `name`, service account `name`, key `name` | 1 to 128 characters after trimming. A key's `name` defaults to `Unnamed key`; a user's is `null` until it's known |
| Key `allowed_cidrs` | Up to 50 IPv4/IPv6 addresses or CIDR blocks, canonicalized (bare IPs become `/32` or `/128`, host bits masked) and deduplicated. Empty or omitted: unrestricted |
| Invite `expires_in` | From `60s` to `30d`. Default `7d` |
| Invite `max_uses` | At least 1, or `null` for unlimited. Omitted → 1 |

## Errors

All responses use the [Plat5 error envelope](../standards.md#error-responses).

| Case | Status |
|------|--------|
| A node, member, group, user, binding, key or invite not under the address given; a root-only route on a child node; custom-role writes (`POST`/`PATCH`/`DELETE /roles`) or `/permissions` when `authorizer` is configured; or any role/binding/group/membership route when full-external `authorizer` mode (without `roles`) is active | **404** (service API). Through the gateway a missing node is already a **403** |
| Slug taken by a sibling, or by a root's tombstone; a user already a member; a member or group already holding an unexpired binding for that role on the node; a member already in a group; a custom role `display_name` colliding (case-insensitive) with another custom role or a predefined role slug/display name | **409** `CONFLICT` (`{ field, value }`) |
| Slug malformed or reserved | **422** |
| Role not in the roles document or (when `custom_roles` is enabled) the root's custom roles, or not bindable at the kind | **422** |
| Direct binding or group membership for a member who isn't active and unsuspended in the node's tree, a group not in the node's tree, or sending neither or both of `member_id` and `group_id` | **422**: a member or group belongs to one tree, and a removed or suspended member can't receive new bindings or group memberships |
| Passing `role` or `grants` on member/service-account/invite writes when full-external `authorizer` mode (without `roles`) is active | **422** |
| `required_idp_claims` key not listed in control-plane `policy_claims` | **422** |
| Child kind, on a list or a create, that isn't a kind whose parent is this node's kind | **422** |
| `X-Plat5-Member-Id` naming no active member of the node's tree, or `X-Plat5-User-Id` naming no active user | **400** |
| `GET /nodes/{child_id}/roles?all=true` on a non-root node | **422** |
| Restore with a deleted parent; create under a deleted node | **409** `PARENT_DELETED` (`{ parent_id }`) |
| Restore past `deletion_grace` | **409** `GRACE_EXPIRED` |
| Release the slug of a node that isn't a purged root | **409** `SLUG_NOT_RELEASABLE` |
| Any write to a purged node or to what hangs off it ([lifecycle](../../concepts/lifecycle.md#deleting-restoring-and-purging)): `PATCH`, a child create, adding or changing a binding, member or service account, creating, changing or revoking a service account's key or an invite. Not a slug release, and not a delete that finds nothing left (**204**) | **409** `NODE_PURGED` |
| Changing a revoked key (`PATCH`) | **409** `KEY_REVOKED` |
| Redeem of an email-pinned invite by a user whose verified email doesn't match | **403** `INVITE_EMAIL_MISMATCH` |
| Redeem of an invite that's redeemed, revoked or expired, whose root or target grants are deleted, whose role is no longer valid, or for a suspended user or member | **409** `INVITE_NOT_REDEEMABLE` (`{ reason }`) |
| Deleting a user's only remaining IdP link | **409** `LAST_IDP_LINK` |
| Postgres or external authorizer unavailable | **503** `SERVICE_UNAVAILABLE` |

## Audit details

Identity says what a write changed on `X-Plat5-Audit-Details` ([`concepts/audit.md`](../../concepts/audit.md#details)), as `{ "from", "to" }` for each changed field, and sets `X-Plat5-Audit-Created` on a create. Creates name what they made (`node_id`, `member_id`, `binding_id`, `key_id` with `key_prefix`, `invite_id`). Never a key, a token, or a user id.

A user route that changes a tree names it, so the event lands in that tree's logs too: `POST /roots/{kind}` names the new root and the creator's member; an invite redeem names the root and the new or existing member. They use `X-Plat5-Audit-Nodes` and `X-Plat5-Audit-Member` ([`concepts/audit.md`](../../concepts/audit.md#named-nodes)).

## Credentials

Four credentials: an IdP token (users), a personal user API key (`{brand}-uk-1-…`, users), a human org-scoped member API key (`{brand}-mk-1-…`, user members), and a service-account API key (`{brand}-sa-1-…`, service accounts). There are no sessions. Clients send each as `Authorization: Bearer`; the gateway sends anything that isn't a JWT to identity, so identity alone owns the key format ([secrets](#secrets)).

## Secrets

Identity mints four kinds of secret, all in one format:

```
{brand}-uk-1-{secret}   personal user API keys
{brand}-mk-1-{secret}   human org-scoped member API keys
{brand}-sa-1-{secret}   service-account API keys
{brand}-i-1-{secret}    invite tokens
```

| Part | |
|------|--|
| `brand` | `SECRET_BRAND`. `[a-z][a-z0-9]*`, max 32. Default `plat5`; empty-but-set refuses boot |
| `uk`, `mk`, `sa`, `i` | What the secret is: a user API key, a member API key, a service-account API key, or an invite token |
| `1` | The format's version for that kind of secret |
| `secret` | 32 random bytes, base64url without padding (43 characters) |

Both are hashed at rest (SHA-256 hex) and shown once. List responses carry `key_prefix` or `token_prefix` (the wire prefix plus 4 characters), never the secret. Changing the brand doesn't rewrite stored secrets: old keys stop authenticating and old invite tokens stop redeeming.

Storage: [`internals/identity-schema.md`](../../internals/identity-schema.md).
