# Access

How Plat5 decides who can do what: access rules, tree membership, roles and bindings, credentials, the request pipeline, out-of-band checks, filtered lists, and UI visibility. Schema details are in [reference](../README.md#reference).

## Layered access model

Plat5 separates the **core runtime**, **opt-in tenancy**, **role storage**, and **policy evaluation**, so you can start user-first or adopt an external policy engine without rewriting services or losing multi-tenant boundaries:

| Layer | Owns | User-first (`tenancy` omitted, optional `authorizer`) | Built-in RBAC (`tenancy.roles` only) | `authorizer` + `tenancy.roles` (e.g. Cerbos, OPA) | Standalone `authorizer` + `tenancy` (e.g. Topaz, OpenFGA) |
|---|---|---|---|---|---|
| **Layer 0 — Core** | Users, OIDC/JWTs, personal `user_key`s, `credential_permissions` narrowing, `require_jwt`, rate limits, Ed25519 upstream signing, audit | Always on | Always on | Always on | Always on |
| **Layer A — Tenancy** (`tenancy:`) | Trees, nodes, service accounts, members, member/SA keys, invites, org security policies, `any_member`, `GET /{root}/membership`, `POST /{root}/members/lookup` | Off (no tree routes generated) | Active | Active | Active |
| **Layer B — Assignments** (`tenancy.roles`) | Predefined `/roles` reads, `/bindings`, `/groups`, `creator_role`, `GET …/membership/bindings` | Off | Active (plus optional `custom_roles` & `/permissions`) | Active (feeds resolved role slugs to PDP; `custom_roles` & `/permissions` **404**) | Off (endpoints return **404**; PDP owns assignments) |
| **Layer C — Policy** | Permission checks on routes (`permissions`), node list filtering (`list_permission`), `/access/v1/*` evaluation | Optional external AuthZEN 1.0 PDP on `scope: user` routes declaring `resource` + `permissions` | Built-in RBAC (union of bindings along node chain) | External AuthZEN 1.0 PDP (receives resolved roles at `authorizer.roles_property` on tree routes; `subject: user` on user routes) | External AuthZEN 1.0 PDP (owns both relationships & policy on tree and user routes) |

## The rule

- **Ancestor rule (`tenancy.roles` only — built-in RBAC).** When the deployment declares `tenancy.roles` + `tenancy.creator_role` without `authorizer`, built-in RBAC allows a tree request when the caller holds one of the route's permissions through an unexpired binding on the route's node or an ancestor. Built-in access is the union of those bindings; there are no built-in deny rules.

- **External AuthZEN authorizer (`authorizer: { mode: authzen }`).** A deployment may declare a top-level `authorizer` ([`plat5.yml` authorizer](../reference/config/plat5-yml.md#authorizer)) pointing to an external OpenID AuthZEN 1.0 PDP (such as Topaz, Cerbos, or OpenFGA):
  - **On `scope: user` routes:** any route or method that sets both `resource: { type, id }` and `permissions` is enforced at the gateway via the PDP with `subject: { type: "user", id: "<user_id>" }` (no tree properties) and `resource: { type, id }` (`resource.id` may interpolate `{user.id}` and route `{param}`s). Routes in `scope: user` without `resource` do not call the PDP.
  - **On `scope: <kind>` routes with `tenancy.roles`:** Plat5 stores role bindings, groups, invites, and `creator_role` (`roles` carry `bindable_at` and optional `includes`, with no `permissions` and no `custom_roles`). It resolves the member's roles at the target node and sends them under the flat key `authorizer.roles_property` (default `roles`, e.g. `cerbos.roles` → `{"cerbos.roles": [...]}`). By default, Plat5 sends `[]` when a member holds zero roles so the PDP can still evaluate attribute- or relationship-based rules; set `authorizer.require_roles: true` to short-circuit zero-role members on tree routes to deny without calling the PDP (`require_roles` never applies to `scope: user` routes).
  - **On `scope: <kind>` routes without `tenancy.roles` (full external):** `roles`, `creator_role`, `custom_roles`, `roles_property`, `require_roles`, and `kinds.*.bind_creator` are omitted. The external PDP (such as Topaz or OpenFGA) owns both relationships and policy decisions.

  Whenever `authorizer` is set, the PDP decides every permission-gated route (tree routes, and `scope: user` routes with `resource` + `permissions`), node list filter (`list_permission`), and identity `/access/v1/*` evaluation. Plat5 still enforces authentication, tree membership, org security policies, suspension, credential permission narrowing, rate limits, and audit.

- **Default-deny below the root.** Joining a root grants only whatever role (if any) was passed on the add or invite. With a role that grants no child permissions—or no initial role—members see no child nodes until a role is bound on a child node or at the root. To allow access by default, give new members a role with those permissions.

- **Denied or missing.** A node you can't access and a node that doesn't exist return the same **403** ("permission denied, or it may not exist"), so responses never reveal whether a node exists. There is no separate visibility rule.

- **Node lists.** Plat5 filters node lists to what the caller can see, so `GET /orgs/{organization}/projects` returns only the projects where the caller holds `project`'s `list_permission` ([lists](#lists)). Services never filter node lists by caller.

- **Outside a request.** Background work and checks about another member ask identity using the same rule ([outside a request](#outside-a-request)). Services never rebuild access rules from bindings.


## Who can be in a tree

- **Users.** A user's credential (IdP token or personal API key) reaches every tree they belong to, unless narrowed (by key `allowed_roots` / `allowed_permissions` or JWT `AUTH_SCOPE_CLAIM`) or restricted by a root's security policy. The gateway selects the member for the tree in the path on each request. On user routes (for the user's own data), callers are identified by `X-Plat5-User-Id` instead of a member id.

- **Service accounts.** Belong to one node in a tree and are deleted with it. Each gets a member in its tree (`type: "service_account"`) and can hold bindings anywhere in that tree, never outside it. Service accounts have no `user_id` and cannot call user routes.

- **Joining.** A user is created at first sign-in or when an admin adds them. Someone joins a root by redeeming a root invite (`POST /nodes/{root_id}/invites`, optionally pinned to a verified `email`) or via an admin add (`POST /nodes/{root_id}/members`). When `roles` is configured (built-in RBAC or `authorizer` + `roles`), an invite can grant a root `role`, roles on specific child nodes (`grants`), both, or neither—so single-project access needs no separate "guest" concept.

- **Groups.** A flat collection of active members (users or service accounts) belonging to one root tree, available whenever `roles` is configured. Groups never nest and never cross trees. A group holds bindings on any node in its tree, and its members inherit them.

- **Closed world.** A tree's data refers only to its own nodes and members. Plat5 enforces half of this by sending `X-Plat5-User-Id` only on user routes and in user events (which carry no tree); services maintain the other half by convention. Users cross trees; data doesn't. This is a data-isolation convention, not a privacy boundary—services and operators can still correlate a user across trees.


## Roles and bindings

| Piece | Says | Owner |
|-------|------|-------|
| Route `permissions` | Enforced authorization permissions (any one of them, as a string or array) plus credential narrowing; on `scope: <kind>` may also be `any_member` (Layer A tenancy check; authorizer not consulted). On `scope: user`, requires top-level `authorizer` and `resource` | The service's file |
| Route `credential_permissions` | Explicit opt-in for permission-narrowed credentials (`allowed_permissions` / scoped JWTs) on un-authorized routes (`scope: user` without `resource`, or `scope: <kind>` with `permissions: any_member`). Never consults RBAC or an external `authorizer` | The service's file |
| Top-level `authorizer` & route `resource` | Optional external AuthZEN 1.0 PDP (standalone or combined with `tenancy.roles`) and per-route record-level `resource: { type, id }` template (valid on both `scope: <kind>` and `scope: user` routes) | `plat5.yml` / the service's file |
| Role | Which permissions it grants (in `tenancy.roles`-only mode), roles it includes, and where it can be bound | `tenancy.roles`, or a root's custom roles (`tenancy.custom_roles`) |
| Binding | This member or group holds this role on this node (optionally with `expires_at`) | Identity, written through the node API |

The gateway checks the caller's permissions on the route's node against the route (from admit in built-in RBAC mode, or via the configured external `authorizer`, forwarding Plat5-resolved roles when `roles` is set). Services see none of it.

Endpoint availability follows the active authorization mode:

- **`roles` only** (built-in RBAC): all RBAC endpoints work, including optional `custom_roles` and `/permissions`.
- **`authorizer` + `roles`**: predefined `/roles` reads, `/bindings`, `/groups`, and `GET …/membership/bindings` (`/memberships/{member_id}`) stay active and feed resolved role slugs into the PDP; custom-role writes (`POST`/`PATCH`/`DELETE /roles`) and `/permissions` return **404**.
- **`authorizer` only** (full external): all identity RBAC endpoints (`/bindings`, `/groups`, `/roles`, `/permissions`, `GET …/membership/bindings`) return **404**. Layer A endpoints (`GET /{root}/membership`, `/members`, `/members/lookup`, `/service-accounts`, `/invites`, `/security-policy`, keys) remain live.

In built-in RBAC mode, a deployment can also grant `["*"]` on its roles if it wants services to decide access themselves.

Credentials can be narrowed below their owner's permissions:

- **Personal user keys** (`user_api_keys`, `{brand}-uk-1-…`): support `allowed_permissions`, `allowed_roots`, `allowed_cidrs`, and `expires_at`.
- **Member keys** (`member_api_keys`, `{brand}-mk-1-…`) and **service-account keys** (`service_account_api_keys`, `{brand}-sa-1-…`): support `allowed_permissions`, `allowed_cidrs`, and `expires_at`, and are confined to one member stint.
- **JWTs**: support permission narrowing via `AUTH_SCOPE_CLAIM` (or per-issuer `scope_claim` in `IDP_CONFIG_FILE`).

The gateway enforces credential permissions identically in both built-in RBAC and external `authorizer` modes: effective permissions are the exact intersection with the credential's `allowed_permissions`. `*` is never a wildcard on credential permissions; omit `allowed_permissions` or pass `[]` on an API key for unrestricted access.

A root may also define an **org security policy** (`GET/PATCH /nodes/{root_id}/security-policy`) with `allow_personal_keys`, `allow_member_keys`, `allow_service_account_keys`, `allowed_cidrs` (root-wide IP allowlist enforced by the gateway), and `required_idp_claims` (JWT claim checks restricted to keys listed in top-level `policy_claims`; unlisted keys fail with **422**). Because `required_idp_claims` evaluates JWTs only, pair it with `allow_personal_keys: false` and `allow_member_keys: false` if human API keys must not bypass IdP requirements such as MFA.

When `custom_roles` is enabled (`custom_roles: true` or `custom_roles: { permissions: { … } }`), each root can define ULID-keyed custom roles via identity's API alongside predefined roles. Custom roles draw from the permission catalog, can never grant `*`, and must have a case-insensitive unique `display_name` per root (not colliding with any custom or predefined role). Setting `custom_roles: false` immediately stops existing custom roles from granting permissions and hides them from role reads.

Bindings accept an optional expiry (`expires_at` or `expires_in`). Expired bindings grant no permissions and are excluded from admit, evaluation, search, and lists. Re-binding the same `(subject, node, role)` replaces the expired row while keeping the same `member_id`.

The roles document's fields: [`plat5.yml` roles](../reference/config/plat5-yml.md#roles). The permissions identity's and audit's routes require by default: [`plat5.yml` built-in services](../reference/config/plat5-yml.md#default-permissions).

### Resolution

Whenever `roles` is configured, identity resolves the member's effective roles (and, in built-in RBAC mode, permissions) at admit, for one member on one node chain ([`reference/api/internal.md`](../reference/api/internal.md#admit)).

1. Take the member's unexpired direct bindings and the unexpired bindings of every group the member belongs to, on every node in the chain: the route's node and each ancestor.
2. Drop any binding whose role isn't in the roles document (or, when `custom_roles` is enabled in built-in RBAC mode, the root's custom roles), or isn't bindable at its node's kind.
3. Expand each predefined role's transitive `includes` into `roles` (forwarded to the external PDP when `authorizer` + `roles` is configured); in built-in RBAC mode, `permissions` is the union of the remaining roles' permissions.

In built-in RBAC mode, `*` is every permission: the gateway matches it to any route permission. A route can't require `*` itself. `GET …/membership/bindings` shows a caller the same answer for themselves.

### Assigning

| Write | `roles` configured (`roles` only or `authorizer` + `roles`) | Standalone `authorizer` (no `roles`) |
|-------|--------------------------------------------------------------------|-----------------------------------------|
| Create a node | If `bind_creator` is on, creator gets `creator_role` on it | Creates the node; no role binding is created |
| Create a root | Active caller always gets a member (returned as `creator_member_id`); if `bind_creator` is on, also gets `creator_role` on the root | Active caller always gets a member in the new tree (`creator_member_id`, no role) |
| Add a member to a root | Optional `role` in the body (bound at root when passed) | Creates the member; `role` must be omitted (**422** if passed) |
| Redeem a root invite | Optionally binds the invite's `role` at the root and/or each of its `grants` | Creates the member; `role` and `grants` must be omitted (**422** if passed) |
| Create a service account | Optional `role` in the body (bound at the node it belongs to when passed) | Creates the service account + member; `role` must be omitted (**422** if passed) |
| Bindings, groups, predefined role reads | `role` required on bindings (`member_id` or `group_id`); optional `expires_at` / `expires_in`; suspended members rejected (**422**) | Endpoints return **404** (policy lives in the external PDP) |
| Custom roles (`POST`/`PATCH`/`DELETE /roles`) & `/permissions` | Available only in `roles`-only mode with `custom_roles` enabled (**404** when `authorizer` is configured) | Endpoints return **404** |

When `roles` is configured, a role not in the roles document or (in built-in RBAC mode) the root's custom roles, or not bindable at the node's kind, is **422**. A direct binding for someone who isn't an active, unsuspended member of the tree, or for a group of another tree, is **422**.

A member or group may hold multiple distinct roles on the same node; `(member_id, node_id, role)` and `(group_id, node_id, role)` are unique among live bindings (creating a binding when an expired one exists for the same tuple replaces it). Changing a binding's role or expiry is a `PATCH` of that binding.

### Who may assign

In built-in RBAC mode, identity enforces a **Layer B permission ceiling** on customer-plane grant mutations: a caller cannot grant permissions they do not hold at the target node (intersected with any credential narrowing from `allowed_permissions` or JWT permission claims). This applies to creating or updating bindings, adding a member to a group (checked against every live binding on the group), creating or updating custom roles, creating invites (checked at the root and every grant target), adding members with a role, creating service accounts with a role, and minting or updating API keys (including service-account keys). Granting a wildcard (`*`) role requires holding `*` with an un-narrowed credential. Violations return **403** (`FORBIDDEN`). Operator-plane calls bypass this ceiling.

Service accounts, their keys, and groups are managed under the same route permission as bindings, `<kind>:bindings:write` by default: creating a service account can bind a role, and adding a member to a group grants them every role bound to that group. A service account belongs to the tree, not its creator; its bindings are its own, and its keys carry them.

In external-authorizer modes (`external_with_roles` and `external`), Plat5 does not evaluate role permissions, so delegation rules and grant ceilings are owned by the external PDP (e.g., via route policies on `<kind>:bindings:write`). Give `<kind>:bindings:write` only to members permitted by your policy to manage assignments at that kind.

## Credentials

Every credential is `Authorization: Bearer`. A value of three dot-separated segments is a JWT; anything else is sent to identity as a key, so identity alone owns the key format ([secrets](../reference/api/identity.md#secrets)).

Any credential works on any kind-scoped route unless restricted. A user's JWT or personal key (`{brand}-uk-1-…`) reaches every tree they belong to (subject to `allow_tree_scope`, `allowed_roots`, and each root's security policy), and admit selects the member for the tree in the path. A member key (`{brand}-mk-1-…`) or service-account key (`{brand}-sa-1-…`) works only for that member in its own tree and never on user routes.

Routes marked `require_jwt: true` (such as self-service `/membership/keys`, `/user/keys`, and `DELETE /user`) require an interactive, un-narrowed JWT; API keys and narrowed JWTs are refused with **403**.

On personal keys, `allow_user_scope` and `allow_tree_scope` (both default `true`) independently control user-route vs tree-route access: `allow_user_scope: false` blocks user routes (**403**), `allow_tree_scope: false` creates a personal-only key that blocks all tree routes (**403**), and `allowed_roots` with `allow_user_scope: true` allows both personal routes and those specific roots. A personal key with `allowed_permissions`—or a narrowed JWT—is intersected against `permissions` on authorized routes (both tree routes and `scope: user` routes with `resource` + `permissions`), and can call an un-authorized route (`scope: user` without `resource`, or `scope: <kind>` with `permissions: any_member`) only when that route opts in with a matching [`credential_permissions`](../reference/config/services.md#credential-permissions) entry and does not set `require_jwt: true`; un-authorized routes without `credential_permissions` fail closed with **403** for narrowed credentials.

**JWT.** A signed JWT access token from a configured issuer (`IDP_CONFIG_FILE` or single-issuer `AUTH_*` shorthand), verified against its JWKS ([`reference/idp.md`](../reference/idp.md)). The gateway reads the issuer, the subject claim (`subject_claim` / `AUTH_SUBJECT_CLAIM`), the first non-empty name claim (`name_claims` / `AUTH_NAME_CLAIMS`), optional verified email claim (`email_claim` / `AUTH_EMAIL_CLAIM`), optional permission narrowing claim (`scope_claim` / `AUTH_SCOPE_CLAIM`), and any policy claims listed in top-level `policy_claims` in config, and sends them to admit as `idp`.

**Key.** Sent to admit as `credential`, as presented. A key may carry an IP allowlist (`allowed_cidrs`), `allowed_permissions`, personal scope controls (`allow_user_scope`, `allow_tree_scope`, `allowed_roots` on personal keys only), and `expires_at` ([`reference/api/identity.md`](../reference/api/identity.md#key)); an expired or revoked key is `valid: false` (**401**), and a client IP outside `allowed_cidrs` is refused with **401**, counted by the failed-auth IP limiter.

## How a request is decided

Every route, in order:

1. **Match.** Unmatched → **404**. Take the chain params from the path, root first (`{organization}`, `{project}`).
2. **Authenticate and admit.** Verify the JWT, or take the key, then admit from cache when possible ([admit](../reference/api/internal.md#what-the-gateway-answers)). A missing or locally refused JWT, or `valid: false` (bad credential), returns **401**. On a user route, a service account, member key, or personal key with `allow_user_scope: false` returns **403**. On a kind route, `allow_tree_scope: false`, a client IP outside the root's `allowed_cidrs`, or admit finding no active member (missing node, not in tree, excluded by `allowed_roots`, or rejected by the root's security policy) returns **403** ("permission denied, or it may not exist").
3. **Permissions / authorizer.** Routes with `require_jwt: true` require an un-narrowed interactive JWT (**403** otherwise).
   - **On a `user` route with `resource` + `permissions`:** intersect `permissions` with any credential narrowing (`allowed_permissions` or narrowed JWT; `*` never matches), then evaluate against the top-level AuthZEN `authorizer` with `subject: { type: "user", id: "<user_id>" }` and the expanded `resource: { type, id }`. Denied returns **403** ("permission denied, or it may not exist") with `permissions` in `details`, counted by the failed-auth IP limiter. Authorizer error or timeout returns **503**.
   - **On a `user` route without `resource`:** un-narrowed user credentials pass; narrowed credentials must hold one of the route's declared `credential_permissions` (exact match; `*` never matches; never calls an external `authorizer`). Without `credential_permissions`, narrowed credentials fail closed with **403**.
   - **On a `<kind>` route with `permissions: any_member`:** un-narrowed members pass once admitted; narrowed credentials fail closed with **403** unless the route declares a matching `credential_permissions` entry (built-in child-node list routes automatically declare `credential_permissions: [<child.list_permission>]`).
   - **On a `<kind>` route with policy `permissions`:** intersect with any credential narrowing and check either built-in RBAC permissions (`*` matches any permission) or the configured top-level `authorizer` (using the route's `resource` template when set, or the target node). Denied returns **403** ("permission denied, or it may not exist") with `permissions` in `details`. Authorizer error or timeout returns **503**.
4. **Rate limit.** When rate limiting is enabled and the route has policies, every policy on the route is checked at once (using the root's `rate_limit_tier` override on kind routes, or the user's `rate_limit_tier` override on user routes, when present) and counted only if all pass ([rate limits](../reference/config/plat5-yml.md#rate-limits)). Otherwise **429**.
5. **Fill.** Substitute the placeholders in `upstream`. A param value of `.` or `..`, or one holding `/`, `?` or `#`, is **400**.
6. **Audit intent**, on an audited route with audit on (`sync` mode waits on the write → **503** on failure; `async` mode forwards and queues one completed event after the response; [`concepts/audit.md`](audit.md#delivery)). The gateway's own **403**s, **400**s and **500**s after admit are recorded as one background event.
7. **Forward** with the caller's headers ([`reference/headers.md`](../reference/headers.md)). Slugs never reach a service.
8. **Outcome**, in the background, then respond.

Both **403**s on a kind route, admit finding no member and no permission held, take one path: the same body, `details.permissions` included, both counted by the failed-auth IP limiter (when rate limiting is enabled), and over its budget the same **429**, with only `Retry-After`. So no answer says whether a node exists, not even once the limiter's bucket is full. An `any_member` route names no permissions: its only **403** is the admit one, the caller not in the tree. Both come before the rate limit, so only callers the route lets through spend its budgets: a member with no permission on a project can't drain its `count_at: project` budget. Probing permissions is bounded like probing nodes, by the failed-auth IP limiter. The intent is written after the permission check, so during an audit outage a **503** never says whether a node exists.

**The failed-auth IP limiter** (active when rate limiting is enabled) counts, per [client IP](../reference/gateway.md#client-ip), the **401** for `valid: false`, admit refusals on a kind route, and permission / `require_jwt` **403** denials. Nothing else is counted: not a JWT refused locally, an unmatched route, a user-route credential-type **403** ("This credential can't use user routes."), or a route check's `false` (a member loading a page isn't failing auth). Over its budget, a counted answer is **429** instead ([numbers and headers](../reference/gateway.md#rate-limits)).

On a `public` route, authenticate and admit is skipped and there is no caller. On a user route, the chain is empty and the caller is the user's `user_id`.

## How fast changes reach the edge

The gateway caches each admit ([`reference/gateway.md`](../reference/gateway.md#cache)) and long-polls identity's invalidation feed (`GET /internal/admit-invalidations`). A removed binding, group change, custom role or security policy edit, role config apply, deleted/restored/purged node, suspended or deleted user, deleted service account, revoked key, or key IP allowlist change reaches every gateway replica within about a second (milliseconds on a single identity replica). `ADMIT_CACHE_TTL` bounds staleness if the invalidation feed is disconnected. A refusal is cached only for `ADMIT_NEGATIVE_CACHE_TTL`, so a fresh invitee or a new node works within seconds.

## Outside a request

The gateway decides for the caller of a request. Service code needs out-of-band answers in three cases:

- work outside a request: notifications, digests, scheduled reports, outbound webhooks, queued jobs;
- checks about another member inside a request: an assignee, a mention, a share;
- cross-node queries inside a broader scope (for example, listing a member's tasks or searching across every project they can read in an org).

A member or user can lose access while staying active (a binding, group membership, or external PDP tuple removed, or a role edited), and no event says so. So the service asks identity, when the work runs, whether member M holds permission P on node N—or, when top-level `authorizer` is configured, whether user U holds permission P on resource `(type, id)`—([evaluation](../reference/api/internal.md#access-evaluation)), or which live nodes of kind K under a scope node member M holds permission P on ([resource search](../reference/api/internal.md#resource-search)). Identity answers yes only when the gateway would admit the subject:

- **For `subject.type: "member"`:** the node exists, is of the kind asked about, and it and its ancestors are live; M is an active, unsuspended member of the node's tree with an admissible principal; and a binding of M's on the node or an ancestor grants P ([resolution](#resolution)), or (when top-level `authorizer` is configured) the external AuthZEN PDP allows `(member:M, P, kind:N)`.
- **For `subject.type: "user"`:** top-level `authorizer` is configured, U is an active (non-suspended, non-deleted) user principal, and the external AuthZEN PDP allows `(user:U, P, type:id)`.

Anything else is no, never an error: a deleted, purged or unknown node, a removed, suspended or unknown member or user, a member of another tree, a kind that isn't the node's, or a `user` evaluation without an external `authorizer`. Identity keeps no cache for these answers, so a removed binding or revoked tuple is no at once (an unavailable external authorizer answers **503**).

Checking is the service's job. Plat5 can't see what a service sends or to whom, so a service that skips the check gets no error, only a leak.

## Lists

`/nodes/{node_id}/children/{kind}` and `/users/{user_id}/nodes` return only the nodes the caller can see.

- **Which permission.** The kind's `list_permission`, from config.
- **Where.** At each listed node, from the union of the caller's unexpired bindings on it and its ancestors ([resolution](#resolution)), or from the external `authorizer` when configured.
- **Who.** On a child list, the member in `X-Plat5-Member-Id`, which the gateway sends; without the header the list is the full list, so any front door can list. On `/users/{user_id}/nodes`, that user's active, unsuspended members in every tree (restricted to `X-Plat5-Allowed-Roots` when a personal key sets `allow_tree_scope: false` or `allowed_roots`). On both routes, when a narrowed credential is used (`X-Plat5-Credential-Permissions`), only kinds whose `list_permission` is permitted by the credential are returned.
- **Deleted.** `?status=deleted` uses the same permission, counting the deleted node's own bindings too: they're kept until purge. That includes a deleted org, which has nothing above it: `GET /user/nodes?kind=organization&status=deleted` is how a user finds one. As at admit, only the deleted node's own bindings count beside live ones: a node whose ancestor is deleted too isn't listed, since it can't be restored before that ancestor. Restoring still needs the restore route's permission.

This is why child list routes require `any_member`: anyone in the tree may ask, and the answer is what they can see. A project-only member gets their projects from `GET /orgs/{organization}/projects`, not a 403.

## What a UI shows

A UI hides what the caller can't use, and shows who the caller is on a node. Two answers, both for the caller only:

- **Route checks**, for hiding. The UI sends `POST /access/routes` to the gateway with a batch of requests it might make, by method and public path, and the gateway answers whether each would be allowed: the route match, admit, and permission check or batched external authorizer call, the same steps as a request ([route checks](../reference/gateway.md#route-checks)). The UI asks by route, never by permission name: permissions are the deployment's, and roles can change them with an apply. A node the caller can't reach answers `false`, so a check tells no more than a **403** would.
- **`GET /{root}/membership`** (Layer A, always live in every authz mode) returns the caller's `Member` (`{ id, type, name, email, status }`), so a UI can always identify "you" in member lists even in full-external `authorizer` mode.
- **`GET …/membership/bindings`** (Layer B, available whenever `roles` is configured — `roles` only or `authorizer` + `roles`) returns `{ member_id, status, bindings }` plus `permissions` in built-in RBAC mode (`permissions` is omitted when `authorizer` is set). When `authorizer` is used without `roles`, this route returns **404**.

Both are advisory. The gateway decides every request when it's made, so a page shown on a stale answer gets the usual **403**, and a check can't grant anything.

## Other front doors

Services do no auth, so anything on the private network that speaks a service's API can call it: an operator plane, an internal job, a custom gateway. Each is its own product with its own docs and rules. Base Plat5 defines no operator headers, roles or routes.

What a service can rely on is its own API: paths with node ids, and the headers it documents as required. A front door that calls a service needing `X-Plat5-Member-Id` supplies one, or the service refuses the request as malformed.
