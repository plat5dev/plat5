# Model

> The concepts and principles everything else builds on. When another doc disagrees with this page, the other doc is wrong.

Plat5 sits in front of your services as the security and compliance front door for APIs. It owns credentials (multi-issuer OIDC/JWTs and narrowed API keys), edge authorization, tiered rate limits, Ed25519 upstream request signing, lifecycle events, and two-tier tamper-resistant audit logs — plus optional multi-tenant trees (`tenancy:`) with isolation boundaries, per-root security policies, membership, and hierarchy RBAC. Services own their domain data and SQL scoping (with optional database-level defense in depth such as PostgreSQL RLS), plus record-level list filtering and external PDP tuple writes when needed.

Multi-tenant trees are opt-in:

- **User-first (no `tenancy:`):** omit `tenancy:` when your product centers on users and shared records rather than isolated tenant workspaces. Routes live under `scope: user` and `scope: public`, optionally enforcing record-level permissions at the edge via a top-level OpenID AuthZEN 1.0 `authorizer`.
- **Multi-tenant (`tenancy:` configured):** declare `1..N` root **kinds** (`workspace`, `organization`, …) and optional nested child kinds (`organization → project → …`) when you need tenant isolation boundaries, slug routing, per-root security policies, and inherited access.

On every request, the gateway answers who is calling (the credential), which scope or node the request targets (the path), and whether the caller may call the route (via credential narrowing, built-in tree RBAC, or an external AuthZEN 1.0 authorizer). On tree routes it forwards verified node ids and the caller's member id (slugs never reach a service); on user routes it forwards the caller's user id.

## Concepts

| Concept | What it is |
|---|---|
| **Root kind** | A top-level kind under `tenancy.kinds` with no parent (`organization`, `workspace`, …). Each root node is an **isolation boundary** owning members, groups, invites, custom roles, security policy, rate-limit tier, and a deployment-wide slug namespace (with tombstones on purge). Deployments may omit `tenancy` or declare `1..N` root kinds ([`plat5.yml` tenancy](../reference/config/plat5-yml.md#tenancy)) |
| **Child kind** | A nested kind under `tenancy.kinds` with one parent kind (`project`, `environment`, …). Child nodes form **nested scopes** inside their root's tree, inherit access downward, and release their slug per `(parent_id, kind)` on purge |
| **Node** | One instance of a kind: `id`, `kind`, `parent_id`, `root_id`, `slug`, `display_name`, `status`. Everything else about a node is service data keyed by its id (roots also have optional `security-policy` and `rate-limit-tier` sub-resources) |
| **Chain** | A node and its ancestors, root first. Each kind has one chain of kinds, so each node has one canonical chain |
| **User** | An end user (`id`, `name`, IdP-attested read-only `email`, `status`, `idp_links`). Created at first sign-in or when an admin adds them. `user_id` is sent only on user routes (`X-Plat5-User-Id`) and in user events, never on tree routes |
| **Service account** | A machine identity belonging to a node of a tree, deleted with it. Gets a member in its tree (`type: "service_account"`) and can hold bindings anywhere in that tree, never outside it |
| **Member** | A user's or service account's presence in one tree (`id`, `type: "user" \| "service_account"`, `name`, `email` projected read-only from User or `null` for service accounts/deleted users, `status`). Never exposes `user_id`. One active per principal per tree, kept after removal. Can be reversibly suspended within a tree. The id services see as the caller on tree routes (`X-Plat5-Member-Id`) |
| **Group** | A flat collection of active members in one tree, owned by its root (Layer B, when `tenancy.roles` is configured). A group holds bindings like a member, and every member in the group inherits them |
| **Binding** | A role for a member or a group on one node of its tree, optionally expiring (`expires_at`), when `tenancy.roles` is configured. A subject can hold multiple distinct roles on the same node |
| **Role** | A named role bindable at some kinds: predefined in `tenancy.roles` (mapping to permissions in built-in RBAC, or forwarded as role slugs when paired with an external `authorizer`), or (when `tenancy.custom_roles` is enabled in built-in RBAC) defined per root via identity's API ([`concepts/access.md`](access.md)). Plat5 names no roles |
| **Permission** | What an authorized route requires (`permissions`), what an un-authorized route opts into for credential narrowing (`credential_permissions`), and what a service asks identity about outside a request |
| **Authorizer** | An optional external OpenID AuthZEN 1.0 PDP configured at the top level (`authorizer: { mode: authzen }`), used on `scope: user` routes declaring `resource` + `permissions`, and/or on tree routes (standalone or paired with `tenancy.roles` via `authorizer.roles_property` and optional `authorizer.require_roles`) ([`plat5.yml` authorizer](../reference/config/plat5-yml.md#authorizer)) |
| **Security policy** | Optional per-root guardrails enforced at admit: `allow_personal_keys`, `allow_member_keys`, `allow_service_account_keys`, root-wide `allowed_cidrs`, and `required_idp_claims` ([`concepts/access.md`](access.md#roles-and-bindings)) |
| **Route scope** | `scope: <kind>` addresses a node of that kind (requires `tenancy`); `scope: user` is the caller as a user, with no node (optionally enforcing record-level AuthZEN via `resource` + `permissions`); `scope: public` has no caller ([`reference/config/services.md`](../reference/config/services.md)) |
| **Credential** | A verified IdP JWT (from `1..N` trusted issuers) or one of three non-overlapping API key classes: personal `user_key` (`{brand}-uk-1-…`), single-tree human `member_key` (`{brand}-mk-1-…`), or node-owned `service_account_key` (`{brand}-sa-1-…`). Keys may be narrowed with `allowed_permissions`, `allowed_roots` (`user_key`), `allowed_cidrs`, and `expires_at` |
| **Front door** | Anything on the private network that calls services. Plat5's gateway is one; an operator plane is another |
| **Audit log** | Per root, per user for their user routes, and per `<type>:<id>` resource. Automatic perimeter capture (`source: "gateway"`) plus opt-in transactional service outbox writes (`source: "service"`) ([`concepts/audit.md`](audit.md)) |
| **Lifecycle event** | What's created, suspended, reactivated, and ended, in one log: node created/deleted/restored/purged (`parent_id`), member created/suspended/reactivated/removed (`member_type`), user created/suspended/reactivated/deleted ([`concepts/lifecycle.md`](lifecycle.md#lifecycle-events)) |

## Ids and slugs

Every database resource id in Plat5 is a lowercase ULID with no type prefix (`01jbx9q3t5vk8m2n4p6r7s8t9w`). Ids are stored, returned, and accepted only in lowercase; uppercase ids match nothing. Config-defined entities (kinds, predefined roles, rate-limit policies) use their configured slug instead. Other ids match their purpose: lifecycle event `id`s are sequence numbers, `request_id` is a UUIDv4, and audit `created_id` is whatever the service sends. Secrets keep a prefix for leak scanners: personal user API keys (`{brand}-uk-1-…`), member API keys (`{brand}-mk-1-…`), service account API keys (`{brand}-sa-1-…`), and invite tokens (`{brand}-i-1-…`).

Every node has a slug, fixed at creation. Fixed rules, not config:

| Rule | |
|------|--|
| Shape | Lowercase letters, digits and hyphens; starts with a letter, doesn't end with a hyphen; 3 to 63 characters. Never an id: ids start with a digit |
| Uniqueness | Per `(parent_id, kind)`. Roots have `parent_id = NULL` and share one global root namespace per kind |
| Reuse | A child node's slug is free again once the node is purged. A root's slug never is: a purged root keeps its row as a tombstone (slug, id, kind) so an external config holding an old org slug can't silently route to a stranger's org. An operator can release a purged root's slug ([slug release](../reference/api/identity.md#nodes)) |
| Generation | Omitted on create: generated from the display name, lowercased, with each run of other characters as `-`, trimmed. Prefixed with the kind name when it would start with a digit or be too short (`project-42`). `-2`, `-3` on collision; reserved slugs and root tombstones count as taken |
| Reserved | `reserved_slugs` in config. **422** |

A path segment that starts with a digit is read as a node id, anything else as a slug. Both resolve under the previous node.

## Principles

1. **The core runtime is always on; multi-tenant trees (`tenancy`) are opt-in.** When `tenancy` is enabled, the tree is config, nodes are data, roots are isolation boundaries, and child kinds are nested scopes.
2. **Plat5 owns credentials, perimeter enforcement, and (when enabled) the tree; services own domain data.**
3. **Perimeter and hierarchy access are enforced at the front door** (and outside requests by asking identity). Services never validate JWTs or re-implement hierarchy RBAC; when a domain requires fine-grained record-level list filtering or ReBAC tuple writes, services compose directly with the external AuthZEN PDP.
4. **The path names the node (or resource); the credential names the caller.**
5. **Services see node ids and the caller's member id on tree routes, and a user id only on user routes and in user events.**
6. **Clean Layer 0 / A / B / C separation.** Layer 0 (users, credentials, rate limits, upstream signing, audit) works standalone; Layer A (opt-in `tenancy`: roots, nodes, members, service accounts, invites) is invariant across authz modes; Layer B (`tenancy.roles`, groups, bindings) never fakes permissions when Layer C is external; Layer C (external AuthZEN) stays pure protocol across both user and tree scopes.
7. **The deployment's data, not Plat5's names.** Kinds, roles, permissions, authorizer, and routes are all config (plus optional per-root custom roles).
8. **Config changes are planned before they apply; deletes are soft only for nodes.** A deleted node can be restored until it's purged. Deleting a service account, a binding, a group, a custom role or an account is final.
9. **Defaults, not limits.** Where reasonable teams would choose differently, Plat5 picks a default and the deployment can change it. Plat5 fixes only what isolation, security, or the shared contract needs.

## Where each decision lives

| Question | Decided by |
|---|---|
| Who is this? | The IdP or identity, from the credential |
| Which node? | The path, resolved by the gateway from slugs or ids |
| May they call this route on this node? | The gateway: org security policy, credential permissions, and either built-in bindings (node + ancestors) or the external AuthZEN authorizer |
| Does this member hold this permission on this node, outside a request or for someone other than the caller? | Identity, asked by the service, from built-in bindings or the external AuthZEN authorizer ([access](access.md#outside-a-request)) |
| Which nodes can they see? | Plat5, filtering node lists by each kind's `list_permission` (via built-in bindings or the external authorizer) |
| May they touch this record inside a node? | A route's `resource` template evaluated against the external AuthZEN authorizer at the gateway, and/or the service's state rules |
| Is this valid for the resource's current state? | The service |
| Who did it? | The record, when logic needs it (the member id as author or owner); audit otherwise |

## Where a field goes

When a service is tempted to store a member id, ask what should happen to it if that member left tomorrow.

| Answer | It's… | It lives in |
|---|---|---|
| Nothing; it's a record of what happened | History | Audit |
| Someone else takes it over | A relationship, like assignee or reporter | Service data. Set by the client, governed by edit permission |
| It stays theirs | Authored, like a comment, an approval or a published version | Service data with `X-Plat5-Member-Id` as its author. A lookup shows a former member's name |
| It goes away with them | Owned, like a subscription or a notification setting | Service data keyed by the member id. Cleaned up on `member.removed` |

Data about the user themselves, the same in every tree (a profile, a setting), is keyed by the user id and served on user routes. Tree data is keyed by member ids, never a user id.

**Record the member id when logic depends on who did it; never decide access from it yourself.** The gateway decides for the caller; for anyone else, or outside a request, ask identity ([access](access.md#outside-a-request)). Separation of duties ("you can't approve your own change") is a state rule comparing two member ids on two records, not an access check. Product features never read audit.

## Next

| To understand | Read |
|---|---|
| Who can do what, and how a request is decided | [`concepts/access.md`](access.md) |
| How nodes and members are created, deleted, restored and purged | [`concepts/lifecycle.md`](lifecycle.md) |
| How the deployment's config is applied | [`concepts/config.md`](config.md) |
| What gets audited | [`concepts/audit.md`](audit.md) |
