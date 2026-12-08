# Identity schema

How `identity` stores the model in Postgres (schema `identity`). For implementers; clients depend on the [service API](../reference/api/identity.md), not on these tables.

The canonical SQL DDL lives in [`services/identity/db/migrations/`](../../services/identity/db/migrations/) (starting with [`001_init.sql`](../../services/identity/db/migrations/001_init.sql)).

## Tables

| Table(s) | Purpose |
|----------|---------|
| `nodes`, `node_ancestors` | Node hierarchy (`id`, `kind`, `parent_id`, `root_id`, `slug`, `status`, soft-delete grace & `deletion_id`, root-only `rate_limit_tier`) plus a closure table (`depth = 0` is self) for fast subtree and ancestor queries. `nodes_slug_uidx` enforces unique non-null slugs per `(COALESCE(parent_id, ''), kind, slug)` |
| `principals`, `idp_links` | Internal credential owners (`user` or `service_account`, `status`, `name`, synced verified `email`, user-only `rate_limit_tier`, service account `node_id`) and unique `(issuer, subject)` IdP links (`ON DELETE CASCADE`) |
| `members` | One active row per `(principal_id, root_id)` (`members_active_uidx`) — the tree-scoped ID services see. Stores `member_type` (which outlives a deleted principal), reversible `suspended_at`, permanent `removed_at`, and `removed_name` (frozen display name snapshot captured on member or service-account removal for historical member lookups; cleared to `NULL` on GDPR user account deletion) |
| `groups`, `group_members` | Flat collections of active members within one root tree (built-in RBAC / `roles`-managed modes) |
| `custom_roles` | Root-scoped ULID-keyed custom roles (`permissions` never `*`, case-insensitive unique `display_name` per root) |
| `bindings` | Direct (`member_id`) or group (`group_id`) role grants on a `node_id` with optional JIT `expires_at` (`CHECK` enforces exactly one subject) |
| `user_api_keys`, `member_api_keys`, `service_account_api_keys` | SHA-256 hashed secrets (`key_hash`), display `key_prefix`, narrowing rules (`allowed_cidrs`, `allowed_permissions`, and `allowed_roots`, `allow_user_scope`, `allow_tree_scope` on user keys), `expires_at`, and `revoked_at` |
| `root_security_policies` | Per-root key-type switches (`allow_personal_keys`, `allow_member_keys`, `allow_service_account_keys`), `allowed_cidrs`, and `required_idp_claims` JSONB |
| `invites` | Root-scoped hashed invite tokens (`token_hash`, `token_prefix`), optional `email`, optional `role` and child `grants` JSONB, `max_uses`/`use_count`, `status`, and `expires_at` |
| `log_state` | Singleton metadata row holding DB-generated `timeline_id` (for deterministic PITR fork detection) and the `(pruned_xid, pruned_seq)` watermark for pruned admit invalidations |
| `events`, `admit_invalidations` | Append-only lifecycle log (`events` also records `creator_member_id` on `node.created` and originating `request_id` for correlation) and short-lived gateway admit-cache invalidations, both ordered by Postgres 17 commit visibility `(txid XID8, id BIGINT)` |

Ids are lowercase ULIDs with no prefix ([ids](../concepts/model.md#ids-and-slugs)). Internal `principals.id` values never leave identity; a user's `user_id` is a separate id, sent only on user routes and in `user.*` events.

## Invariants the code enforces

The rules themselves live in [access](../concepts/access.md) and [lifecycle](../concepts/lifecycle.md). What the tables and transactions hold to:

- **Members.** At most one active member per principal per tree (`members_active_uidx`). `removed_at` is set once and never cleared. An active member always has its principal (`CHECK (removed_at IS NOT NULL OR principal_id IS NOT NULL)`): only a removed member's `principal_id` is ever `NULL`. Membership is independent of bindings: removing bindings, groups, custom roles, or purging a child node never auto-removes a user member.
- **Closed world.** A binding's node is under its member's or group's root. A service account's member is in the tree of its `node_id`.
- **Roles.** A binding's `role` is kept as written. A role that is missing, or not bindable at the binding's kind, grants nothing.
- **Deletions.** Each delete stamps one `deletion_id` on every node it soft-deletes; restore matches on it. A node already deleted keeps its own `deletion_id`.
- **Purge.** Purge sets `status = 'purged'` and keeps the row. Below a root it sets `slug` to `NULL`, freeing it; a purged root keeps its slug as a tombstone until an operator releases it.
- **Tree locking for member writes.** Writes that touch members lock the tree's root so "one active member" cannot race.
- **Account deletion.** Removes the members found with their trees locked, then locks the principal row `FOR UPDATE`, removes any member a concurrent join inserted (the join's foreign key held the row, so the lock waited for it), and deletes the principal. Any join inserting after the lock waits on the row and then fails the foreign key.
- **Events and invalidations.** Both `events` and `admit_invalidations` use lock-free Postgres 17 commit-visibility ordering (`(txid, id)` with `txid = pg_current_xact_id()`), and readers filter `txid < pg_snapshot_xmin(pg_current_snapshot())` so concurrent transactions commit without a global serialization lock and readers never skip an uncommitted transaction. A user's row and `user.created` commit together, as do account deletion and `user.deleted`. Old `admit_invalidations` rows are pruned in bounded chunks by the background sweeper while advancing `log_state.(pruned_xid, pruned_seq)`; any gateway cursor behind that watermark or on a mismatched `timeline_id` receives `reset: true`.
