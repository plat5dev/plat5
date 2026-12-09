# Audit storage

For implementers. The contract is [audit](../concepts/audit.md), the [audit API](../reference/api/audit.md), and the [internal export API](../reference/api/internal.md#export).

## Storage

`audit_events` lives in schema `audit` on Plat5 Postgres, partitioned monthly on `occurred_at`. It stores both gateway events (`source = 'gateway'`, partial unique index on `(request_id, occurred_at) WHERE source = 'gateway'`) and opt-in service outbox events (`source = 'service'`, partial unique index on `(idempotency_key, occurred_at) WHERE source = 'service'`). Both tiers deduplicate within `±1 day` of `occurred_at` so Postgres prunes to at most two partitions; outcome updates include `occurred_at` when sent so Postgres prunes to a single partition.

Gateway events record `request_id`, `method`, `route`, and `ip`. Service outbox events record `idempotency_key`, domain `action`, discriminated `actor_type` (`member`, `user`, `system`, `support`), and optional `actor_ref`; they arrive finalized with `outcome = 'recorded'` and nullable HTTP fields.

When an event becomes final (via `ApplyOutcome`, single-write final `CreateIntent`, or `CreateServiceEvent`), the `SECURITY DEFINER` `audit_events_guard` trigger assigns `(finalized_xid, finalized_seq)` lock-free using `pg_current_xact_id()` and `nextval('export_seq')`. `audit_events_index_sync` then appends a slim pointer row to the unpartitioned `audit_export_index`. Export readers on `GET /internal/events` order by `(finalized_xid, finalized_seq)` where `finalized_xid < pg_snapshot_xmin(pg_current_snapshot())`, guaranteeing strict commit-visibility order across concurrent transactions without scanning monthly partitions or taking global advisory locks. The singleton `audit_export_state` tracks the database `timeline_id` and retention watermark (`pruned_through`, `pruned_xid`, `pruned_seq`).

`audit_log_keys` holds one row per log an event belongs to: `(log, event_id, occurred_at)`, where `log` is a node id (each node in `nodes`, each in `named_node_ids`, and `created_id`) or `user:` followed by a user id. Reads scan a single index range on `(log, event_id DESC)`. Intent writes insert the node chain's and user's keys; outcomes add `named_node_ids` and `created_id`. Partitioned alongside `audit_events`.

Partitions span from last month through two months ahead, maintained at boot and hourly.

Migrations are expand/contract and rollback-safe (`audit migrate` exits `0` with a warning without re-granting if the DB is strictly ahead; pass `--strict` to fail closed; see [rolling upgrades](../guides/deploy.md#rolling-upgrades-and-rollbacks)).

Tables are append-only, except for the single `pending` → final transition (which also stamps `(finalized_xid, finalized_seq)`) and the keys added by an outcome. Database triggers enforce this, and no API updates or deletes events. Dropping expired monthly partitions via `audit prune` runs as the schema `Owner` role with `DETACH PARTITION CONCURRENTLY` and bypasses row delete triggers.

## Roles

| Role | Can | Used by |
|------|-----|---------|
| Owner | Owns schema `audit`. Runs migrations, owns `ensure_partitions`, and drops expired monthly partitions | `audit migrate`, `audit prune` |
| Writer | `SELECT`, `INSERT`, column-limited `UPDATE` on `audit_events`, `SELECT`/`INSERT` on `audit_log_keys`, `USAGE`/`SELECT` on `export_seq`, and `EXECUTE` on `ensure_partitions(timestamptz)`. Nothing else: no `DELETE`, `TRUNCATE`, DDL, or ownership | `audit serve` |

The deployment creates both login roles. `migrate` grants the role named by `WRITER_ROLE` only the writer's rights. `serve` fails boot if its role owns schema `audit`, or can delete from or truncate `audit_events` or `audit_log_keys`.

`ensure_partitions(timestamptz)` is `SECURITY DEFINER` and owned by the owner role, allowing the writer to create new monthly partitions without DDL privileges.

Triggers restrict the writer role, not the owner or a superuser; neither elevated credential is used at runtime.

## Pruning

`audit prune` runs as the schema owner, advances `audit_export_state` (`pruned_through`, `pruned_xid`, `pruned_seq`), cleans matching rows from `audit_export_index`, and detaches (`ALTER TABLE … DETACH PARTITION … CONCURRENTLY`, `lock_timeout = 5s`) and drops whole monthly partitions of `audit_log_keys` and `audit_events` strictly older than the cutoff:

```bash
audit prune --before 2026-01 --dry-run
audit prune --older-than 12m
```

Specify exactly one of `--before YYYY-MM` or `--older-than <N>m`. Cutoffs past the current UTC month are refused so live or future partitions cannot be dropped. Export readers polling with a cursor behind the recorded watermark receive **409** `CURSOR_AHEAD` (`details.reason: "pruned"`).

## Runtime

| | |
|--|--|
| Directory | `services/audit/` |
| Commands | `audit migrate`, `audit serve`, `audit prune` |
| `service.name` / `service.namespace` | `audit` / `audit` |
| Public port | `3002` |
| Internal port | `3003` (`/health/*`, `/metrics`, `/internal/events`) |
| Database | Plat5 Postgres via `DATABASE_URL`, schema **`audit`** |
