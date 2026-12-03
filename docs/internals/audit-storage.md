# Audit storage

For implementers. The contract is [audit](../concepts/audit.md), the [audit API](../reference/api/audit.md), and the [internal export API](../reference/api/internal.md#export).

## Storage

`audit_events` in schema `audit` on the Plat5 Postgres, partitioned by month on `occurred_at`. It holds both gateway-tier events (`source = 'gateway'`, partial unique index on `(request_id, occurred_at) WHERE source = 'gateway'`) and opt-in service outbox events (`source = 'service'`, partial unique index on `(idempotency_key, occurred_at) WHERE source = 'service'`). Both tiers dedupe within `±1 day` around `occurred_at` so Postgres prunes to at most two partitions; outcome updates include `occurred_at` when sent so Postgres prunes to the single partition. Gateway events carry `request_id`, `method`, `route`, and `ip`; service outbox events carry `idempotency_key`, domain `action`, and discriminated `actor_type` (`member`, `user`, `system`, `support`) + optional `actor_ref`, arriving finalized with `outcome = 'recorded'` (and nullable HTTP fields).

`(finalized_xid, finalized_seq)` is assigned lock-free inside the `SECURITY DEFINER` `audit_events_guard` trigger (`pg_current_xact_id()`, `nextval('export_seq')`) when an event becomes final (on `ApplyOutcome`, single-write final `CreateIntent`, or `CreateServiceEvent`), and `audit_events_index_sync` appends a slim pointer row to unpartitioned `audit_export_index`. Export readers on `GET /internal/events` order by `(finalized_xid, finalized_seq)` gated by `finalized_xid < pg_snapshot_xmin(pg_current_snapshot())`, guaranteeing strict commit-visibility order across concurrent transactions without scanning monthly partitions or taking global advisory locks. Singleton `audit_export_state` records the database `timeline_id` and retention watermark (`pruned_through`, `pruned_xid`, `pruned_seq`).

`audit_log_keys` is one row per log an event is in: `(log, event_id, occurred_at)`, where `log` is a node id (each node in `nodes`, each in `named_node_ids`, and `created_id`) or `user:` and a user id. A read is one index range on `(log, event_id DESC)`. The intent writes the chain's and the user's keys; the outcome adds the named nodes' and `created_id`'s. Partitioned with the events.

Partitions are kept from last month to two months ahead, checked at boot and hourly.

Migrations are expand/contract rollback-safe (`audit migrate` exits `0` with a warning without re-granting if the DB is strictly ahead; pass `--strict` to fail closed; see [rolling upgrades](../guides/deploy.md#rolling-upgrades-and-rollbacks)).

Append-only, except the one `pending` → final transition (which also stamps `(finalized_xid, finalized_seq)`) and the keys an outcome adds. Triggers enforce it. No API updates or deletes an event. Dropping expired whole monthly partitions via `audit prune` runs under the schema `Owner` role using `DETACH PARTITION CONCURRENTLY` and does not fire row delete triggers.

## Roles

| Role | Can | Used by |
|------|-----|---------|
| Owner | Owns schema `audit`. Runs migrations, owns `ensure_partitions`, and drops expired monthly partitions | `audit migrate`, `audit prune` |
| Writer | `SELECT`, `INSERT`, column-limited `UPDATE` on `audit_events`, `SELECT`/`INSERT` on `audit_log_keys`, `USAGE`/`SELECT` on `export_seq`, and `EXECUTE` on `ensure_partitions(timestamptz)`. Nothing else: no `DELETE`, `TRUNCATE`, DDL, or ownership | `audit serve` |

The deployment creates both login roles. `migrate` grants the role named by `WRITER_ROLE` exactly the writer's rights. `serve` refuses to boot if its role owns schema `audit`, or can delete from or truncate `audit_events` or `audit_log_keys`.

`ensure_partitions(timestamptz)` is `SECURITY DEFINER`, owned by the owner role, so the writer can add a month without DDL rights.

The trigger stops the writer. It doesn't stop the owner or a superuser. Neither credential is used at runtime.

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
