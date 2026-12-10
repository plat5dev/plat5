# Audit

Who did what. Each root owns an audit log, each user owns one for their user routes, and any `<type>:<id>` resource tagged at the edge or by a service owns a resource log. The gateway records each audited request with the chain of nodes and/or resource it addressed; the **audit** service stores events and serves them back by node, by user, or by resource.

## The model

Plat5 uses a **two-tier audit model** backed by one append-only store and one SIEM export feed:

1. **Gateway perimeter audit (`source: "gateway"`, zero-code default):** The gateway automatically records every audited HTTP request with the admitted actor (`member` or `user`, including `jwt`, `user_key`, `member_key`, or `service_account_key`), node chain, route, params, origin, and outcome. Services can optionally enrich events via `X-Plat5-Audit-*` response headers.
2. **Opt-in transactional service outbox (`source: "service"`):** Services that need strict ACID transactional audit (for example, financial mutations written in the same DB transaction as an `audit_outbox` row), background-job audit (`actor.type: "system"`), or sanitized customer-visible support actions (`actor.type: "support"`) can ship finalized events directly to `POST {AUDIT_URL}/internal/events` (idempotent on `idempotency_key`, `outcome: "recorded"`). Both tiers share the same per-node logs, query API, and `GET /internal/events` SIEM export stream.

| Choose | When | Guarantee & trade-off |
|---|---|---|
| **Tier 1 — Gateway perimeter** (default, ~90% of routes) | Standard CRUD HTTP routes where knowing the request intent, actor, status, and optional `X-Plat5-Audit-Details` is sufficient | Zero service code; `AUDIT_MODE=sync` fails closed before forwarding; outcome/details patch runs asynchronously after upstream response |
| **Tier 2 — Service outbox (`POST /internal/events`)** (opt-in, ~10% of mutations) | Financial/ledger writes, background workers, multi-gateway entity history (e.g. operator + customer writes), or mutations requiring atomic DB + audit commit | Strict ACID commit in your service's DB transaction + idempotent relay to `audit`; set `audit: false` on the route if you want only the service event without a duplicate gateway event |

> For an end-to-end `audit_outbox` SQL schema and relay payload example, see [write a service](../guides/write-a-service.md#audit-log-enrichment-and-opt-in-outbox).

| Piece | Says | Owner |
|-------|------|-------|
| Source | `"gateway"` or `"service"` | Gateway / Service outbox |
| Actor | Discriminated `{ type: member \| user \| system \| support, member_id, user_id, auth_type, key_id, ref }` | Gateway (admission) / Service outbox |
| Nodes | The chain the route addressed, root first | Gateway (admission) / Service outbox |
| Action | Service, method, route template, params, and/or domain `action` (e.g. `invoice.finalized`) | Gateway (route match) / Service outbox |
| Origin | IP, user agent | Gateway |
| Outcome | `pending`, `rejected`, `responded`, `no_response` (gateway) or `recorded` (service) | Gateway / Service outbox |
| Details | What changed | The service (`X-Plat5-Audit-Details` or `POST /internal/events`) |
| Created | The id a create produced | The service (`X-Plat5-Audit-Created` or `POST /internal/events`) |
| Resource | The `<type>:<id>` resource targeted or created | Gateway (auto-captured from route `resource`), service (`X-Plat5-Audit-Resource`), or `POST /internal/events` |
| Named nodes | The chain a user route changed | The service (`X-Plat5-Audit-Nodes` and `X-Plat5-Audit-Member`) |
| Store and read API | | `audit` service |

### On and off

Two settings, independent of each other:

- **Whether and how the gateway writes events** lives in the gateway's process env: `AUDIT_MODE` (`sync`, `async`, or `off`, default `sync`) and `AUDIT_URL` ([env](../reference/env.md#gateway)). Keeping it out of config ensures the admin token can't disable audit or weaken its delivery mode. Events already written mean the same either way.
- **Whether audit's read routes are published** at the gateway is the declarative top-level `audit:` block in `plat5.yml` (`audit: true` or `audit: { ... }`, expanded by the control plane). Leaving `audit:` omitted or `false` hides the reads; the gateway still writes events.

| | `AUDIT_MODE=sync` (default) | `AUDIT_MODE=async` | `AUDIT_MODE=off` |
|---|---|---|---|
| Gateway `AUDIT_URL` | Required to boot | Required to boot | Ignored |
| `audit` service | Runs | Runs | Need not run. If `audit: true` stays in `plat5.yml`, its read routes answer as an unreachable upstream does |
| Audited request | Intent written before forward. **503** if it can't be | Forwarded immediately; one completed event queued after the response | Forwarded like any other |
| Route `audit` fields | Applied | Applied | Accepted at apply, ignored |
| `X-Plat5-Audit-*` | Read, stored, stripped | Read, stored, stripped | Stripped |

The gateway logs the mode at boot. Turning audit on doesn't backfill.

Audit is for reporting and compliance, not product features—audit can be off, requires a permission, and is subject to retention. A feature that needs to know who acted records the member id itself ([`concepts/model.md`](model.md#where-a-field-goes)).

## Which log

An event is in the log of every node in its chain, so reading a node returns its events and everything below it.

| Scope | Event | Logs |
|-------|-------|-----|
| `public` | Never | — |
| A kind | When audited | Each node in the chain, the node a create produced (`created_id`), and `resource:<type>:<id>` when tagged |
| `user` | When audited | The user's own, by user id; `resource:<type>:<id>` when tagged; and each node the service names, on a success |

**The user's log** holds what they did on their own routes: personal keys, account deletion, invite redeems. Only the user and other front doors read it. An account deletion is in no other log: an org sees only that the user's member is now `removed`.

**A user route that changes a tree** (creating an org, redeeming an invite) is in that tree's logs too. The tree isn't taken from the path: the service names the chain on `X-Plat5-Audit-Nodes`, and the user's member in that tree on `X-Plat5-Audit-Member` ([below](#named-nodes)). The service is trusted; the caller is not.

Method decides the default: `POST`, `PUT`, `PATCH`, `DELETE` audited; `GET`, `HEAD` not. The route `audit` field overrides it.

An event exists once the gateway knows the actor and the node, and the route is audited:

| Gateway result | Event |
|----------------|-------|
| **401** | None. There's no trusted actor |
| **403** at admit (node not found, not in the tree) | None. There's no tree to log into |
| **429** | None. Nothing ran, including a **429** from the failed-auth IP limiter in place of a permission **403** |
| **403** permission check | `rejected`, one background write |
| **400** on a param | `rejected`, one background write |
| **503**, intent not written | None, or `rejected` if the intent landed unseen ([delivery](#delivery)) |
| Forwarded | `responded` or `no_response` |

## Request order

Audit runs inside the gateway's pipeline ([access](access.md#how-a-request-is-decided)): the intent is written after the permission check and before forward, and the outcome after the service answers. So during an audit outage a **503** comes only after the permission check, and never says whether a node exists. The failed-auth IP limiter counts the permission **403** ([access](access.md#how-a-request-is-decided)), which bounds how many `rejected` events a member without the permissions can cause.

## Delivery

### `sync` mode (default)

Two writes per forwarded audited request, both keyed by `request_id`.

**Intent.** Before forward, and the client waits on it. It carries every event field except outcome, status, and details. Each attempt times out at 500ms; up to 3 attempts within 1s. If none succeeds, the gateway answers **503** and doesn't call the service. It then sends a `rejected` / `503` outcome in the background, because the intent may have landed without the gateway seeing it.

**Outcome.** After the upstream answers, or fails. The client doesn't wait on it. It runs in the gateway's logging phase, so an upstream failure or a client disconnect still produces one. The gateway queues it in process and retries with backoff. The queue is bounded; an outcome that overflows it is dropped, logged and counted.

The guarantee in `sync` mode: an audited request doesn't reach its service unless its intent is recorded. If the gateway dies or drops the outcome between forward and outcome, the event stays `pending`. Pending is not success, and nothing turns it into one.

### `async` mode

One write per forwarded audited request, sent after the response in the gateway's logging phase through the same bounded background queue and retry loop as outcomes. `occurred_at` is still captured at request arrival, and the client never waits on audit. During an audit outage or gateway crash, events that cannot be drained or overflow the queue are dropped, logged, and counted—trading the `sync` durability guarantee for lower write latency and half the audit database writes.

### Refusals and idempotency

In either mode, a gateway refusal after admit is one write, in the background, queued like an outcome.

Every write is idempotent. An outcome is applied once, `pending` → final.

Audit stores what it's sent. It doesn't repeat the gateway's or identity's rules, and ignores fields it doesn't know, so a newer gateway or identity never makes audited requests fail.

## What a service adds

Headers on the upstream response. The gateway reads them only on audited routes, and strips them always, on every route.

| Header | Says | Read on |
|--------|------|---------|
| `X-Plat5-Audit-Details` | What changed | Any audited route |
| `X-Plat5-Audit-Created` | The id a create produced | Any audited route |
| `X-Plat5-Audit-Resource` | The `<type>:<id>` resource created or acted on (when intent had no route `resource`) | Any audited route, 2xx responses |
| `X-Plat5-Audit-Nodes`, `X-Plat5-Audit-Member` | The chain of nodes a user route changed, and the member in that tree | Audited user routes, 2xx responses, both or neither |

None of them can create an event, or change its outcome or status. They're trusted as sent: the gateway checks their shape, not what they name.

### Details

| | |
|--|--|
| Format | One JSON object. Visible ASCII only: escape the rest as `\u`. At most 4096 bytes |
| Invalid or over the cap | The event is recorded with `details: null`; the gateway logs a warning |
| Meaning | The service's. The gateway stores it as sent and never reads inside it |

What goes in: what changed, with old and new values where the service has them (`{ "role": { "from": "developer", "to": "admin" } }`). A create names what it created. What stays out: secrets, and anything the caller couldn't read from that route. Each service documents its own shapes; identity's are in [`reference/api/identity.md`](../reference/api/identity.md#audit-details).

### Created

One id: visible ASCII, one path segment, at most 128 bytes. Invalid → ignored, with a warning.

Any id the service returns is added as a log key, unchecked: the event is in the log of whatever node has that id. The service is trusted to return an id from the request's own tree; if it returns another tree's node id, the event goes into that tree's log.

### Resource

A `<type>:<id>` identifier (`type` 1–64 visible ASCII chars without `/` or `:`, `id` 1–256 visible ASCII chars without `/`).

- **Auto-capture at intent:** On any audited route declaring an AuthZEN `resource: { type, id }` template (both `scope: user` and `scope: <kind>`), the gateway automatically expands `<type>:<id>` onto the intent (including `rejected` **403** events). Once set at intent, `resource` is immutable.
- **Upstream header (`X-Plat5-Audit-Resource`):** On audited routes whose intent has no `resource` (such as `POST` create routes), a 2xx upstream response may return `X-Plat5-Audit-Resource: <type>:<id>`. Invalid values are ignored with a warning.
- **Indexing and queries:** Every event with a `resource` is indexed under `resource:<type>:<id>` in `audit_log_keys`. Node and user logs support `?resource=<type>:<id>` filtering, and `audit` exposes `GET /resources/{type}/{id}/audit-events` on its service port (not auto-published by `audit: true`; route explicitly with AuthZEN or call internally as appropriate).

### Named nodes

`X-Plat5-Audit-Nodes` is the node ids of the chain the route changed, root first, comma-separated, at most 32. `X-Plat5-Audit-Member` is the user's member in that tree. Each id has the same rules as `Created`. On a 2xx to an audited user route, they become `named_node_ids` and `named_member_id`, and the event is in each named node's log too: a read of one returns it, with the named member as the actor and no user id. Anywhere else, or one without the other, they're ignored, with a warning.

The service names the chain and member on user routes, and that member appears as the actor when reading those nodes' logs. As with `Created`, the gateway trusts the service and checks neither that the ids form a chain nor that the member belongs to that tree.

Because `X-Plat5-Audit-Nodes` and `X-Plat5-Audit-Created` are attached during the asynchronous outcome `PATCH` after the upstream responds, a gateway crash or queue overflow after forwarding can leave a user-route event `pending` in the user's log without the named-node index entries. Workflows requiring strictly atomic node-log indexing should use the opt-in `POST /internal/events` outbox API.

The event's fields and the read API: [`reference/api/audit.md`](../reference/api/audit.md). Deployment-wide pull export (`GET /internal/events`): [`reference/api/internal.md`](../reference/api/internal.md#export). Storage, `Owner`/`Writer` DB roles, and partition pruning (`audit prune`): [`internals/audit-storage.md`](../internals/audit-storage.md).

## Export and retention

- **Export.** `audit` exposes a deployment-wide long-polled cursor feed (`GET /internal/events`) on its `INTERNAL_PORT` returning finalized events in strictly monotonic commit order (`seq`), waiting up to 25 seconds and answering **204** when caught up. Plat5 ships no SIEM or object-storage push connectors; run a small shipper/relay against this feed to archive to WORM storage (e.g., S3 Object Lock) or forward to Datadog, Splunk, or BigQuery.
- **Retention.** The live `audit serve` process runs as a non-deleting Postgres `Writer` role and cannot delete or truncate events. To enforce hot-store retention and GDPR storage limitation after archival, run `audit prune --before YYYY-MM` (or `--older-than <N>m`) from a scheduled job under the schema `Owner` role, which drops expired whole monthly partitions without touching live or future months.

## Not here

- Bodies, query strings, permissions, roles, or slugs in an event
- Events from `public` routes, or a log chosen by a path param
- 401s, 429s, or not-found 403s in the log
- The gateway reading inside details, or a service header creating or re-outcoming an event
- A product feature that reads audit
- Changing an event after its outcome, deleting individual events through an API, or running `audit serve` as a role that can delete
- Audit for some trees or services and not others
- Built-in SIEM, S3, or webhook push connectors
- Other front doors' events. Each keeps its own log
