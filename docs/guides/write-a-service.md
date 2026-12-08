# Write a service

A service behind Plat5 is a plain HTTP server in any language. This guide separates the few rules required for security and isolation from the optional Plat5 standards you can follow for richer platform capabilities.

## What you receive

Requests arrive from a front door on the private network:

- **Tree routes:** resolved node ids in the path (and in `X-Plat5-<Kind>-Id`) and `X-Plat5-Member-Id`.
- **User routes:** the caller's user id in the path (and in `X-Plat5-User-Id`).
- **Every route:** `X-Request-ID`, `traceparent`, and (when `UPSTREAM_SIGNING_KEY` is set) `X-Plat5-Signature`.

Full header list: [`reference/headers.md`](../reference/headers.md). Services never receive slugs, `Authorization`, or the caller's role or permissions.

## Must do

These three rules keep multi-tenant isolation intact:

1. **Stay on the private network — or verify `X-Plat5-Signature`.** The rewritten path and `X-Plat5-*` headers are authentic only if nothing except your front doors (Plat5's gateway, an operator plane, etc.) can reach the service, or the gateway signs requests with `UPSTREAM_SIGNING_KEY` and your service verifies `X-Plat5-Signature` ([`reference/headers.md`](../reference/headers.md#upstream-request-signing)).
2. **Scope every query by the node id (or user id on user routes) from the request.** Never look up, update, or delete a record by its record id alone — the record id comes from the client, while the node id and user id come from the front door.
   ```sql
   -- Wrong: serves another tenant's or user's record to anyone with its id
   SELECT * FROM tasks WHERE id = $2;

   -- Right (kind route): scoped to the project the gateway authorized
   SELECT * FROM tasks WHERE project_id = $1 AND id = $2;

   -- Right (user route): scoped to the caller's verified X-Plat5-User-Id
   SELECT * FROM personal_notes WHERE user_id = $1 AND id = $2;
   ```
   A record in another node or belonging to another user returns the same **404** as one that doesn't exist. Inserts take the node id or user id from the request, never from the body. (Plat5 stays database-agnostic and enforces isolation at the perimeter; SQL scoping is an explicit service responsibility. If you use PostgreSQL and want database-level defense in depth, enable Row-Level Security (`RLS`) keyed on `X-Plat5-<Kind>-Id` for tree tables and `X-Plat5-User-Id` for user tables — see [Opt-in PostgreSQL RLS](#opt-in-postgresql-rls) below.)
3. **Leave perimeter and hierarchy auth to the front door.** Don't validate JWTs, parse `Authorization`, implement CORS, or check hierarchy roles yourself. Document which `X-Plat5-*` headers your endpoints require (e.g. `X-Plat5-Member-Id` when recording an author) and answer **400** if a required header is missing. (When using an external AuthZEN PDP for record-level ReBAC, your service still owns record-level list filtering and tuple writes — see [Record-level auth with an external PDP](#record-level-auth-with-an-external-pdp).)

Key tree data by node id (and `X-Plat5-Member-Id` when logic needs an author or owner). Key per-user data that is the same across every tree by `X-Plat5-User-Id` on user routes ([where a field goes](../concepts/model.md#where-a-field-goes)).

## Follow Plat5 standards for more

Everything below is opt-in — each gives you a concrete capability across the platform:

### Opt-in PostgreSQL RLS
For defense in depth against missing `WHERE` clauses on tenant or personal tables, set a transaction-local Postgres setting from the verified `X-Plat5-<RootKind>-Id` header (on kind routes) or `X-Plat5-User-Id` header (on user routes) inside your request middleware and enforce it with Row-Level Security:

```sql
ALTER TABLE tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tasks
  USING (organization_id = current_setting('app.organization_id', true));

ALTER TABLE personal_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE personal_notes FORCE ROW LEVEL SECURITY;
CREATE POLICY user_isolation ON personal_notes
  USING (user_id = current_setting('app.user_id', true));
```

In each request transaction, execute `SELECT set_config('app.organization_id', $1, true)` (on kind routes) or `SELECT set_config('app.user_id', $1, true)` (on user routes) before running application queries. Keep explicit `WHERE organization_id = $1 AND project_id = $2` or `WHERE user_id = $1` predicates in your SQL as well so query plans use composite indexes cleanly.

### Audit log enrichment and opt-in outbox
Set optional response headers on audited routes ([`concepts/audit.md`](../concepts/audit.md#what-a-service-adds)) to get richer customer audit logs with zero extra network calls:
- `X-Plat5-Audit-Details` (a JSON object, e.g. `{ "status": { "from": "open", "to": "done" } }`) → shows before/after diffs in the audit log.
- `X-Plat5-Audit-Created` → records the created resource's id on the audit event.
- `X-Plat5-Audit-Nodes` and `X-Plat5-Audit-Member` (on user routes) → also publishes the event into the affected tree's audit logs.

The gateway strips all `X-Plat5-Audit-*` headers before responding to the client. Never put secrets in details.

For operations that require strict ACID transactional guarantees, background-job audit, or cross-gateway entity history (for example, customer-visible audit entries regardless of whether a customer gateway or an operator plane mutated the record), write an outbox row inside your domain transaction and ship it idempotently to `POST {AUDIT_URL}/internal/events` ([`reference/api/internal.md`](../reference/api/internal.md#service-outbox-event)):

```sql
-- Inside your service's database, written in the same transaction as the domain mutation:
CREATE TABLE audit_outbox (
  id              TEXT PRIMARY KEY,          -- ULID, used as idempotency_key
  payload         JSONB NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  shipped_at      TIMESTAMPTZ
);
```

Your outbox relay posts unshipped rows to `POST {AUDIT_URL}/internal/events` and marks `shipped_at` on `201` or `200` (idempotent retry):

```json
POST {AUDIT_URL}/internal/events
{
  "idempotency_key": "outbox-01ja2z6q…",
  "occurred_at": "2026-10-08T18:30:00.123Z",
  "service": "billing",
  "action": "invoice.finalized",
  "nodes": [
    { "kind": "organization", "id": "<X-Plat5-Organization-Id>" }
  ],
  "actor": {
    "type": "member",
    "member_id": "<X-Plat5-Member-Id>",
    "user_id": null,
    "auth_type": null,
    "key_id": null,
    "ref": null
  },
  "request_id": "<X-Request-ID>",
  "details": { "invoice_id": "inv_42", "amount_cents": 4200 },
  "created_id": "inv_42"
}
```

Use `actor.type: "system"` (with `ref: "billing-worker"`) for scheduled jobs, or `actor.type: "support"` (with `ref: "support-case-123"`) for sanitized staff mutations. If a route already ships its own service event and you don't want a second gateway-tier event for the same HTTP call, set `audit: false` on that route in `services/<name>.yml`.

### Exposing internal routes to Operator (`GET /internal/routes`)
If you run [Plat5 Operator](https://github.com/plat5dev/operator) for internal support or staff workflows, customer-facing services in `plat5.yml` are already discovered automatically via the control plane's `GET /internal/services` feed. For **internal-only** services (or endpoints on your service that are never published on the customer gateway), expose a `GET /internal/routes` manifest on your service's internal port so Operator can auto-discover those routes without hand-maintaining route lists in `operator.yml`:

```json
GET /internal/routes
→ 200
{
  "service": "billing",
  "routes": [
    { "path": "/organizations/{org_id}/invoices", "methods": ["GET", "POST"], "node_param": "org_id" },
    { "path": "/organizations/{org_id}/refunds", "methods": ["POST"], "node_param": "org_id" }
  ]
}
```

Set `node_param` to the path parameter holding the customer node ULID whenever the route acts on a customer tree; Operator extracts it into `resource.properties.node_id` for AuthZEN checks and `operator-audit` logs. Operator stays default-closed (`404` on any unlisted path).

### End-to-end traces and correlated logs
- **Log `X-Request-ID` as `request_id`** → tie a single request across gateway logs, audit events, error responses, and your service logs.
- **Propagate `traceparent`** (via any OpenTelemetry SDK) → get one distributed trace from the edge through the gateway into your handlers and database ([`reference/telemetry.md`](../reference/telemetry.md)).

### Consistent client errors and pagination
- **Follow the [error envelope](../reference/standards.md#error-responses)** (`error: { type, code, message, request_id, details }`, using whatever `code` values fit your domain) → clients need only one error parser across gateway, identity, audit, and your APIs.
- **Follow [cursor pagination](../reference/standards.md#list-pagination)** (`limit`, `starting_after`, `has_more`) → one list pagination pattern across your whole API.

### Automatic cleanup via the lifecycle log
Follow identity's transactional lifecycle log (`GET /internal/events`, [`reference/api/internal.md`](../reference/api/internal.md#lifecycle-events)) to clean up your own tables when data ends ([`concepts/lifecycle.md`](../concepts/lifecycle.md#following-the-log)):
- `node.purged` → delete the node's data (matching on `kind`).
- `member.removed` → delete member-owned data (subscriptions, preferences); authored records stay.
- `user.deleted` → delete everything keyed by that `user_id`.

Keep your cursor in the same database as the data it cleans up, make handlers idempotent, and restart from the first event on **409** `CURSOR_AHEAD`.

### Checking access outside a request
The gateway checks access for the caller during a request. When your service acts outside a request (notifications, digests, scheduled jobs, webhooks) or on behalf of another member (assignees, mentions), ask identity's internal AuthZEN endpoint ([`reference/api/internal.md`](../reference/api/internal.md#access-evaluation)) when the work runs:

```json
POST {IDENTITY_INTERNAL_URL}/access/v1/evaluations
{
  "resource": { "type": "project", "id": "<project id>" },
  "action": { "name": "<permission from your config>" },
  "evaluations": [
    { "subject": { "type": "member", "id": "<member id>" } },
    { "subject": { "type": "member", "id": "<another member id>" } }
  ]
}
→ { "evaluations": [ { "decision": true }, { "decision": false } ] }
```

Read permission names from your service's own config rather than hardcoding them, and fail closed on any non-200 response (don't send; retry later).

For cross-node queries inside a broader scope (for example, listing a member's tasks across every project they can read in an org), ask identity's resource search endpoint ([`reference/api/internal.md`](../reference/api/internal.md#resource-search)):

```json
POST {IDENTITY_INTERNAL_URL}/access/v1/search/resource
{
  "subject":  { "type": "member", "id": "<member id>" },
  "action":   { "name": "<permission from your config>" },
  "resource": { "type": "project" },
  "scope":    { "node_id": "<organization id>" }
}
→ { "results": [ { "type": "project", "id": "<project id>" } ], "page": { "next_token": "..." } }
```

By default, `POST /access/v1/search/resource` returns strict AuthZEN 1.0 paginated concrete `results`. Callers that want the built-in RBAC ancestor-grant wildcard short-circuit (`{ "all": true, "results": [] }`) can opt in explicitly by passing `"options": { "allow_wildcard": true }`.

### Record-level auth with an external PDP
If your deployment configures a top-level external AuthZEN 1.0 `authorizer` and your routes add `resource: { type, id }` ([authorizer](../reference/config/plat5-yml.md#authorizer)), the gateway enforces single-record decisions before requests reach your handler. **Collection list endpoints** (such as `GET /projects/{project}/documents`) cannot be filtered per-record by the gateway alone: your service should query the external PDP (batch `POST /access/v1/evaluations` or PDP resource search) to filter returned records to those the caller (`X-Plat5-Member-Id`) may read, and write/delete relationship tuples when records are created, shared, or deleted. Leave `AUTHORIZER_CACHE_TTL` and `AUTHORIZER_NEGATIVE_CACHE_TTL` at `0s` (the default) when share/unshare writes must take effect immediately, or use short TTLs (`2s`–`5s`) for high-traffic read routes. See the [Topaz playbook](../playbooks/record-level-auth-topaz.md).

## Nodes with service fields

Identity stores a node's `id`, `kind`, `parent_id`, `slug`, `display_name`, and `status` (plus root-only sub-resources like `security-policy` and `rate-limit-tier`). Any product-specific fields about a node (like a project's region or plan settings) live in your service, keyed by the node id:

- Identity creates the node through its route.
- Your service treats a node with no row yet as having defaults, creating its row lazily on first read/write or via a follow-up `PUT` from the console.

## Wrapping identity routes for custom orchestration

When `identity: true` is declared in `plat5.yml`, the control plane automatically expands identity's public routes. Any `(method, path)` declared in your own `services/*.yml` **automatically takes precedence** over the matching built-in `identity` or `audit` route. When a lifecycle mutation needs synchronous business logic — such as checking seat or project limits, refusing to delete a project that still has active resources, creating default child nodes, or writing bootstrap relations to an external PDP before returning **201** — claim that `(method, path)` in your own service file (`services/api.yml`) and call identity's service API (`http://identity:3000/…`) from your handler:

1. Claim the public route (for example `POST /orgs`, `POST /orgs/{organization}/projects`, `DELETE /orgs/{organization}/projects/{project}`, or `POST /orgs/{organization}/projects/{project}/restore` — the four node-lifecycle orchestration routes) in your service's YAML. If your scope sets `path_prefix`, pass `path_prefix: ""` on the wrapped route so it matches the built-in path. The gateway still handles authentication, permission checks, rate limits, and audit, and forwards `X-Plat5-User-Id` or `X-Plat5-<Kind>-Id` + `X-Plat5-Member-Id`. (Route wrapping is designed for node-lifecycle orchestration; internal gateway-to-`identity` credential-narrowing headers are not forwarded to custom services, so leave RBAC-granting and discovery routes on built-in `identity` — or mark any wrapped RBAC route `require_jwt: true`.)
2. In your handler, run your validation or checks, call identity's service API (`POST /roots/organization`, `POST /nodes/{org_id}/children/project`, `DELETE /nodes/{id}`, …) forwarding `X-Plat5-User-Id` / `X-Plat5-Member-Id`, perform any synchronous follow-up work (for `POST /roots/{kind}`, read `creator_member_id` directly from the JSON response body rather than parsing audit headers), and return the response. Remember that identity's service API trusts its front door on the private network: only pass verified `X-Plat5-*` values received from the gateway.
3. Forward any `X-Plat5-Audit-*` response headers (`X-Plat5-Audit-Details`, `X-Plat5-Audit-Created`, `X-Plat5-Audit-Nodes`, `X-Plat5-Audit-Member`) returned by identity back to the gateway so user routes like `POST /orgs` and `POST /user/invites/redeem` still land in the new tree's audit log and carry full audit details.
4. Because the public path and response shape stay unchanged, consoles and API clients keep working without modification, and no route-generation step is required.
