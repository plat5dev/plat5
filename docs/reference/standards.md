# Runtime standards

Shared HTTP conventions used by Plat5's runtime services (`gateway`, `control-plane`, `identity`, `audit`): error envelopes, list pagination and opaque event cursors, and health probes. Your services can adopt the error envelope and list pagination patterns to give clients one uniform contract across every route.

## Error responses

Plat5's runtime services return errors in one JSON envelope. Your services can follow this envelope to give clients a single error parser, a consistent `request_id` for support correlation, and human-safe `message` strings across every route — using whatever `code` values fit your domain.

### Envelope

```json
{
  "error": {
    "type": "invalid_request_error",
    "code": "VALIDATION_ERROR",
    "message": "Display name is required.",
    "request_id": "abc-123",
    "details": {
      "fields": [
        { "path": "display_name", "message": "Display name is required." }
      ]
    }
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `type` | `string` | `invalid_request_error` (4xx) or `api_error` (429, 5xx) |
| `code` | `string` | Machine-readable identifier (`UPPER_SNAKE_CASE`). Clients branch on `code` + HTTP status |
| `message` | `string` | Human-readable sentence, safe to display in a UI. Never leaks SQL, stack traces, or internal details |
| `request_id` | `string` | Correlation ID from `X-Request-ID` |
| `details` | `object \| null` | Optional structured context. Never the only place the human message lives |

`request_id` is also returned in the `X-Request-ID` response header by the gateway on every public response.

### Standard codes

| Code | HTTP | Type | Details |
|------|------|------|---------|
| `INVALID_REQUEST` | 400 | `invalid_request_error` | `null` |
| `UNAUTHORIZED` | 401 | `invalid_request_error` | `{ reason }` or `null` (always accompanied by `WWW-Authenticate: Bearer`) |
| `FORBIDDEN` | 403 | `invalid_request_error` | `{ permissions }` on kind routes, or `null` |
| `NOT_FOUND` | 404 | `invalid_request_error` | `{ resource, id }` |
| `CONFLICT` | 409 | `invalid_request_error` | `{ field, value }` |
| `PAYLOAD_TOO_LARGE` | 413 | `invalid_request_error` | `{ max_size_bytes }` |
| `VALIDATION_ERROR` | 422 | `invalid_request_error` | `{ fields: [{ path, message }] }` |
| `RATE_LIMITED` | 429 | `api_error` | `{ retry_after_seconds }` |
| `INTERNAL_ERROR` | 500 | `api_error` | `null` |
| `SERVICE_UNAVAILABLE` | 502 / 503 | `api_error` | `null` |

Domain-specific `409` codes returned by individual Plat5 APIs are documented with those endpoints (such as `PLAN_STALE` on the control plane, `INVITE_NOT_REDEEMABLE` / `NODE_PURGED` / `PARENT_DELETED` / `GRACE_EXPIRED` / `SLUG_NOT_RELEASABLE` / `KEY_REVOKED` / `LAST_IDP_LINK` on identity). Your services are free to define their own `code` strings.

On internal event feeds (identity's lifecycle log and audit's export feed), **`409` `CURSOR_AHEAD`** carries a structured `details.reason`:

| `details.reason` | Extra fields | Meaning |
|------------------|--------------|---------|
| `ahead` | — | The supplied `after` cursor is ahead of the current visible head on the same timeline (e.g. a database reset) |
| `pruned` | `pruned_through` (RFC 3339 UTC, when set on audit export) | The supplied `after` cursor points to history that has already been pruned past retention |
| `timeline_mismatch` | `timeline` (current database timeline ID) | The cursor's timeline ID does not match the database's current timeline (for example after a PITR restore or database replacement) |

### Key gateway rules

- **Never leak existence (`FORBIDDEN`, 403):** On a kind route, a missing node, a caller outside the tree, and a missing permission all return the same **403** body (`"Permission denied, or it may not exist."`) with `details.permissions` (or `null` on `any_member` routes). The caller's own permissions are never in the body. A service account, narrowed personal key, or scoped JWT calling a user route gets **403** with `details: null`.
- **Gateway owns `UNAUTHORIZED` (401) with `WWW-Authenticate`:** Returned for missing, malformed, expired, unknown, or revoked credentials, suspended users, key IP allowlist mismatches, or keys of service accounts on deleted nodes. Every **401** across Plat5 services includes `WWW-Authenticate: Bearer` (or `Bearer realm="plat5"` on Go services) per RFC 6750 / RFC 9110. Downstream services behind the gateway do not authenticate end-user callers.
- **Body limits (`PAYLOAD_TOO_LARGE`, 413):** Enforced on `Content-Length` and while streaming request bodies. Returns `details: { "max_size_bytes": <limit> }`.
- **Status distinction in Plat5 APIs:** **400** for malformed requests before values are read; **422** for invalid input; **409** when current state refuses the request; **503** when a fail-closed dependency (Postgres, identity, external authorizer, or sync audit) is unavailable. (Exception: identity's AuthZEN `/access/v1/evaluation*` and `/access/v1/search/resource` endpoints return **400** for invalid bodies per the AuthZEN spec.)
- **Rate limits (`RATE_LIMITED`, 429):** Carries `Retry-After` (seconds) matching `details.retry_after_seconds`, plus `X-RateLimit-*` on admitted route limits.

## List pagination

Plat5's **identity** and **audit** APIs paginate lists this way. Your services can follow the same cursor pattern so clients have one pagination shape across every list endpoint.

Small fixed lists (`GET /nodes/{node_id}/roles`) return the full set without pagination. Control-plane `GET /revisions` supports `limit` and `starting_after` (revision integer cursor) with `has_more`.

### Query

| Param | Rule |
|-------|------|
| `limit` | Optional. Default **50**, max **100**. Over-max is **clamped**, not 422. `< 1` or non-integer → **422** `VALIDATION_ERROR` |
| `starting_after` | Optional. Exclusive cursor: the `id` of the last item on the previous page (a lowercase ULID). Omit on the first page |

### Order

Identity lists run **`id` ascending** (creation order for ULIDs). Audit event lists run **`id` descending** (newest first; see [`reference/api/audit.md`](api/audit.md#reading)).

### Body

```json
{
  "nodes": [ ... ],
  "has_more": false
}
```

| Field | Rule |
|-------|------|
| named collection | Plural resource key (`nodes`, `members`, `users`, `bindings`, `groups`, `service_accounts`, `keys`, `invites`, `audit_events`) |
| `has_more` | `true` if another page exists. Always present |

When `has_more` is `true`, pass the last item's `id` as `starting_after`.

### Filtered lists

Node lists through the gateway return only what the caller can see ([access](../concepts/access.md#lists)). `?status=deleted` lists deleted nodes instead of live ones. A filtered page can come back with fewer than `limit` items while `has_more` is `true`; keep walking until it's `false`.

### Event and export cursors

Identity's internal lifecycle log (`GET /internal/events`), identity's admit invalidations feed (`GET /internal/admit-invalidations`), and audit's internal export feed (`GET /internal/events`) stream commit-ordered events over long-poll (up to 25 seconds; **204 No Content** when idle) using opaque Postgres 17 commit-visibility cursors:

```text
<timeline_id>:<xid8>:<seq>
```

- Treat cursors as opaque strings: persist the last event's `id` (lifecycle log / admit invalidations) or `seq` (audit export) and pass it unchanged as `after` on the next poll. Never parse or do arithmetic on cursors.
- Queries filter by `txid < pg_snapshot_xmin(pg_current_snapshot())` so concurrent transactions commit lock-free without ever skipping an in-flight event.
- If the database timeline changed (PITR restore), the cursor is ahead of the head, or audit retention pruned past the cursor:
  - Lifecycle and audit export feeds fail immediately with **409** `CURSOR_AHEAD` carrying `details.reason` (`timeline_mismatch`, `ahead`, or `pruned`).
  - Identity's admit invalidations feed answers **200** with `reset: true` and the current `head` so gateway replicas flush cached entries and re-anchor cleanly.
- Details: [`reference/api/internal.md`](api/internal.md#lifecycle-events) and [`reference/api/internal.md`](api/internal.md#export).

## Health checks

Every Plat5 runtime service exposes two endpoints on its `INTERNAL_PORT` for orchestrator probes, off traces and request metrics, with `Cache-Control: no-store`:

- `GET /health/live` — Liveness. Returns **200** `{"status":"healthy"}` while the process is running (bound immediately at boot, before waiting on the first control-plane snapshot).
- `GET /health/ready` — Readiness. Returns **200** `{"status":"healthy","checks":{...}}` when all gating checks pass and the process is not draining; otherwise **503** `{"status":"unhealthy","checks":{...}}`.

On `SIGTERM` / `SIGINT`, every service immediately sets `checks.draining: true` so `/health/ready` returns **503** while in-flight requests and long-poll connections drain cleanly.

### Readiness `checks` by service

| Service | `checks` fields | Gates **200** vs **503** | Extra fields |
|---------|-----------------|--------------------------|--------------|
| **gateway** | `config_ready`, `jwks_ready`, `valkey_ready`, `draining` | `config_ready && jwks_ready && !draining` (`valkey_ready` is informational; rate limiting fails open) | `uptime_ms` |
| **control-plane** | `postgres_ready`, `jwks_ready`, `draining` | `postgres_ready && !draining` (`jwks_ready` is informational so internal feed distribution stays up if an admin OIDC IdP is temporarily unreachable) | — |
| **identity** | `postgres_ready`, `config_loaded`, `draining` | `postgres_ready && config_loaded && !draining` | — |
| **audit** | `postgres_ready`, `draining` | `postgres_ready && !draining` | — |

Distroless production images include built-in loopback probe commands requiring no `curl` or shell: `gateway --healthcheck` and `{control-plane,identity,audit} healthcheck` (defaulting to `/health/ready`; pass `--live` to probe `/health/live`).
