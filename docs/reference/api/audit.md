# Audit API

The event and the read API. Concept: [audit](../../concepts/audit.md).

## Event

```json
{
  "id": "01ja2z6q3y8d5v2k9n4r7t1w0x",
  "occurred_at": "2026-10-08T18:30:00.123Z",
  "source": "gateway",
  "request_id": "7d6f1c2e-4b0a-4e8e-9a51-3f2b8c1d9e04",
  "action": null,
  "root_id": "01j9zx4k7m2p5q8r1s3t6v9w0y",
  "nodes": [ { "kind": "organization", "id": "01j9zx4k…" }, { "kind": "project", "id": "01j9zx5a…" } ],
  "actor": { "type": "member", "member_id": "01j9zx5b…", "user_id": null, "auth_type": "member_key", "key_id": "01j9zx5c…", "ref": null },
  "service": "e10s",
  "method": "POST",
  "route": "/orgs/{organization}/projects/{project}/plans/{plan_id}/versions",
  "params": { "plan_id": "pro" },
  "ip": "203.0.113.7",
  "user_agent": "e10s-cli/1.4",
  "outcome": "responded",
  "status": 201,
  "details": { "version": 7 },
  "created_id": "ver_01ja2z6r…",
  "resource": "plan:pro",
  "named_node_ids": [],
  "named_member_id": null
}
```

| Field | |
|-------|--|
| `id` | Lowercase ULID, assigned by audit when the intent or service event is written |
| `occurred_at` | When the gateway received the request (or the domain event occurred). UTC, milliseconds |
| `source` | `"gateway"` (perimeter request event) or `"service"` (opt-in `POST /internal/events` outbox event) |
| `request_id` | `X-Request-ID`. Joins to every service log line (`null` on background service events) |
| `action` | Optional domain action string on service outbox events (e.g. `invoice.finalized`); `null` on gateway events |
| `root_id` | The chain's root: `nodes[0].id`. `null` on a user route or a service event without a node chain |
| `nodes` | The route's chain, root first, as ids. `[]` on a user route |
| `named_node_ids`, `named_member_id` | On a user route, the chain and member the service named. `[]` and `null` otherwise |
| `actor.type` | `"member"`, `"user"`, `"system"`, or `"support"` |
| `actor.member_id` | The caller's member in this tree. `null` on a user route, except in a named node's read ([reading](#reading)) |
| `actor.user_id` | The caller's user id on a user route, in the user's own log only. `null` otherwise |
| `actor.auth_type` | `jwt`, `user_key`, `member_key`, or `service_account_key` (`null` on service events) |
| `actor.key_id` | The key's id. `null` for a JWT or service event |
| `actor.ref` | Optional opaque identifier for `system` or `support` actors (e.g. `"billing-worker"`, `"support-case-123"`); `null` otherwise |
| `service`, `method` | Service name (always set) and HTTP method (`null` on non-HTTP service events) |
| `route` | The matched public path template (`null` on service events). Kind params stay as `{organization}`; their values are in `nodes`, never as slugs |
| `params` | The route's own path params by name, as matched |
| `ip` | Client IP ([`reference/gateway.md`](../gateway.md#client-ip)); `null` on service events |
| `user_agent` | Truncated to 512 characters. `null` when absent |
| `outcome` | `pending`, `rejected`, `responded`, `no_response` (gateway), or `recorded` (service outbox) |
| `status` | The status the gateway answered. `null` while `pending`, on service events, or when the client was gone |
| `details` | The service's object, or `null` |
| `created_id` | From `X-Plat5-Audit-Created` or `POST /internal/events`, or `null` |
| `resource` | `<type>:<id>` captured from a route's AuthZEN `resource` template, `X-Plat5-Audit-Resource`, or `POST /internal/events`, or `null` |

Not in an event: bodies, the query string, headers other than `User-Agent`, the actor's role or permissions, or slugs.

## Reading

```
GET /nodes/{node_id}/audit-events
GET /users/{user_id}/audit-events
GET /resources/{type}/{id}/audit-events
```

Served on audit's public port:

- **Node log** (`GET /nodes/{node_id}/audit-events`): every event where `node_id` appears in `nodes`, `named_node_ids`, or `created_id` (covering the node and its descendants). For named events, `actor.member_id` is `named_member_id`, `actor.user_id` is `null`, and `actor_member_id` filters on the named member — a user id never appears outside the user's own log.
- **User log** (`GET /users/{user_id}/audit-events`): user-route events acted on by that user.
- **Resource log** (`GET /resources/{type}/{id}/audit-events`): every event tagged with `resource = "<type>:<id>"`. Not auto-exposed by `audit: true`; publish explicitly behind AuthZEN or query internally as appropriate.

Built-in audit routes (`audit: true`) publish `GET …/audit-events` at every kind with `audit:read` (when `tenancy` is configured), and `GET /user/audit-events` for the caller's own ([built-in services](../config/plat5-yml.md#audits-routes)). Reading a project's history takes `audit:read` at the project, or at the org.

| Query | |
|-------|--|
| `limit`, `starting_after` | As [list pagination](../standards.md#list-pagination) |
| `source` | `gateway` or `service` |
| `action` | Exact domain action name (service events) |
| `actor_member_id` | The acting member |
| `service`, `method`, `outcome`, `request_id`, `created_id` | Exact match |
| `resource` | Exact `<type>:<id>` resource match |
| `status` | The response status, exact |
| `route` | Exact template |
| `params[<name>]` | A route param's value. Several names AND |
| `occurred_after`, `occurred_before` | RFC 3339. After is inclusive, before is exclusive |

Multiple filters are ANDed. An unknown query param or malformed value returns **422**.

```json
{ "audit_events": [ ... ], "has_more": false }
```

Ordered by `id` **descending** (newest first) — the only Plat5 list in reverse chronological order.

Audit does not track node existence; a node with no events returns an empty list, not **404**.
