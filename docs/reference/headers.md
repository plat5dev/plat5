# Headers

Every `X-Plat5-*` header, who sets it and who reads it. What a service should do with them: [write a service](../guides/write-a-service.md).

## From the gateway to services

The same values the upstream placeholders use, so a service can read them either way.

| Header | On | Value |
|--------|----|-------|
| `X-Plat5-<Kind>-Id` (e.g. `X-Plat5-Organization-Id`, `X-Plat5-Project-Id`) | Kind routes | One per node in the chain |
| `X-Plat5-Member-Id` | Kind routes | The caller's member id in this tree |
| `X-Plat5-User-Id` | User routes | The caller's user id |
| `X-Request-ID` | Every route | Correlation id, gateway-generated; also on the response |
| `traceparent` | Every route | W3C trace context (parent extracted from inbound `traceparent` only when the TCP peer is in `TRUSTED_PROXIES`; otherwise a fresh root trace) |
| `Content-Digest` | Every route (when signing enabled) | RFC 9530 SHA-256 body digest (`sha-256=:<base64>:`); omitted unless `UPSTREAM_SIGNING_KEY` is set ([signing](#upstream-request-signing)) |
| `X-Plat5-Signature` | Every route (when signing enabled) | Ed25519 **v2** request signature; omitted unless `UPSTREAM_SIGNING_KEY` is set ([signing](#upstream-request-signing)) |

`<Kind>` is the kind name in title case, with `_` becoming `-`: `project` → `Project`, `cost_center` → `Cost-Center`.

Never sent: the caller's permissions or role, or a user id on a kind route.

**Recommended use:** store the member id as an owner or author when a feature needs one, and key per-user data by the user id on user routes; never decide access by the caller ([`concepts/model.md`](../concepts/model.md#where-a-field-goes)). Access is Plat5's, and the one place Plat5 reads the caller to decide it is identity's child list, filtered to what `X-Plat5-Member-Id` can see: without the header the list is unfiltered, so a front door serving a member sends it ([identity's API](api/identity.md)).

## Stripped

| Header | Direction | Why |
|--------|-----------|-----|
| Every `X-Plat5-*` | Request, before the gateway's own are set | A client can't name a node, a member, a user, or forge `X-Plat5-Signature` |
| `Authorization` | Request | Consumed by the gateway; never leaked to services |
| `Content-Digest` | Request (when `UPSTREAM_SIGNING_KEY` is set) | Replaced with the gateway's own SHA-256 digest of the forwarded body |
| `X-Plat5-Audit-*` | Response | What the service tells audit ([`concepts/audit.md`](../concepts/audit.md#what-a-service-adds)). Stripped on every route, audit on or off |
| `Access-Control-*` | Response | Stripped before the gateway applies its own CORS headers (`CORS_ALLOWED_ORIGINS`) so upstreams cannot override edge CORS policy |

Clients still send `Authorization` **to the gateway**, and CORS allows browsers to send it.

## From services to the gateway

Set on the upstream response of an audited route; the gateway reads them, then strips them on every route ([audit](../concepts/audit.md#what-a-service-adds)).

| Header | Says |
|--------|------|
| `X-Plat5-Audit-Details` | What changed, as one JSON object |
| `X-Plat5-Audit-Created` | The id a create produced |
| `X-Plat5-Audit-Nodes`, `X-Plat5-Audit-Member` | On a user route, the chain of nodes it changed, and the member in that tree |

## Between Plat5's services

Internal calls on `INTERNAL_PORT` carry no token: the deployment's isolated network is the boundary ([internal APIs](api/internal.md)). Calls from the customer gateway (or Plat5 Operator) to public service ports (`identity :3000`, `audit :3002`, and your services) can be authenticated cryptographically with `X-Plat5-Signature` v2 below.

## Other front doors

Base Plat5 defines no other headers. An operator plane documents its own (such as `X-Plat5-Operator-Id`, signed under `plane=operator`) in its own repo.

## Upstream request signing

When `UPSTREAM_SIGNING_KEY` is set ([`reference/env.md`](env.md#gateway)), the gateway signs every forwarded request (including `public` routes) using **v2** Ed25519 request signing with authority binding, RFC 9530 body digest binding, and strict plane separation:

```text
Content-Digest: sha-256=:<standard_base64_sha256>:
X-Plat5-Signature: v2,plane=customer,kid=<kid>,t=<unix_seconds>,sig=<base64url_nopad>
```

| Part | Meaning |
|------|---------|
| `v2` | Signature protocol version |
| `plane` | Originating plane: `customer` for Plat5's customer gateway, `operator` for Plat5 Operator. Verifiers keep customer and operator public keys in completely separate key rings (`UPSTREAM_SIGNING_PUBLIC_KEYS` vs `OPERATOR_SIGNING_PUBLIC_KEYS`) so a key from one plane can never verify requests claiming the other |
| `kid` | Key identifier (`1–64` of `[A-Za-z0-9._-]`), defaulting to the first 16 lowercase hex chars of `SHA-256(public_key)`, enabling zero-downtime key rotation |
| `t` | UTC Unix timestamp in seconds (decimal integer). Verifiers reject timestamps outside **±60s** skew |
| `sig` | 64-byte Ed25519 signature encoded as base64url without padding (`RFC 4648 §5`) |

### Body binding (`Content-Digest`)

When signing is enabled, the gateway strips any client-supplied `Content-Digest`, computes `SHA-256` over the forwarded request body (bounded by `max_body_bytes`), and attaches RFC 9530 `Content-Digest: sha-256=:<standard_base64>:` (for example, an empty body hashes to `sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:`). Verifiers recompute `SHA-256(body)`, compare `Content-Digest` in constant time, and require `Content-Digest` whenever the request body is non-empty.

### Canonical payload

The signed bytes are UTF-8, `\n`-delimited:

```text
v2\n
<plane>\n
<kid>\n
<t>\n
<lowercase_authority>\n
<UPPERCASE_METHOD>\n
<path_and_query>\n
<X-Request-ID>\n
<Content-Digest>\n
<sorted_plat5_headers>
```

- `<plane>` is `customer` or `operator`.
- `<lowercase_authority>` is the trimmed, lowercase upstream `Host` (`host` or `host:port`), binding the signature to the intended upstream authority so a signature cannot be replayed against a different service.
- `<UPPERCASE_METHOD>` is uppercase (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`).
- `<path_and_query>` is the rewritten upstream request target (including `?query` when present).
- `<X-Request-ID>` makes every signature unique per request (supporting optional replay-cache deduplication) and prevents forging the correlation id.
- `<Content-Digest>` is the exact `Content-Digest` header value (or empty line when absent).
- `<sorted_plat5_headers>` is every outgoing `X-Plat5-*` header except `X-Plat5-Signature`, formatted as `<lowercase-name>:<value>\n` and sorted lexicographically by byte order of `(<lowercase-name>, <value>)` (empty on `public` routes).

Client-sent `X-Plat5-Signature` headers are stripped by the `X-Plat5-*` strip rule above. `identity` and `audit` support built-in verification via `UPSTREAM_SIGNING_PUBLIC_KEYS`, `OPERATOR_SIGNING_PUBLIC_KEYS`, and `REQUIRE_UPSTREAM_SIGNATURE` ([`reference/env.md`](env.md)).
