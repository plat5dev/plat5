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
| `Content-Digest` | Non-empty bodies ≤ 64 KiB (when signing enabled) | RFC 9530 SHA-256 body digest (`sha-256=:<base64>:`) when `UPSTREAM_SIGNING_KEY` is set and the body fits within the 64 KiB (`65536` byte) buffering cap ([signing](#upstream-request-signing)) |
| `X-Plat5-Signature` | Every route (when signing enabled) | Ed25519 **v2** request signature; omitted unless `UPSTREAM_SIGNING_KEY` is set ([signing](#upstream-request-signing)) |

`<Kind>` is the kind name in title case, with `_` becoming `-`: `project` → `Project`, `cost_center` → `Cost-Center`.

Never sent to domain services: the caller's permissions, role, or allowed roots, or a user id on a kind route.

**Recommended use:** store the member id as an owner or author when a feature needs one, and key per-user data by the user id on user routes; never make authorization decisions from caller headers ([`concepts/model.md`](../concepts/model.md#where-a-field-goes)). Plat5 owns access control; only built-in `identity` inspects caller headers (for permission ceilings and filtered node/membership lists).

### Gateway to built-in `identity` only

When forwarding a request to built-in `identity` (`service: "identity"`), the gateway may additionally include internal credential-narrowing headers — never sent to custom services, always stripped from untrusted clients at the edge, and covered by `X-Plat5-Signature` v2:

| Header | When sent | Value |
|--------|-----------|-------|
| `X-Plat5-Credential-Permissions` | Caller uses a permission-narrowed key or scoped JWT | Comma-separated credential permission allowlist (empty string when narrowed to zero permissions) for `identity`'s Layer B grant ceiling and filtered node lists |
| `X-Plat5-Allowed-Roots` | Caller uses a personal `user_key` with `allow_tree_scope: false` or non-empty `allowed_roots` | Comma-separated allowed root ULIDs (empty string when `allow_tree_scope: false`) so `GET /user/nodes` and `GET /user/memberships` hide roots outside the key's scope |

## Stripped

| Header | Direction | Why |
|--------|-----------|-----|
| Every `X-Plat5-*` | Request, before the gateway's own are set | Prevents clients from spoofing nodes, members, users, or `X-Plat5-Signature` |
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
| `X-Plat5-Audit-Resource` | The `<type>:<id>` resource created or acted on (2xx responses when intent had no route `resource`) |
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
| `plane` | Originating plane: `customer` for Plat5's customer gateway, `operator` for Plat5 Operator. Verifiers keep customer and operator public keys in separate key rings (`UPSTREAM_SIGNING_PUBLIC_KEYS` vs `OPERATOR_SIGNING_PUBLIC_KEYS`) so a key from one plane can never verify requests claiming the other |
| `kid` | Key identifier (`1–64` of `[A-Za-z0-9._-]`), defaulting to the first 16 lowercase hex chars of `SHA-256(public_key)`, enabling zero-downtime key rotation |
| `t` | UTC Unix timestamp in seconds (decimal integer). Verifiers reject timestamps outside **±60s** skew |
| `sig` | 64-byte Ed25519 signature encoded as base64url without padding (`RFC 4648 §5`) |

### Body binding (`Content-Digest`)

When signing is enabled, the gateway strips any client-supplied `Content-Digest`, attaches the constant empty-body digest `sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:` on empty bodies, and pre-buffers request bodies up to **`64 KiB` (`65536` bytes)** (Pingora's replay buffer cap) to compute `SHA-256` over the forwarded body and attach RFC 9530 `Content-Digest: sha-256=:<standard_base64>:`:

- **Empty & fixed-length bodies (`Content-Length`):** Digested whenever `0 <= Content-Length <= 65536` (and `<= max_body_bytes`), including 0-byte requests. Bodies larger than `64 KiB` (`65536` bytes) are streamed through without `Content-Digest` (the `<Content-Digest>` line in the canonical payload is empty).
- **Chunked bodies (`Transfer-Encoding`):** Pre-buffered and digested only when the route's service has `max_body_bytes <= 65536` (`64 KiB`). Routes on services with `max_body_bytes > 65536` stream chunked bodies through without `Content-Digest`.
- **Built-in services & verifier requirements:** Built-in `identity` and `audit` services default `max_body_bytes` to `64 KiB` (`65536` bytes), so empty, fixed-length, and chunked bodies forwarded to `identity` and `audit` are always digested. Verifiers require `Content-Digest` whenever `0 <= len(body) <= 65536` (preventing empty-body-to-streamed-body injection), and whenever `Content-Digest` is present (for any body size) recompute `SHA-256(body)` and compare in constant time — so custom services that require `Content-Digest` on chunked requests should keep `max_body_bytes <= 65536`.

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
