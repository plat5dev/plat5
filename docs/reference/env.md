# Environment

Every Plat5 service's environment variables: wiring, secrets, trust anchors, module switches and boot settings. Desired state that changes while running lives in the control plane ([config](../concepts/config.md#what-it-holds)). Telemetry env vars follow standard OpenTelemetry conventions ([`reference/telemetry.md`](telemetry.md)).

Internal ports (`INTERNAL_PORT`) take no token. Keep them inside the deployment's network, never exposed outside it.

## Gateway

| Variable | |
|----------|--|
| `PORT` / `INTERNAL_PORT` | Public proxy port (default `5001`) and internal `/health/*` + `/metrics` port (default `8000`) |
| `CONTROL_PLANE_URL` | Required. Control plane's internal base URL, e.g. `http://control-plane:5003` |
| `IDENTITY_INTERNAL_URL` | Required. Identity's internal base URL, e.g. `http://identity:3001` |
| `IDP_CONFIG_FILE` | Path to a read-only multi-issuer YAML/JSON file (`schema/idp_auth.json`). Mutually exclusive with `AUTH_*` below; recommended for multi-issuer deployments and zero-downtime IdP migrations ([`reference/idp.md`](idp.md)) |
| `AUTH_ISSUER` | Required in single-issuer mode (when `IDP_CONFIG_FILE` is unset). Expected JWT `iss` claim ([`reference/idp.md`](idp.md)) |
| `AUTH_JWKS_URI` | Optional (single-issuer mode). Explicit JWKS URL. When omitted, discovered from `{AUTH_ISSUER}/.well-known/openid-configuration`, falling back to `/.well-known/oauth-authorization-server` |
| `AUTH_ALLOWED_AUDIENCES` | Required in single-issuer mode. Comma-separated explicit `aud` values; wildcard `*` is forbidden |
| `AUTH_SUBJECT_CLAIM` | Single-issuer claim key (exact top-level key first, then dot-separated path) for the user's stable IdP subject. Default `sub` |
| `AUTH_NAME_CLAIMS` | Single-issuer comma-separated claim keys for seeding a user's display name on first sign-in. Default `name,preferred_username` |
| `AUTH_EMAIL_CLAIM` | Single-issuer claim key for verified email syncing into `User.email` / `Member.email`. Default `email`; set `off` or `""` to disable |
| `AUTH_EMAIL_VERIFIED_CLAIM` | Single-issuer boolean verification claim key required unless `AUTH_TRUST_EMAIL_CLAIM=true`. Default `email_verified` |
| `AUTH_TRUST_EMAIL_CLAIM` | Single-issuer flag (`true` / `false`, default `false`). Accept `AUTH_EMAIL_CLAIM` without checking `AUTH_EMAIL_VERIFIED_CLAIM == true` |
| `AUTH_SCOPE_CLAIM` | Optional single-issuer claim key for JWT permission narrowing (space-delimited string or JSON string array). When set and present in a token, effective permissions on kind routes are intersected with the claim |
| `ADMIT_CACHE_TTL` | Duration. Default `5m` ([cache](gateway.md#cache)) |
| `ADMIT_NEGATIVE_CACHE_TTL` | Duration. Default `10s` |
| `RATE_LIMIT_ENABLED` | Default `true`. Set `false` to run without Valkey or rate limiting ([rate limits](gateway.md#rate-limits)) |
| `VALKEY_URL` | Required unless `RATE_LIMIT_ENABLED=false`. Supports `redis://` and TLS `rediss://` |
| `VALKEY_KEY_PREFIX` | Prefix for Valkey rate-limit keys. Default `plat5:rl:` (non-empty visible ASCII, no whitespace) |
| `RATE_LIMIT_AUTH_FAILURE_REQUESTS`, `RATE_LIMIT_AUTH_FAILURE_WINDOW` | Failed-auth IP limiter (active when `RATE_LIMIT_ENABLED=true`). Default `60` and `60s`; `0` requests = off |
| `AUDIT_MODE` | `sync` (default), `async`, or `off`. In `sync`, audited writes wait on an intent write before forwarding (**503** on failure). In `async`, writes forward immediately and queue one completed event in the background. `off` disables audit writes and ignores `AUDIT_URL` ([audit](../concepts/audit.md#on-and-off)) |
| `AUDIT_URL` | Audit's internal base URL, e.g. `http://audit:3003`. Required unless `AUDIT_MODE=off` |
| `TRUSTED_PROXIES` | Comma-separated IPs/CIDRs trusted for `X-Forwarded-For` and `X-Forwarded-Proto` ([client IP](gateway.md#client-ip)) |
| `CORS_ALLOWED_ORIGINS` | Optional comma-separated allowed browser origins (`http://host[:port]` or `https://host[:port]`, lowercase, no path, up to 100), or `*` alone. Unset or empty allows no cross-origin requests ([CORS](gateway.md#cors)) |
| `CORS_ALLOWED_HEADERS` | Optional comma-separated lowercase request header names (up to 32) added to the gateway's base preflight allowlist |
| `UPSTREAM_SIGNING_KEY` | Optional 32-byte Ed25519 seed encoded as base64url without padding. When set, every upstream request carries `X-Plat5-Signature` ([signing](headers.md#upstream-request-signing)); empty-but-set or invalid refuses boot |
| `UPSTREAM_SIGNING_KEY_ID` | Optional `kid` (`1–64` of `[A-Za-z0-9._-]`) for `X-Plat5-Signature`. Defaults to the first 16 hex chars of `SHA-256(public_key)`. Refuses boot if set without `UPSTREAM_SIGNING_KEY` |
| `AUTHORIZER_URL` | Optional base URL of an external OpenID AuthZEN 1.0 PDP (`http://` or `https://`, no credentials or query). Required whenever the active control-plane config enables `authorizer: { mode: authzen }` ([authorizer](config/authorizer.md)); invalid URL refuses boot |
| `AUTHORIZER_TOKEN` | Optional bearer token sent as `Authorization: Bearer <value>` to `AUTHORIZER_URL`. Refuses boot if non-empty without `AUTHORIZER_URL` |
| `AUTHORIZER_TIMEOUT` | HTTP timeout for each AuthZEN call, as a positive duration (`>= 1s`). Default `2s` |
| `AUTHORIZER_CACHE_TTL` | How long the gateway caches positive (`decision: true`) AuthZEN answers (`0s` disables caching). Default `0s` |
| `AUTHORIZER_NEGATIVE_CACHE_TTL` | How long the gateway caches negative (`decision: false`) AuthZEN answers (`0s` disables caching). Default `0s` |

The replica id reported to the control plane is `service.instance.id` from `OTEL_RESOURCE_ATTRIBUTES`, falling back to `HOSTNAME`.

## Control plane

Commands: `control-plane migrate`, `control-plane serve`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `5002` | Admin API (`serve`) |
| `INTERNAL_PORT` | `5003` | Feeds (`/internal/gateway`, `/internal/identity`, `/internal/services`), health, metrics (`serve`) |
| `DATABASE_URL` | required | Postgres; schema `control_plane` (schema owner role for `migrate`, least-privilege app role for `serve`) |
| `APP_ROLE` | optional (`migrate`) | Postgres role granted runtime `SELECT`/`INSERT`/`UPDATE`/`DELETE` rights by `control-plane migrate` |
| `AUTH_CONFIG_FILE` | unset | Path to a read-only YAML/JSON multi-issuer OIDC JWT auth config (`schema/control_plane_auth.json`). Recommended for production; at least one of `AUTH_CONFIG_FILE` or `ADMIN_TOKEN` is required |
| `ADMIN_TOKEN` | unset | Static bearer token granting `apply` access on the Admin API (required only when `AUTH_CONFIG_FILE` is unset; omit in hardened production) |
| `IDENTITY_INTERNAL_URL` | required | Identity's internal base URL, for plan counts |

Ready is **503** unless Postgres answers and every issuer configured in `AUTH_CONFIG_FILE` has loaded its JWKS at least once.

## Identity

Commands: `identity migrate`, `identity serve`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `3000` | Service API (`serve`) |
| `INTERNAL_PORT` | `3001` | `/health/*`, `/metrics`, `/internal/routes`, admit, admit invalidations, plan counts, lifecycle log, access evaluation and resource search (`serve`) |
| `DATABASE_URL` | required | Postgres; schema `identity` (schema owner role for `migrate`, least-privilege app role for `serve`) |
| `APP_ROLE` | optional (`migrate`) | Postgres role granted runtime rights by `identity migrate` |
| `CONTROL_PLANE_URL` | required | Control-plane internal URL (`/internal/identity`); public port waits for first config, `/health/*` binds immediately |
| `SECRET_BRAND` | `plat5` | Prefix on minted user keys (`{brand}-uk-1-…`), member keys (`{brand}-mk-1-…`), service-account keys (`{brand}-sa-1-…`), and invite tokens (`{brand}-i-1-…`); empty-but-set refuses boot |
| `AUTHORIZER_URL` | unset | Optional base URL of an external OpenID AuthZEN 1.0 PDP (`http://` or `https://`). Required whenever the active config enables `authorizer: { mode: authzen }` |
| `AUTHORIZER_TOKEN` | unset | Optional bearer token sent as `Authorization: Bearer <value>` to `AUTHORIZER_URL`. Refuses boot if non-empty without `AUTHORIZER_URL` |
| `AUTHORIZER_TIMEOUT` | `2s` | HTTP timeout for each AuthZEN call (`>= 1s`) |

Ready fails closed (**503**) when Postgres is unreachable or no config is loaded.

## Audit

Commands: `audit migrate`, `audit serve`, `audit prune` ([`internals/audit-storage.md`](../internals/audit-storage.md)).

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `3002` | Read API (`serve`) |
| `INTERNAL_PORT` | `3003` | `/health/*`, `/metrics`, internal event writes and export feed (`serve`) |
| `DATABASE_URL` | required | Postgres; schema `audit` (owner role for `migrate`/`prune`, writer role for `serve`) |
| `WRITER_ROLE` | required by `migrate` | Postgres role granted the writer's non-deleting rights |
