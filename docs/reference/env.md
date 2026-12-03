# Environment

Every Plat5 service's environment variables: wiring, secrets, trust anchors, module switches, and boot settings. Desired state that changes while running lives in the control plane ([config](../concepts/config.md#what-it-holds)). Telemetry env vars follow standard OpenTelemetry conventions ([`reference/telemetry.md`](telemetry.md)).

Internal ports (`INTERNAL_PORT`) take no token. Keep them inside the deployment's network, never exposed outside it.

## Shared (all services)

| Variable | Applies to | Purpose |
|----------|------------|---------|
| `LOG_LEVEL` | `control-plane`, `identity`, `audit` | Structured JSON log level: `debug`, `info` (default), `warn` / `warning`, or `error`. Invalid values fail boot. (`gateway` uses `RUST_LOG`, default `info`.) |
| `SSL_CERT_FILE` | All services | Path to a PEM CA certificate bundle for trusting private/internal CAs on outbound TLS connections: HTTPS upstreams (`https://…`), `rediss://` Valkey TLS (`rustls`), JWKS/OIDC discovery, AuthZEN PDPs, Postgres TLS, and OTLP collectors |
| `OTEL_EXPORTER_OTLP_HEADERS` | All services | Optional comma-separated `key=value` authentication headers for OTLP HTTP export (per-signal overrides `OTEL_EXPORTER_OTLP_TRACES_HEADERS` / `_METRICS_HEADERS` also supported; see [`reference/telemetry.md`](telemetry.md)) |
| `TEST_DATABASE_URL` | Go test suites (`make test`) | Postgres DSN used by `go test -race ./...` across `control-plane`, `identity`, and `audit` (when unset, Postgres-backed tests skip; `identity` and `audit` also check `IDENTITY_TEST_DATABASE_URL` / `AUDIT_TEST_DATABASE_URL` first) |

## Gateway

| Variable | Rule |
|----------|------|
| `PORT` / `INTERNAL_PORT` | Public proxy port (default `5001`) and internal `/health/*` + `/metrics` port (default `8000`) |
| `RUST_LOG` | Rust `tracing` log filter (default `info`) |
| `CONTROL_PLANE_URL` | Required. Control plane's internal base URL, e.g. `http://control-plane:5003` |
| `IDENTITY_INTERNAL_URL` | Required. Identity's internal base URL, e.g. `http://identity:3001` |
| `IDP_CONFIG_FILE` | Path to a read-only multi-issuer YAML/JSON file (`schema/idp_auth.json`). Mutually exclusive with `AUTH_*` below; recommended for multi-issuer deployments and zero-downtime IdP migrations ([`reference/idp.md`](idp.md)) |
| `AUTH_ISSUER` | Required in single-issuer mode (when `IDP_CONFIG_FILE` is unset). Expected JWT `iss` claim ([`reference/idp.md`](idp.md)) |
| `AUTH_JWKS_URI` | Optional (single-issuer mode). Explicit JWKS URL. When omitted, discovered from `{AUTH_ISSUER}/.well-known/openid-configuration`, falling back to `/.well-known/oauth-authorization-server` |
| `AUTH_ALLOWED_AUDIENCES` | Required in single-issuer mode. Comma-separated explicit `aud` values; wildcard `*` is forbidden |
| `AUTH_ALLOWED_TYP` | Optional (single-issuer mode). Comma-separated allowed JWT `typ` header values (1–16 entries) |
| `AUTH_SUBJECT_CLAIM` | Single-issuer claim key (exact top-level key first, then dot-separated path) for the user's stable IdP subject. Default `sub` |
| `AUTH_NAME_CLAIMS` | Single-issuer comma-separated claim keys for seeding a user's display name on first sign-in. Default `name,preferred_username` |
| `AUTH_EMAIL_CLAIM` | Single-issuer claim key for verified email syncing into `User.email` / `Member.email`. Default `email`; set `off` or `""` to disable |
| `AUTH_EMAIL_VERIFIED_CLAIM` | Single-issuer boolean verification claim key required unless `AUTH_TRUST_EMAIL_CLAIM=true`. Default `email_verified` |
| `AUTH_TRUST_EMAIL_CLAIM` | Single-issuer flag (`true` / `false`, default `false`). Accept `AUTH_EMAIL_CLAIM` without checking `AUTH_EMAIL_VERIFIED_CLAIM == true` |
| `AUTH_SCOPE_CLAIM` | Optional single-issuer claim key for JWT permission narrowing (space-delimited string or JSON string array). When set and present in a token, effective permissions on kind routes are intersected with the claim |
| `ADMIT_CACHE_TTL` | Duration. Default `5m` ([cache](gateway.md#cache)) |
| `ADMIT_NEGATIVE_CACHE_TTL` | Duration. Default `10s` |
| `RATE_LIMIT_ENABLED` | Default `true`. Set `false` to run without Valkey or rate limiting ([rate limits](gateway.md#rate-limits)) |
| `VALKEY_URL` | Required unless `RATE_LIMIT_ENABLED=false`. Supports `redis://` and TLS `rediss://` (set `SSL_CERT_FILE` for private CAs) |
| `VALKEY_KEY_PREFIX` | Prefix for Valkey rate-limit keys. Default `plat5:rl:` (non-empty visible ASCII, no whitespace) |
| `RATE_LIMIT_AUTH_FAILURE_REQUESTS`, `RATE_LIMIT_AUTH_FAILURE_WINDOW` | Failed-auth IP limiter (active when `RATE_LIMIT_ENABLED=true`). Default `60` and `60s`; `0` requests = off |
| `AUDIT_MODE` | `sync` (default), `async`, or `off`. In `sync`, audited writes wait on an intent write before forwarding (**503** on failure). In `async`, writes forward immediately and queue one completed event in the background. `off` disables audit writes and ignores `AUDIT_URL` ([audit](../concepts/audit.md#on-and-off)) |
| `AUDIT_URL` | Audit's internal base URL, e.g. `http://audit:3003`. Required unless `AUDIT_MODE=off` |
| `TRUSTED_PROXIES` | Comma-separated IPs/CIDRs of edge proxies in front of the gateway. Gates `X-Forwarded-For` client IP resolution, `X-Forwarded-Proto` scheme detection, **and** inbound W3C `traceparent` trace-context extraction (`traceparent` from untrusted TCP peers is ignored and a fresh root trace is started; [client IP](gateway.md#client-ip)) |
| `CORS_ALLOWED_ORIGINS` | Optional comma-separated allowed browser origins (`http://host[:port]` or `https://host[:port]`, lowercase, no path, up to 100), or `*` alone. Unset or empty allows no cross-origin requests ([CORS](gateway.md#cors)) |
| `CORS_ALLOWED_HEADERS` | Optional comma-separated lowercase request header names (up to 32) added to the gateway's base preflight allowlist |
| `UPSTREAM_SIGNING_KEY` | Optional 32-byte Ed25519 seed encoded as base64url without padding. When set, every forwarded upstream request carries `X-Plat5-Signature` **v2** (`plane=customer`, authority + RFC 9530 `Content-Digest` SHA-256 body binding; [signing](headers.md#upstream-request-signing)); empty-but-set or invalid refuses boot |
| `UPSTREAM_SIGNING_KEY_ID` | Optional `kid` (`1–64` of `[A-Za-z0-9._-]`) for `X-Plat5-Signature` v2. Defaults to the first 16 lowercase hex chars of `SHA-256(public_key)`. Refuses boot if set without `UPSTREAM_SIGNING_KEY` |
| `AUTHORIZER_URL` | Optional base URL of an external OpenID AuthZEN 1.0 PDP (`http://` or `https://`, no credentials or query). Required whenever the active control-plane config enables `authorizer: { mode: authzen }` ([authorizer](config/plat5-yml.md#authorizer)); invalid URL refuses boot |
| `AUTHORIZER_TOKEN` | Optional bearer token sent as `Authorization: Bearer <value>` to `AUTHORIZER_URL`. Refuses boot if non-empty without `AUTHORIZER_URL` |
| `AUTHORIZER_TIMEOUT` | HTTP timeout for each AuthZEN call, as a positive duration (`>= 1s`). Default `2s` |
| `AUTHORIZER_CACHE_TTL` | How long the gateway caches positive (`decision: true`) AuthZEN answers (`0s` disables caching). Default `0s` |
| `AUTHORIZER_NEGATIVE_CACHE_TTL` | How long the gateway caches negative (`decision: false`) AuthZEN answers (`0s` disables caching). Default `0s` |
| `SSL_CERT_FILE` | Optional PEM CA bundle path trusted for `https://` service upstreams, `rediss://` Valkey TLS, JWKS/OIDC, AuthZEN PDPs, and OTLP collectors |

The replica id reported to the control plane is `service.instance.id` from `OTEL_RESOURCE_ATTRIBUTES`, falling back to `HOSTNAME`.

## Control plane

Commands: `control-plane migrate [--strict]`, `control-plane serve`, `control-plane healthcheck [--live|--ready]`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `5002` | Admin API (`serve`) |
| `INTERNAL_PORT` | `5003` | Feeds (`/internal/gateway`, `/internal/identity`, `/internal/services`), health, metrics (`serve`) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |
| `DATABASE_URL` | required | Postgres; schema `control_plane` (schema owner role for `migrate`, least-privilege app role for `serve`) |
| `APP_ROLE` | `control_plane_app` (`migrate`) | Postgres role granted runtime `SELECT`/`INSERT`/`UPDATE`/`DELETE` rights by `control-plane migrate` |
| `AUTH_CONFIG_FILE` | unset | Path to a read-only YAML/JSON multi-issuer OIDC JWT auth config (`schema/control_plane_auth.json`). Recommended for production; at least one of `AUTH_CONFIG_FILE` or `ADMIN_TOKEN` is required |
| `ADMIN_TOKEN` | unset | Static bearer token granting `apply` access on the Admin API (required only when `AUTH_CONFIG_FILE` is unset; omit in hardened production) |
| `IDENTITY_INTERNAL_URL` | required | Identity's internal base URL, for plan counts |

`/health/ready` returns **503** when Postgres is unreachable or the process is draining (`checks.jwks_ready` is reported for visibility without blocking internal feed distribution; [`reference/standards.md`](standards.md#health-checks)).

## Identity

Commands: `identity migrate [--strict]`, `identity serve`, `identity healthcheck [--live|--ready]`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `3000` | Service API (`serve`) |
| `INTERNAL_PORT` | `3001` | `/health/*`, `/metrics`, `/internal/routes`, admit, admit invalidations, plan counts, lifecycle log, access evaluation and resource search (`serve`) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |
| `DATABASE_URL` | required | Postgres; schema `identity` (schema owner role for `migrate`, least-privilege app role for `serve`) |
| `APP_ROLE` | `identity_app` (`migrate`) | Postgres role granted runtime rights by `identity migrate` |
| `CONTROL_PLANE_URL` | required | Control-plane internal URL (`/internal/identity`); public port waits for first config, `/health/*` binds immediately |
| `SECRET_BRAND` | `plat5` | Prefix on minted user keys (`{brand}-uk-1-…`), member keys (`{brand}-mk-1-…`), service-account keys (`{brand}-sa-1-…`), and invite tokens (`{brand}-i-1-…`); empty-but-set refuses boot |
| `UPSTREAM_SIGNING_PUBLIC_KEYS` | unset | Comma-separated Ed25519 public keys (`<kid>=<base64url_pubkey>` or bare `<base64url_pubkey>`) for verifying `plane=customer` `X-Plat5-Signature` v2 requests on `PORT` ([signing](headers.md#upstream-request-signing)) |
| `OPERATOR_SIGNING_PUBLIC_KEYS` | unset | Comma-separated Ed25519 public keys (isolated ring) for verifying `plane=operator` `X-Plat5-Signature` v2 requests on `PORT` |
| `REQUIRE_UPSTREAM_SIGNATURE` | `false` | Set `true` to require valid `X-Plat5-Signature` v2 (and `Content-Digest` for non-empty bodies) on `PORT`. Fails boot if `true` when no signing public keys are configured |
| `AUTHORIZER_URL` | unset | Optional base URL of an external OpenID AuthZEN 1.0 PDP (`http://` or `https://`). Required whenever the active config enables `authorizer: { mode: authzen }` |
| `AUTHORIZER_TOKEN` | unset | Optional bearer token sent as `Authorization: Bearer <value>` to `AUTHORIZER_URL`. Refuses boot if non-empty without `AUTHORIZER_URL` |
| `AUTHORIZER_TIMEOUT` | `2s` | HTTP timeout for each AuthZEN call (`>= 1s`) |

`/health/ready` returns **503** when Postgres is unreachable, no config is loaded, or the process is draining.

## Audit

Commands: `audit migrate [--strict]`, `audit serve`, `audit prune`, `audit healthcheck [--live|--ready]` ([`internals/audit-storage.md`](../internals/audit-storage.md)).

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `3002` | Read API (`serve`) |
| `INTERNAL_PORT` | `3003` | `/health/*`, `/metrics`, internal event writes and export feed (`serve`) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |
| `DATABASE_URL` | required | Postgres; schema `audit` (owner role for `migrate`/`prune`, writer role for `serve`) |
| `WRITER_ROLE` | required by `migrate` | Postgres role granted the writer's non-deleting rights |
| `AUDIT_PENDING_TIMEOUT` | `15m` | Duration (`>= 1s`) after which stale `pending` intents are surfaced/swept by the background sweeper |
| `UPSTREAM_SIGNING_PUBLIC_KEYS` | unset | Comma-separated Ed25519 public keys (`<kid>=<base64url_pubkey>` or bare `<base64url_pubkey>`) for verifying `plane=customer` `X-Plat5-Signature` v2 requests on `PORT` ([signing](headers.md#upstream-request-signing)) |
| `OPERATOR_SIGNING_PUBLIC_KEYS` | unset | Comma-separated Ed25519 public keys (isolated ring) for verifying `plane=operator` `X-Plat5-Signature` v2 requests on `PORT` |
| `REQUIRE_UPSTREAM_SIGNATURE` | `false` | Set `true` to require valid `X-Plat5-Signature` v2 (and `Content-Digest` for non-empty bodies) on `PORT`. Fails boot if `true` when no signing public keys are configured |
