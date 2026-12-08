# Self-hosting

Run the Plat5 runtime on a server using published images and Docker Compose. (For local laptop development, use the [`plat5` CLI](https://github.com/plat5dev/cli) and [Quickstart](../quickstart.md).)

## Architecture

```text
Internet
  https://api.example.com  → TLS edge (Caddy, nginx, Cloudflare Tunnel, …) → gateway 127.0.0.1:5001

App network (plat5_plat5):
  gateway + your upstream services (e.g. http://api:3000)

Private backend network (plat5_plat5_internal, egress-capable):
  control-plane, identity, gateway, *-migrate
  + audit (optional, on by default via COMPOSE_PROFILES)

Internal datastore network (plat5_plat5_data, internal: true):
  postgres
  + valkey (optional, on by default via COMPOSE_PROFILES)

IdP:
  Any OAuth 2.0 issuer of signed JWT access tokens (Auth0, Okta, Keycloak, Plat5 Auth, …)
```

TLS terminates at your edge/load balancer, never in the gateway. Application containers on `plat5_plat5` have no direct route to `plat5_plat5_internal` (where internal service ports `INTERNAL_PORT`, which take no token, live) or `plat5_plat5_data`. Keeping `plat5_plat5_internal` egress-capable allows `control-plane` (OIDC JWKS), `identity` (external AuthZEN PDP), `audit` (OTLP), and `*-migrate` (managed Postgres) to reach external endpoints, while `postgres` and `valkey` stay strictly isolated on `plat5_plat5_data` (`internal: true`) with no outbound egress.

## 1. Configure and start Plat5

```bash
git clone https://github.com/plat5dev/plat5.git
cd plat5/compose
cp .env.template .env
# Fill required values + pin PLAT5_VERSION to a released tag
docker compose -f docker-compose.prod.yml --env-file .env up -d
```

Required in `.env`:
- `PLAT5_VERSION` — released `v*` tag (do not use `latest`)
- `POSTGRES_PASSWORD` — URL-safe (hex recommended; raw base64 `+` / `/` breaks `DATABASE_URL`)
- Separate schema-scoped Owner (`migrate` init containers) and least-privilege runtime Postgres role passwords:
  - `CONTROL_PLANE_OWNER_PASSWORD`, `CONTROL_PLANE_APP_PASSWORD` (`control_plane_owner` / `control_plane_app`)
  - `IDENTITY_OWNER_PASSWORD`, `IDENTITY_APP_PASSWORD` (`identity_owner` / `identity_app`)
  - `AUDIT_OWNER_PASSWORD`, `AUDIT_WRITER_PASSWORD` (`audit_owner` / non-deleting `audit_writer`, see [audit retention, pruning, and database roles](#audit-retention-pruning-and-database-roles))
- `AUTH_CONFIG_FILE` (recommended for production: mounted read-only multi-issuer OIDC auth config at `/etc/plat5/control-plane-auth.yml`, [`reference/config/control-plane-auth.md`](../reference/config/control-plane-auth.md)) and/or `ADMIN_TOKEN` (static bearer token for the control plane Admin API; at least one is required)
- **IdP trust (one of two mutually exclusive modes):**
  - **Multi-issuer (`IDP_CONFIG_FILE`):** mount a read-only YAML/JSON file matching `schema/idp_auth.json` — required when migrating IdPs with zero downtime or accepting tokens from multiple issuers ([`reference/idp.md`](../reference/idp.md)).
  - **Single-issuer shorthand (`AUTH_ISSUER`, `AUTH_ALLOWED_AUDIENCES`):** explicit comma-separated audiences (wildcard `*` is forbidden); `AUTH_JWKS_URI` is optional when your IdP serves OIDC / OAuth 2.0 discovery metadata reachable from the gateway container.

Optional tuning:
- `GATEWAY_BIND_ADDR` — defaults to `127.0.0.1` so only your local TLS edge proxy reaches `:5001`
- `PLAT5_CONFIG_DIR` — host directory mounted read-only at `/etc/plat5:ro` on every service (defaults to `./config`) for `idp.yml`, `control-plane-auth.yml`, and private CA bundles (`SSL_CERT_FILE`)
- `*_DATABASE_URL` / `VALKEY_URL` / `VALKEY_PASSWORD` — override to connect to managed Postgres or managed Valkey instead of the bundled containers (for password auth on the bundled Valkey container, set `VALKEY_PASSWORD` and `VALKEY_URL=redis://:<password>@valkey:6379`)
- `AUTH_JWKS_URI`, `AUTH_SUBJECT_CLAIM` (default `sub`), `AUTH_NAME_CLAIMS` (default `name,preferred_username`), `AUTH_EMAIL_CLAIM` / `AUTH_EMAIL_VERIFIED_CLAIM` / `AUTH_TRUST_EMAIL_CLAIM`, `AUTH_SCOPE_CLAIM`, `AUTH_ALLOWED_TYP`, `JWKS_MAX_STALE_TTL` (max staleness window for cached OIDC JWKS on `gateway` and `control-plane`)
- `SECRET_BRAND` — prefix for API keys (`-uk-1-`, `-mk-1-`, `-sa-1-`) and invite tokens (`-i-1-`, default `plat5`)
- `TRUSTED_PROXIES` — CIDR/IP list of your edge proxy so `X-Forwarded-For`, `X-Forwarded-Proto`, and inbound `traceparent` headers are honored
- `CORS_ALLOWED_ORIGINS` / `CORS_ALLOWED_HEADERS` — browser origins (or `*`) and extra request headers allowed by the gateway ([CORS](../reference/gateway.md#cors))
- `UPSTREAM_SIGNING_KEY` / `UPSTREAM_SIGNING_KEY_ID` (gateway) and `UPSTREAM_SIGNING_PUBLIC_KEYS` / `OPERATOR_SIGNING_PUBLIC_KEYS` / `IDENTITY_SIGNING_AUTHORITIES` / `AUDIT_SIGNING_AUTHORITIES` (mapped to `UPSTREAM_SIGNING_AUTHORITIES` on `identity` and `audit` respectively) / `REQUIRE_UPSTREAM_SIGNATURE` — Ed25519 `X-Plat5-Signature` v2 request signing and verification ([signing](../reference/headers.md#upstream-request-signing))
- `AUDIT_PENDING_TIMEOUT` — stale `pending` audit intent timeout on `audit` (default `15m`)
- `LOG_LEVEL` (Go services) / `RUST_LOG` (gateway) and `OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_EXPORTER_OTLP_HEADERS` ([`reference/telemetry.md`](../reference/telemetry.md))

If your deployment forwards to untrusted external URLs and requires SSRF / private-IP egress protection, enforce it at the network layer (VPC security groups, Kubernetes `NetworkPolicy`, or an egress proxy) rather than in the gateway ([upstream security](../reference/gateway.md#upstream-security)).

### Transport encryption and supply-chain verification

For hardened or compliance-scoped deployments (see the [SOC 2, ISO 27001 & GDPR playbook](../playbooks/compliance-soc2-gdpr.md)):

- **Postgres TLS:** Append `?sslmode=require` (or `verify-full` with your CA mounted under `PLAT5_CONFIG_DIR` and referenced via `SSL_CERT_FILE`, e.g. `/etc/plat5/ca.pem`) to `DATABASE_URL` on `control-plane`, `identity`, `audit`, and their `*-migrate` jobs.
- **Valkey TLS & auth:** Use a `rediss://` URL for managed `VALKEY_URL` on `gateway` (verified against the container's system CA bundle via `rustls`; set `SSL_CERT_FILE` for a private CA bundle) and omit `valkey` from `COMPOSE_PROFILES`. For the bundled Valkey container on `plat5_plat5_data`, set `VALKEY_PASSWORD` along with `VALKEY_URL=redis://:<password>@valkey:6379` to require password authentication.
- **Upstream & internal traffic:** Point service `url` entries at `https://…` (set `SSL_CERT_FILE` for internal CAs), run inside a private VPC/mesh, and enable `X-Plat5-Signature` v2 (`UPSTREAM_SIGNING_KEY` + `UPSTREAM_SIGNING_PUBLIC_KEYS` / `REQUIRE_UPSTREAM_SIGNATURE=true`) so services cryptographically verify request authority, headers, and `Content-Digest` body integrity ([signing](../reference/headers.md#upstream-request-signing)).
- **Image verification:** Published release images on `ghcr.io/plat5dev/*` are multi-arch, distroless non-root, include BuildKit SBOM and SLSA provenance attestations, and are signed with keyless Cosign (Sigstore):

```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/plat5dev/plat5/\.github/workflows/release\.yml@refs/tags/v' \
  ghcr.io/plat5dev/gateway:${PLAT5_VERSION}

docker buildx imagetools inspect --format '{{json .SBOM}}' ghcr.io/plat5dev/gateway:${PLAT5_VERSION}
```

### Optional modules

Both **audit** and **rate limiting** default to on (`COMPOSE_PROFILES=valkey,audit` in `.env.template`; `AUDIT_URL` and `VALKEY_URL` are required unless turned off):

- **Audit mode (`AUDIT_MODE`):** defaults to `sync` (fail-closed intent before forward). Set `AUDIT_MODE=async` for lower write latency via background queuing, or `AUDIT_MODE=off` to disable audit writes (then omit `audit` from `COMPOSE_PROFILES` and omit `audit:` or set `audit: false` in `plat5.yml`).
- **Without rate limiting:** set `RATE_LIMIT_ENABLED=false` on the gateway and omit `valkey` from `COMPOSE_PROFILES`. Rate-limit policies in your config are still accepted at apply and ignored at runtime. When enabled, rate limiting fails open if Valkey is unreachable and resumes automatically when Valkey recovers.
- **With an external AuthZEN PDP:** put the PDP on `plat5_plat5_internal` (or an HTTPS endpoint) and set `AUTHORIZER_URL` (and optional `AUTHORIZER_TOKEN`, `AUTHORIZER_TIMEOUT`, `AUTHORIZER_CACHE_TTL`, `AUTHORIZER_NEGATIVE_CACHE_TTL`) on `gateway` and `identity` ([authorizer](../reference/config/plat5-yml.md#authorizer), [env](../reference/env.md)).

Full env reference: [`reference/env.md`](../reference/env.md).

## 2. Apply your config

A fresh deployment has no config until the first apply to the control plane (`POST /apply`, [`reference/api/control-plane.md`](../reference/api/control-plane.md)).

The control plane's port `:5002` is not published by default — reach it from inside the private network or over an SSH tunnel. Never expose `ADMIN_TOKEN` to the public internet.

With the [`plat5` CLI](https://github.com/plat5dev/cli):

```bash
plat5 plan
plat5 apply
```

Or call `POST /apply?dry_run=true` and `POST /apply` directly with JSON or YAML ([`concepts/config.md`](../concepts/config.md)).

- **Config rollback:** fetch an older revision (`GET /revisions/{rev}` or `plat5 config pull --revision <n>`) and apply it through the same plan.
- **Drift checks in CI:** run `plat5 plan --detailed-exitcode` against your repo's config (exit `2` means the deployment differs).
- **Adding/removing kinds:** adding a kind takes effect immediately; removing a kind or changing its parent is blocked while any non-purged nodes of that kind exist.

## 3. Attach your services

1. Put your service container on the `plat5_plat5` external network (so the gateway can reach its `url`, e.g. `http://api:3000`).
2. Follow the rules in [write a service](write-a-service.md).
3. Add the service under `services` in your config and apply.

To allow browser clients, set `CORS_ALLOWED_ORIGINS` (and optionally `CORS_ALLOWED_HEADERS`) on the gateway container ([CORS](../reference/gateway.md#cors)).

## Health & verification

- `GET /health/live` and `GET /health/ready` on each service's `INTERNAL_PORT` ([`reference/standards.md`](../reference/standards.md#health-checks)). Distroless images ship built-in `gateway --healthcheck` and `{control-plane,identity,audit} healthcheck` probes.
- **Startup behavior before the first apply:**
  - `gateway` binds both its public (`PORT`) and internal (`INTERNAL_PORT`) listeners immediately at boot — it does **not** block port binding. Until the initial control-plane snapshot and JWKS finish loading, `/health/live` returns **200**, `/health/ready` returns **503** (`checks.config_ready: false` / `checks.jwks_ready: false`), and public traffic returns **503** `SERVICE_UNAVAILABLE`.
  - `identity` binds `INTERNAL_PORT` immediately (`/health/live` **200**, `/health/ready` **503** with `checks.config_loaded: false`) and binds its public `PORT` once its first control-plane snapshot loads.
- After the first apply, an unauthenticated request to a protected route returns **401** `UNAUTHORIZED` with `WWW-Authenticate: Bearer`.
- `JWKS` must be reachable from the gateway container over HTTPS/HTTP.

## Rolling upgrades and rollbacks

Images are published as `ghcr.io/plat5dev/{gateway,identity,control-plane,audit}:$PLAT5_VERSION`. Always pin an explicit `v*` tag.

- **Recommended upgrade order:** When introducing new Plat5 config features, upgrade data-plane services first — **`identity` and `audit` → `gateway` (and optional `operator`) → `control-plane`** — running each Go service's `<svc> migrate` init job before rolling its `serve` pods. Stored feed bodies stay unchanged until your next `plat5 apply`; run `plat5 plan` after upgrading to inspect any expansion changes before applying.
- **Expand/contract rollback-safe `migrate`:** Each Go service (`control-plane`, `identity`, `audit`) records applied versions in `<schema>.schema_migrations`. During an N+1 → N binary rollback where the database carries migrations strictly newer than the older binary's newest embedded version (and every migration known to the older binary is already applied), `migrate` logs a warning and **exits `0` without re-running role grants**, preserving grants added for N+1 tables. Divergent histories (unknown versions older than the binary's latest, or missing known migrations) always fail closed. Pass `--strict` (`<svc> migrate --strict`) if you want CI or deploy pipelines to hard-fail whenever the database is ahead of the binary.
- **Deterministic version-skew refusal (`required_features`):** When a config revision enables a feature that older `gateway` or `identity` binaries do not support (for example `authorizer_require_roles`), `control-plane` stamps that capability in the feed's `required_features` list. Any older replica that does not recognize a required feature refuses the snapshot whole, continues serving its last valid snapshot, increments `gateway_config_refused_total`, and reports the refusal reason to `GET /status` until upgraded.
- **Online DDL (`-- no-transaction`):** Migrations whose first non-empty line is `-- no-transaction` run outside an explicit `BEGIN`/`COMMIT` block so non-blocking Postgres statements such as `CREATE INDEX CONCURRENTLY` succeed during live upgrades.
- **Graceful draining:** On `SIGTERM`, every service immediately flips `checks.draining: true` so `/health/ready` returns **503** while in-flight requests and long-poll connections drain cleanly.

## Point-in-time recovery (PITR) and disaster recovery

- **Stateless data plane & HA:** `gateway`, `identity`, `audit`, and `control-plane` hold no durable snapshot cache on local disk; Postgres is the sole durable store (and Valkey holds ephemeral rate-limit counters that fail open). Run at least 2 replicas of each service across failure domains with a Kubernetes `PodDisruptionBudget` (`minAvailable: 1` or `maxUnavailable: 1`) so rolling restarts and node drains never interrupt traffic. While `control-plane` is temporarily unavailable, `gateway` and `identity` continue serving their in-memory snapshot.
- **Rotate database `timeline_id` after any restore or clone:** Immediately after restoring Postgres via PITR or cutting over to a backup clone (before resuming event consumers or opening traffic), rotate the `timeline_id` row in each event-producing schema so every pre-restore opaque `<timeline_id>:<xid8>:<seq>` cursor is rejected deterministically:

```sql
UPDATE identity.log_state
SET timeline_id = replace(gen_random_uuid()::text, '-', '')
WHERE id = true;

UPDATE audit.audit_export_state
SET timeline_id = replace(gen_random_uuid()::text, '-', '')
WHERE id = true;

-- If running optional Plat5 Operator, connect to the `operator` database
-- (its separate database uses schema `audit`, not `operator_audit`):
\c operator
UPDATE audit.audit_export_state
SET timeline_id = replace(gen_random_uuid()::text, '-', '')
WHERE id = true;
```

  - Consumers polling `identity`'s lifecycle feed (`GET /internal/events`) or `audit` / `operator-audit`'s export feed (`GET /internal/events`) with a pre-restore cursor immediately receive **`409 CURSOR_AHEAD`** with `details: { "reason": "timeline_mismatch", "timeline": "<new>" }`, prompting them to re-sync from the restored timeline rather than silently missing or double-reading events.
  - `gateway` replicas polling `identity`'s admit invalidations feed (`GET /internal/admit-invalidations`) receive **`200`** with **`reset: true`** and flush their in-process admit caches cleanly so revoked keys or changed roles from before the restore point cannot linger in cache.
- **Restart `auth` pods after DB restore or key rotation:** If you run optional [Plat5 Auth](https://github.com/plat5dev/auth), restart all `auth` pods immediately after a Postgres restore or signing-key rotation. Restarting clears each pod's 60-second in-process active signing-key cache so new tokens are signed with the restored/rotated key immediately, while keeping previously rotated public keys in JWKS so already-issued access tokens remain valid until expiry.

## Audit retention, pruning, and database roles

Plat5 separates runtime audit writes from schema management and retention pruning using two Postgres roles (see [`internals/audit-storage.md`](../internals/audit-storage.md)):

- **`audit_writer` (runtime `audit serve`):** Holds `SELECT`, `INSERT`, column-limited `UPDATE` (single `pending` → final transition only) on `audit_events`, `SELECT`/`INSERT` on `audit_log_keys`, `EXECUTE` on `SECURITY DEFINER` `ensure_partitions(timestamptz)`, and read access to export state/index tables — **no `DELETE`, `TRUNCATE`, DDL, or schema ownership**. `audit serve` verifies these constraints at boot and refuses to start if its role owns schema `audit` or can delete or truncate audit tables.
- **`audit_owner` (migrations and scheduled pruning):** Owns schema `audit`, runs `audit migrate` (which grants `WRITER_ROLE`), and runs `audit prune`. Keep `audit_owner` credentials restricted to migration and scheduled pruning jobs; never mount them on `audit serve`.
- **Online partition pruning (`audit prune`):** Run `audit prune` on a schedule (for example a monthly Kubernetes `CronJob` using `audit_owner`) to drop whole monthly partitions older than your retention cutoff:

```bash
audit prune --before 2026-01 --dry-run
audit prune --before 2026-01
# or relative retention:
audit prune --older-than 12m
```

  - Specify exactly one of `--before YYYY-MM` or `--older-than <N>m`. Cutoffs past the current UTC month are refused so live or future partitions cannot be dropped.
  - `audit prune` detaches each expired partition using **`ALTER TABLE … DETACH PARTITION … CONCURRENTLY`** (with a `5s` `lock_timeout`) before running `DROP TABLE IF EXISTS`, avoiding long exclusive locks on live audit writes and bypassing row-level append-only triggers.
- **`pruned_through` watermark behavior:** Before detaching partitions, `audit prune` atomically updates `audit.audit_export_state` (`pruned_through`, `pruned_xid`, `pruned_seq`) and deletes matching rows from `audit_export_index`. Any SIEM/WORM export consumer polling `GET /internal/events` with an opaque cursor older than the pruned watermark immediately receives **`409 CURSOR_AHEAD`** with `details: { "reason": "pruned", "pruned_through": "<RFC3339>" }` instead of silently skipping pruned events.

## Footguns

- **Pick `AUTH_SUBJECT_CLAIM` before the first sign-in.** Changing it later signs existing users in as new users.
- **`docker compose down -v`** wipes Postgres — identity data, audit logs, and applied config revisions.
