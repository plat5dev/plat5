# Plat5 Compose

Self-contained Docker Compose stacks for local development (`docker-compose.yml`, which layers `docker-compose.dev.yml` and `.env.dev` onto `docker-compose.prod.yml`) and hardened production (`docker-compose.prod.yml`).

```bash
# Local dev (hot reload; binds 127.0.0.1:5400 gateway, 127.0.0.1:5402 control-plane, ADMIN_TOKEN=dev-admin-token)
docker compose up --build

# Production (published images; add -f docker-compose.prod.build.yml --build to build from source)
cp .env.template .env   # set PLAT5_VERSION, DB/role passwords, IdP & control-plane auth
docker compose -f docker-compose.prod.yml --env-file .env up -d
```

- **Network & ports:** Prod binds the gateway to loopback `${GATEWAY_BIND_ADDR:-127.0.0.1}:5001:5001` (terminate TLS in your edge proxy), keeps control-plane `:5002` and internal service ports on the private egress-capable `plat5_internal` bridge (unreachable from app containers on `plat5`), and isolates Postgres and Valkey on `plat5_data` (`internal: true`, no outbound egress).
- **Required secrets:** `PLAT5_VERSION`, URL-safe `POSTGRES_PASSWORD` plus separate owner/runtime role passwords (`CONTROL_PLANE_*`, `IDENTITY_*`, `AUDIT_*`), `AUTH_CONFIG_FILE` and/or `ADMIN_TOKEN`, and `IDP_CONFIG_FILE` or explicit `AUTH_ISSUER` + `AUTH_ALLOWED_AUDIENCES` (wildcard `*` is forbidden).
- **Optional modules & managed backing stores:** `COMPOSE_PROFILES` defaults to `valkey,audit` — omit `valkey` for managed Valkey or `RATE_LIMIT_ENABLED=false`, and omit `audit` for `AUDIT_MODE=off`. Override `*_DATABASE_URL` and `VALKEY_URL` to use managed Postgres or Valkey (set `VALKEY_PASSWORD` plus `VALKEY_URL=redis://:<password>@valkey:6379` to enable password auth on bundled Valkey).
- **Config mount & probes:** `${PLAT5_CONFIG_DIR:-./config}` mounts read-only at `/etc/plat5:ro` on all services (including `*-migrate`) for `idp.yml`, `control-plane-auth.yml`, and CA bundles (`SSL_CERT_FILE`). Distroless prod images use built-in binary `healthcheck` / `--healthcheck` probes.
- **First boot:** A fresh stack has no config until the first `plat5 apply`. Full self-hosting runbook: [`../docs/guides/deploy.md`](../docs/guides/deploy.md) · Env reference: [`../docs/reference/env.md`](../docs/reference/env.md).
