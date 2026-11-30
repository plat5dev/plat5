# Health checks

Every Plat5 runtime service exposes two endpoints on its `INTERNAL_PORT` for orchestrator probes:

- `GET /health/live` — Liveness. Returns **200** `{"status":"healthy"}` while the process is running (bound immediately at boot, before waiting on the first control-plane snapshot).
- `GET /health/ready` — Readiness. Returns **200** `{"status":"healthy"}` when critical dependencies are reachable (Postgres, JWKS, loaded config), otherwise **503** `{"status":"unhealthy"}`.

`status` is guaranteed on every health response; individual services may include additional diagnostic fields such as `uptime_ms` or `checks`. Health checks are not traced or counted in request metrics.
