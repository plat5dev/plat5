# Plat5 docs

Concepts hold the rules, reference holds the wire and config shapes, guides walk through tasks, and internals document Plat5's own implementation. When two docs disagree, the concept doc wins, and [`concepts/model.md`](concepts/model.md) wins over the rest.

## Start here

| You're | Read |
|--------|------|
| Trying Plat5 locally | [Quickstart](quickstart.md) |
| Learning Plat5 | [model](concepts/model.md), then [access](concepts/access.md) |
| Writing a service behind it | [write a service](guides/write-a-service.md) |
| Building a console or client | [build a console](guides/build-a-console.md) |
| Self-hosting a deployment | [deploy](guides/deploy.md) |
| Working on Plat5 itself | the concepts, then [Service topology & module boundaries](#service-topology--module-boundaries) |

## Core contract

### Concepts

| Doc | What it decides |
|-----|-----------------|
| [model](concepts/model.md) | Kinds, nodes, users, service accounts, members, bindings; ids and slugs; the principles |
| [access](concepts/access.md) | The ancestor rule, who can be in a tree, roles and bindings, credentials, request decision order, outside-request checks, lists, UI route checks |
| [lifecycle](concepts/lifecycle.md) | Creating, deleting, restoring and purging; members; the lifecycle log |
| [config](concepts/config.md) | Control-plane config, validation, plan and apply, revisions, readers |
| [audit](concepts/audit.md) | What's recorded, in which log, delivery guarantee, optional service enrichment headers |

### Reference

| Doc | Contents |
|-----|----------|
| [config/plat5-yml](reference/config/plat5-yml.md) | `plat5.yml` reference: settings, kinds, roles, external authorizer, rate limits, declarative built-in `identity` / `audit` routes (`schema/plat5-file.json`) |
| [config/services](reference/config/services.md) | Service files (`services/*.yml`): scopes, upstream templates, permissions, matching, validation |
| [config/control-plane-auth](reference/config/control-plane-auth.md) | Control-plane Admin API multi-issuer OIDC JWT auth (`AUTH_CONFIG_FILE`) |
| [api/identity](reference/api/identity.md) | Identity service API |
| [api/control-plane](reference/api/control-plane.md) | Control plane admin API |
| [api/audit](reference/api/audit.md) | Audit events and read API |
| [api/internal](reference/api/internal.md) | Admit, plan counts, lifecycle log, AuthZEN access evaluation, control-plane feeds, audit writes and export |
| [gateway](reference/gateway.md) | Gateway behavior: admit, cache, rate limits, `/access/routes`, CORS, client IP, boot |
| [headers](reference/headers.md) | `X-Plat5-*` headers and `X-Plat5-Signature` v2 upstream request signing |
| [env](reference/env.md) | Environment variables for every runtime service |
| [idp](reference/idp.md) | JWT access token contract and user names |

## Guides

| Doc | Contents |
|-----|----------|
| [quickstart](quickstart.md) | Run Plat5 with a starter API and both consoles locally in 5 minutes |
| [write a service](guides/write-a-service.md) | What a service must do for isolation, and which Plat5 standards to follow for extra capabilities |
| [build a console](guides/build-a-console.md) | Signing in, navigating, `/access/routes`, roles, policies, invites, restore |
| [deploy](guides/deploy.md) | Self-hosting images, Compose, TLS, optional modules, rolling upgrades, PITR/DR, audit pruning |

## Playbooks

End-to-end playbooks combining Plat5 features for common SaaS architectures:

| Playbook | Setup |
|----------|-------|
| [Enterprise B2B SaaS](playbooks/enterprise-b2b.md) | Custom roles, per-org SSO/MFA & IP policies, scoped keys, reversible suspension, JIT bindings, tiered rate limits |
| [SOC 2, ISO 27001 & GDPR](playbooks/compliance-soc2-gdpr.md) | Shared responsibility matrix, compliance-ready baseline, SOC 2 / ISO 27001 control mapping, GDPR erasure, DSAR, and audit retention |
| [Record-level auth with Topaz](playbooks/record-level-auth-topaz.md) | Top-level AuthZEN 1.0 authorizer, Topaz ReBAC manifest, record-level `resource` templates, list filtering |
| [Public portals & subdomain routing](playbooks/public-and-subdomain-saas.md) | `scope: public` routes, edge-proxy tenant subdomains, scoped project invites |

## Runtime standards & internals

How Plat5's own four services behave — and optional standards user services can follow for uniform client errors, pagination, and end-to-end traces.

| Doc | Contents |
|-----|----------|
| [standards](reference/standards.md) | Error response envelope, list pagination & opaque event cursors, and `/health/*` readiness probes |
| [telemetry](reference/telemetry.md) | Logs, Prometheus `/metrics`, OTLP traces/metrics, and `traceparent` |
| [identity schema](internals/identity-schema.md) | Postgres tables, invariants, and link to canonical migrations for `identity` |
| [audit storage](internals/audit-storage.md) | Monthly partitions, writer/owner roles, and storage internals for `audit` |

## Service topology & module boundaries

- **Four runtime services:** `services/gateway` (Rust / Pingora public edge), `services/control-plane` (Go config validation, plans, revisions, long-poll feeds), `services/identity` (Go node tree, principals, credentials, built-in RBAC, admit, lifecycle log), and `services/audit` (Go month-partitioned append-only audit store and SIEM export).
- **Runtime edges:** `gateway` calls `identity` (`/internal/admit`, `/internal/admit-invalidations`), `control-plane` (`/internal/gateway`), `audit` (`/internal/events`), Valkey (fail-open rate limits), and an optional AuthZEN 1.0 PDP. `identity` follows `control-plane` (`/internal/identity`); `control-plane` calls `identity` (`POST /internal/plan`) only when a plan removes a kind or changes a parent (`concepts/config.md#blocked-changes`). `control-plane`, `identity`, and `audit` share Postgres with isolated schemas and roles.
- **Shared Go contracts (`pkg/config/` + `schema/`):** Root module `github.com/plat5dev/plat5` embeds `schema/*.json` and holds lightweight parsing, built-in route expansion, plan diffing, and feed projection — zero DB, OTel, or HTTP framework dependencies.
- **Shared Go service runtime (`internal/svc/`):** Nested internal module (`telemetry`, `apierr`, `redact`, `feedhead`, `dbmigrate`, `signing`, `healthcheck`), imported by `services/{control-plane,identity,audit}` and compiler-blocked from external repos.
- **Acyclic ecosystem order:** `plat5` (core contracts and `pkg/config`) sits at the bottom; optional sibling repos (`cli`, `operator`, `auth`, `registry`, `templates`) depend on `plat5`'s documented APIs and `pkg/config`, never the reverse.
