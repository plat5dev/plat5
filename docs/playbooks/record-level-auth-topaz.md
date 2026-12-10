# Playbook: External authorization with Topaz (AuthZEN 1.0)

Pair Plat5 with [Topaz](https://www.topaz.sh/) (or any OpenID AuthZEN 1.0 PDP such as Cerbos or OpenFGA with an AuthZEN adapter) for ReBAC/ABAC—while keeping zero-auth services, uniform edge **403**s, node list filtering, and `POST /access/routes`.

This pattern uses **full-external `authorizer` mode** (top-level `authorizer` without `roles`), because Topaz stores both relationships and policy. (Policy engines without a role store, such as Cerbos or OPA, can combine `authorizer` with Plat5-stored `roles`; see [`plat5.yml` authorizer](../reference/config/plat5-yml.md#authorizer).) Whenever `authorizer` is set, the PDP decides every permission-gated route, node list filter (`list_permission`), and identity `/access/v1/*` check across all kinds. Plat5 still handles authentication, tree membership, org security policies, suspension, credential permission narrowing, rate limits, and audit.

## 1. Topaz manifest (`topaz/manifest.yaml`)

Define types matching Plat5's AuthZEN payloads (`member` subjects, node kinds, and your record types). Because Topaz permission identifiers cannot contain `:`, set top-level `permission_separator: "_"` in `plat5.yml` and use underscore-separated permission names (`organization_read`, `project_read`, `docs_read`, …) across your Topaz manifest, `plat5.yml`, and service route files. The control plane expands `identity: true` and `audit: true` with `_` natively; for a complete runnable stack, see the `topaz-documents` example in [`plat5dev/templates`](https://github.com/plat5dev/templates) (`plat5 init my-docs --example topaz-documents`):

```yaml
model:
  version: 3

types:
  member: {}

  organization:
    relations:
      admin: member
      viewer: member
    permissions:
      organization_read: viewer | admin
      organization_write: admin
      organization_delete: admin
      organization_bindings_read: admin
      organization_bindings_write: admin
      project_create: admin
      audit_read: viewer | admin

  project:
    relations:
      organization: organization
      admin: member
      editor: member
      viewer: member
    permissions:
      project_read: viewer | editor | admin | organization->admin
      project_write: editor | admin | organization->admin
      project_delete: admin | organization->admin
      project_bindings_read: admin | organization->admin
      project_bindings_write: admin | organization->admin
      audit_read: viewer | editor | admin | organization->admin

  document:
    relations:
      owner: member
      editor: member
      viewer: member
    permissions:
      docs_read: viewer | editor | owner
      docs_write: editor | owner
      docs_delete: owner
```

Run Topaz on your `plat5` Docker network exposing its Directory v3 + OpenID AuthZEN 1.0 HTTP gateway on `:9393` (or add the `authorizer/topaz` plugin with `plat5 init` / `plat5 add`). Wire both `gateway` and `identity` via process environment ([`reference/env.md`](../reference/env.md)):

```bash
AUTHORIZER_URL=http://topaz:9393
AUTHORIZER_TIMEOUT=2s
AUTHORIZER_CACHE_TTL=5s
AUTHORIZER_NEGATIVE_CACHE_TTL=2s
# AUTHORIZER_TOKEN=<api-key>   # optional bearer token when Topaz requires auth
```

## 2. Plat5 config (`plat5.yml` & `services/docs.yml`)

Declare top-level `authorizer:` in `plat5.yml` instead of `roles` / `creator_role` ([authorizer reference](../reference/config/plat5-yml.md#authorizer)):

```yaml
permission_separator: "_"

tenancy:
  kinds:
    organization:
      path: /orgs/{organization}
      list_permission: organization_read
    project:
      parent: organization
      path: /projects/{project}
      list_permission: project_read

authorizer:
  mode: authzen

identity: true
audit: true
```

In `services/docs.yml`, declare route `permissions` as usual, and add a flat `resource: { type, id }` on routes that check a record instead of the node:

```yaml
docs:
  url: http://docs:3000
  scopes:
    project:
      upstream_prefix: /projects/{project.id}
      routes:
        # Collection: checked against resource { type: "project", id: "<project ulid>" }
        - path: /documents
          methods:
            GET:  { permissions: project_read }
            POST: { permissions: project_write }

        # Record-level routes: checked against resource { type: "document", id: "<project ulid>:<doc_id>" }
        - path: /documents/{doc_id}
          methods:
            GET:
              permissions: docs_read
              resource: { type: document, id: "{project.id}:{doc_id}" }
            PATCH:
              permissions: docs_write
              resource: { type: document, id: "{project.id}:{doc_id}" }
            DELETE:
              permissions: docs_delete
              resource: { type: document, id: "{project.id}:{doc_id}" }
```

Using `{project.id}:{doc_id}` (or globally unique ULIDs) as `resource.id` keeps object IDs scoped to their project inside Topaz.

Identity automatically queries Topaz on node lists (`GET /orgs/{org}/projects` using each kind's `list_permission`) and `/access/v1/*` calls. In external `authorizer` mode, creating a root/member/invite/service account creates the `member` without requiring a `role` (passing `role` or `grants` returns **422**), and built-in RBAC endpoints (`/bindings`, `/groups`, `/roles`, `/permissions`) return **404**.

## 3. What your service does

Your `docs` service still does **no perimeter or single-record auth checks** on individual document endpoints — the gateway already enforced Topaz before forwarding. Your service owns domain-deep integration with Topaz:

1. **Bootstraps root and project relations in Topaz:** In external `authorizer` mode, creating a root creates the creator's `member` row but writes no role in Plat5. To avoid async races, **wrap `POST /orgs` and `POST /orgs/{organization}/projects` in your own service** ([wrapping identity routes](../guides/write-a-service.md#wrapping-identity-routes-for-custom-orchestration)): declare those routes in `services/docs.yml` (which takes precedence over `identity: true`), call identity's service API (`POST /roots/organization`, `POST /nodes/{org_id}/children/project`), and read `creator_member_id` from the `POST /roots/organization` JSON response body. Write `(subject: member:<member_id>, relation: admin, object: organization:<org_id>)` (and `(subject: organization:<org_id>, relation: organization, object: project:<project_id>)` for inheritance) to Topaz's directory, forward identity's `X-Plat5-Audit-*` headers back to the gateway, and return **201**—so the creator's next request succeeds immediately.
2. **Writes record relations to Topaz on create/share/unshare** using `X-Plat5-Member-Id` and the document ID:
   - On `POST /projects/{project_id}/documents`: create the document in your DB and write `(subject: member:<X-Plat5-Member-Id>, relation: owner, object: document:<project_id>:<doc_id>)` to Topaz's directory.
   - On `POST /projects/{project_id}/documents/{doc_id}/shares`: write/delete the `viewer`/`editor` relation in Topaz.
3. **Filters collection lists per-record:** on `GET /projects/{project_id}/documents`, the gateway verifies project-level `project_read`, and your handler sends one batched AuthZEN `POST /access/v1/evaluations` (`docs_read`) to Topaz to filter returned documents to those the caller (`X-Plat5-Member-Id`) may read.
4. **Tunes cache TTLs for freshness vs latency:** keep `AUTHORIZER_CACHE_TTL=0s` and `AUTHORIZER_NEGATIVE_CACHE_TTL=0s` (the default) when share/unshare changes must take effect immediately, or set short TTLs (`2s`–`5s`) for high-traffic read paths.
5. **Cleans up tuples on lifecycle events:** when consuming `node.purged` (`kind: project`) or `member.removed` from identity's lifecycle log, delete the corresponding objects/relations in Topaz.

## 4. UI button visibility (`POST /access/routes`)

Frontends don't talk to Topaz either. Pass the concrete document paths to `POST /access/routes`:

```json
POST /access/routes
{
  "checks": [
    { "method": "PATCH",  "path": "/orgs/acme/projects/web/documents/doc-42" },
    { "method": "DELETE", "path": "/orgs/acme/projects/web/documents/doc-42" }
  ]
}
```

The gateway batches all checks into a single AuthZEN `POST /access/v1/evaluations` call and returns `{ "checks": [{ "allowed": true }, { "allowed": false }] }`.

## 5. User-first apps (zero `tenancy:`)

If your product is personal, social, or P2P — where users own individual records and share specific items with friends or groups rather than working inside isolated org/workspace tenants — omit `tenancy:` completely:

```yaml
# plat5.yml
permission_separator: "_"

authorizer:
  mode: authzen

defaults:
  rate_limit: [standard]

rate_limits:
  standard: { requests: 100, window: 1s }

identity: true
audit: true

services:
  - services/api.yml
```

```yaml
# services/api.yml
api:
  url: http://api:3000
  scopes:
    user:
      path_prefix: /api
      upstream_prefix: /api
      routes:
        # Collection routes (no resource → admitted user + optional credential_permissions narrowing)
        - path: /todos
          methods:
            GET:  { credential_permissions: todos_read }
            POST: { credential_permissions: todos_write }

        # Record-level routes (enforced via AuthZEN PDP with subject: user:<user_id>)
        - path: /todos/{todo_id}
          resource: { type: todo, id: "{todo_id}" }
          methods:
            GET:    { permissions: todos_read }
            PATCH:  { permissions: todos_write }
            DELETE: { permissions: todos_delete }
```

With zero `tenancy:` and top-level `authorizer:`:

- **Plat5 owns the edge:** OIDC/JWT & personal API key verification, credential narrowing, record-level AuthZEN enforcement (`subject: { type: "user", id: "<user_id>" }`), uniform **403**s, batched `POST /access/routes` UI checks, rate limits, upstream signing, auto-captured `resource: "todo:<todo_id>"` audit tagging (plus `X-Plat5-Audit-Resource` on creates), and `POST /internal/users/lookup` for batch display-name resolution.
- **Your service & Topaz own the sharing graph:** write/delete tuples (`user`, `group`, `todo`, …) on create/share/unshare, and call Topaz (or `POST /access/v1/evaluation` with `subject.type: "user"` for background workers) for list filtering.

## 6. Single-root workspaces with arbitrary inner hierarchies

You do **not** need a multi-level `tenancy.kinds` tree in Plat5 when your product needs workspace isolation boundaries alongside user-created, arbitrarily nested, or movable hierarchies (such as nested folders, Notion-style pages, or Drive-style share graphs):

```yaml
tenancy:
  kinds:
    workspace:
      path: /workspaces/{workspace}
      list_permission: workspace_read

authorizer:
  mode: authzen
```

With one root kind and an external AuthZEN PDP:

- **Plat5 owns the workspace boundary and edge:** JWT and API key verification, permission narrowing, workspace membership and suspension, per-workspace security policies (IP allowlists, required IdP claims, key restrictions), rate-limit tiers, fail-closed audit, lifecycle events, and batched `POST /access/routes` UI checks.
- **Your service and PDP own the inner graph:** folder trees, reparenting/moves, inheritance, and per-item shares live in your database and Topaz/OpenFGA, enforced at the gateway through route `resource: { type, id }` templates (for example `resource: { type: page, id: "{workspace.id}:{page_id}" }`).
- **Public links and cross-workspace views:** unauthenticated "anyone with the link" endpoints use `scope: public`, and cross-workspace views (such as "shared with me") use `scope: user` (which receives `X-Plat5-User-Id`).

If you instead combine `authorizer` with Plat5-stored `roles` (for example with Cerbos using `roles_property: cerbos.roles`), Plat5 forwards `[]` by default when a member holds zero roles so the PDP can still evaluate attribute-based rules; set `authorizer.require_roles: true` if you want Plat5 to short-circuit zero-role members to deny before calling the PDP ([authorizer wire contract](../reference/config/plat5-yml.md#wire-contract)).
