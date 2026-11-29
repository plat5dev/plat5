# Playbook: Public endpoints, scoped invites, and subdomain routing

How to build products with unauthenticated public endpoints (public status pages, docs, webhooks), external single-project collaborators, and tenant subdomains (`acme.api.example.com`) — all through the same Plat5 gateway.

## 1. Config (`plat5.yml` & `services/portal.yml`)

Enable `host` on the root kind in `plat5.yml`:

```yaml
kinds:
  organization:
    path: /orgs/{organization}
    list_permission: organization:read
    host: "{organization}.api.example.com"
  project:
    parent: organization
    path: /projects/{project}
    list_permission: project:read
    bind_creator: false

roles:
  admin:
    permissions: ["*"]
    bindable_at: [organization, project]
  member:
    permissions: [organization:read]
    bindable_at: [organization]
  editor:
    permissions: [project:read, project:write]
    bindable_at: [organization, project]
creator_role: admin
```

Put unauthenticated endpoints under `scopes.public`, and authenticated tenant endpoints under the kind scope in `services/portal.yml`:

```yaml
portal:
  url: http://portal:3000
  scopes:
    public:
      routes:
        - path: /public/roadmaps/{slug}
          methods: [GET]
    project:
      upstream_prefix: /projects/{project.id}
      routes:
        - path: /roadmap
          methods:
            GET:  { permissions: project:read }
            POST: { permissions: project:write }
```

Kind-scoped routes always require an authenticated member of the tree (`X-Plat5-Member-Id` is always present). Truly unauthenticated endpoints use `scope: public`, where the gateway skips auth/admit and your service decides which published records to expose.

## 2. Subdomain routing at your TLS edge

With `host: "{organization}.api.example.com"` on the root kind:
- Clients can call either `GET https://acme.api.example.com/projects/roadmap/roadmap` **or** `GET https://api.example.com/orgs/acme/projects/roadmap/roadmap`.
- Both resolve `acme` to its ULID and enforce cross-tenant isolation: sending `Host: acme.api.example.com` with `/orgs/other-org/...` is rejected so a subdomain can never address another tenant's path.
- Point a wildcard TLS cert (`*.api.example.com`) at your edge proxy (Caddy, nginx, Cloudflare) and preserve the `Host` header when forwarding to the gateway.
- For fully custom white-label domains (`roadmap.acme.com`), map `Host: roadmap.acme.com` → `Host: acme.api.example.com` (or prefix `/orgs/acme`) at your edge proxy.

## 3. Adding single-project external collaborators

When an org wants to invite an outside contractor to **only one project**, create a root invite with `grants` and omit the root `role`:

```bash
POST /orgs/acme/invites
{
  "grants": [{ "node_id": "<roadmap_project_id>", "role": "editor" }],
  "expires_in": "7d"
}
```

The invitee redeems the token via `POST /user/invites/redeem` and gets a `member_id` in `acme` (visible on `GET /orgs/acme/members`) with the `editor` binding on `roadmap` and no root-level permissions — able to reach only `/projects/roadmap` (and see it in `GET /orgs/acme/projects`) and nothing else in `acme`.
