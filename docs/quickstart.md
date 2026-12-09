# Quickstart

Run Plat5 with a starter API and both consoles on your laptop, create a project, and call the API inside it. Then inspect the audit log, the distributed trace, and the operator console for the same request.

**You need** Docker. Nothing else: the starter runs in Docker too.

1. **Install the CLI.**

   ```bash
   brew install plat5dev/tap/plat5
   # or
   curl -fsSL https://plat5.com/install.sh | sh
   ```

   macOS and Linux. On Windows, run it in WSL2.

2. **Create your app.** Start from the `tasks-saas` example to run the starter API and both consoles right away:

   ```bash
   plat5 init my-app --example tasks-saas -y
   ```

   For other setups, run `plat5 init my-app` for the interactive wizard, `plat5 init my-app -y` for bare Plat5 with the default `organization → project` `plat5.yml`, or pass `--example topaz-documents` or `--example enterprise-sso`. Keep the default modules (`auth`, `observability`, `operator`).

3. **Start it.** The first start downloads the images, which takes a few minutes.

   ```bash
   cd my-app
   plat5 start
   ```

   It applies `plat5.yml`, creates a dev user (`dev@example.com`) who owns an organization called Dev (`/orgs/dev`), and prints the local endpoints:

   ```text
   my-app is running.

     Customer console  http://localhost:3001  dev@example.com / password
     Operator console  http://localhost:5412  operator@example.com / password

   Plat5
     Gateway           http://localhost:5400
     Auth              http://localhost:5401  sign-up codes: plat5 logs auth | grep code
     Control plane     http://localhost:5402  admin token dev-admin-token
     Operator gateway  http://localhost:5410  config: operator.yml
     Operator IdP      http://localhost:5411
     Grafana           http://localhost:5403  Plat5 folder: Service Health, Auth, Debug

   Dev person  dev@example.com
     Personal key      plat5-uk-1-…           acts as them in every tree

   Open http://localhost:3001 and sign in as dev@example.com / password.
   ```

   *(A "tree" in Plat5 is one root node and everything under it.)* Run `plat5 status` anytime to print this summary again.

4. **Create a project.** Use the personal key from the summary. The starter's `plat5.yml` declares `project` as a kind, so Plat5 serves the route:

   ```bash
   KEY=plat5-uk-1-…  # the personal key
   curl -s -X POST http://localhost:5400/orgs/dev/projects \
     -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
     -d '{"display_name":"Web"}'
   ```

   Its slug is `web`, derived from `display_name`. You reach it through your organization role—the starter doesn't assign a separate project role to the creator.

5. **Call your API inside it.** Send requests to `/orgs/dev/projects/web/tasks`. Plat5 resolves the project, checks your role, and forwards `/projects/<project_id>/tasks` with your member id in `X-Plat5-Member-Id`:

   ```bash
   curl -s -X POST http://localhost:5400/orgs/dev/projects/web/tasks \
     -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
     -d '{"title":"Launch"}'

   curl -s http://localhost:5400/orgs/dev/projects/web/tasks -H "Authorization: Bearer $KEY"
   ```

6. **Read the audit log.** Both the project and the task you created are already recorded—your API wrote no audit code.

   ```bash
   curl -s http://localhost:5400/orgs/dev/audit-events -H "Authorization: Bearer $KEY"
   ```

7. **Look around.**

   - **Customer console** at `http://localhost:3001`. Sign in as `dev@example.com` / `password` to see the Dev organization and your project, invite members, assign roles at the org or project level, and mint keys.
   - **Grafana** at `http://localhost:5403`. Inspect the trace from the gateway into your API alongside container logs.
   - **Admin console** at `http://localhost:5412`. Sign in as `operator@example.com` / `password` to reach every organization and project from the operator side, with its own audit log.

## What just happened

- Your API never saw a credential or validated a JWT. Plat5 checked the key, resolved `/orgs/dev/projects/web` to node ULIDs, verified your role, applied rate limits, recorded the audit event, and forwarded `/projects/<project_id>/tasks` with `X-Plat5-Member-Id`. Your API scoped its SQL query to `project_id` and returned the tasks.
- One credential reaches every organization its user belongs to. The path selects the node, and the gateway checks access there. A caller without a role on the project or its parent organization gets a **403** that does not reveal whether the node exists.
- `plat5.yml` declares your kinds, roles, and built-in `identity: true` / `audit: true` routes; `services/api.yml` declares your API's routes and required permissions. Edit either, run `plat5 plan` to review the diff, and `plat5 apply` to roll it out live.

## Next

- `plat5 stop` stops everything and keeps your data.
- To run the API locally with a debugger: `plat5 start -x app`, then follow the starter's README.
- [Write a service](./guides/write-a-service.md) to add your own routes.
- [The model](./concepts/model.md) covers declared kinds and trees; [access](./concepts/access.md) covers how requests are decided.
- Read the playbooks for [Enterprise B2B SaaS](./playbooks/enterprise-b2b.md), [Record-level auth with Topaz](./playbooks/record-level-auth-topaz.md), and [Public portals & subdomains](./playbooks/public-and-subdomain-saas.md).
