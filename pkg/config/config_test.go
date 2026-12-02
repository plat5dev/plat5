package config_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plat5dev/plat5/pkg/config"
)

func baseRBACFlat() map[string]any {
	return map[string]any{
		"kinds": map[string]any{
			"organization": map[string]any{
				"path":            "/orgs/{organization}",
				"list_permission": "organization:read",
			},
			"project": map[string]any{
				"parent":          "organization",
				"path":            "/projects/{project}",
				"list_permission": "project:read",
				"bind_creator":    false,
			},
		},
		"roles": map[string]any{
			"admin": map[string]any{
				"bindable_at": []any{"organization", "project"},
				"permissions": []any{"*"},
			},
			"member": map[string]any{
				"bindable_at": []any{"organization"},
				"permissions": []any{"organization:read"},
			},
		},
		"creator_role": "admin",
		"rate_limits": map[string]any{
			"standard": map[string]any{
				"requests": 60,
				"window":   "60s",
			},
		},
		"defaults": map[string]any{
			"rate_limit": "standard",
		},
		"identity": true,
		"audit":    true,
		"services": map[string]any{
			"api": map[string]any{
				"url": "http://api:3000",
				"scopes": map[string]any{
					"project": map[string]any{
						"upstream_prefix": "/projects/{project.id}",
						"routes": []any{
							map[string]any{
								"path": "/tasks",
								"methods": map[string]any{
									"GET":  map[string]any{"permissions": "project:read"},
									"POST": map[string]any{"permissions": "project:write"},
								},
							},
						},
					},
					"public": map[string]any{
						"routes": []any{
							map[string]any{
								"path":    "/health",
								"methods": []any{"GET"},
							},
						},
					},
				},
			},
		},
	}
}

func findRoute(t *testing.T, svc config.ExpandedService, method, path string) *config.ExpandedRoute {
	t.Helper()
	for i := range svc.Routes {
		if svc.Routes[i].Method == method && svc.Routes[i].Path == path {
			return &svc.Routes[i]
		}
	}
	return nil
}

func TestBuiltinExpansionAndAuthzModes(t *testing.T) {
	// 1. Built-in RBAC mode: Layer A + B + custom roles + require_jwt + /members/lookup.
	checked, errs, err := config.ParseAndCheck(baseRBACFlat())
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid RBAC config, got errs=%v err=%v", errs, err)
	}
	idSvc, ok := checked.Services["identity"]
	if !ok {
		t.Fatal("expected expanded identity service")
	}
	if !idSvc.Builtin || idSvc.URL != config.DefaultIdentityURL {
		t.Fatalf("unexpected identity service metadata: %+v", idSvc)
	}
	// Layer A membership always points to /members/{member.id}.
	if r := findRoute(t, idSvc, "GET", "/orgs/{organization}/membership"); r == nil || r.Upstream != "/nodes/{organization.id}/members/{member.id}" {
		t.Fatalf("expected Layer A GET /membership -> /members/{member.id}, got %+v", r)
	}
	// Layer B self-bindings view on root & child.
	if r := findRoute(t, idSvc, "GET", "/orgs/{organization}/membership/bindings"); r == nil || r.Upstream != "/nodes/{organization.id}/memberships/{member.id}" {
		t.Fatalf("expected Layer B GET /membership/bindings, got %+v", r)
	}
	if r := findRoute(t, idSvc, "GET", "/orgs/{organization}/projects/{project}/membership/bindings"); r == nil {
		t.Fatal("expected Layer B GET /membership/bindings on child kind")
	}
	// Batch member lookup is any_member and audit: false.
	if r := findRoute(t, idSvc, "POST", "/orgs/{organization}/members/lookup"); r == nil || r.Permissions == nil || !r.Permissions.AnyMember || r.Audit {
		t.Fatalf("unexpected POST /members/lookup route: %+v", r)
	}
	// JWT-only mutations on /user, /user/keys, /membership/keys.
	for _, tc := range []struct {
		method, path string
		wantJWT      bool
	}{
		{"GET", "/user", false},
		{"DELETE", "/user", true},
		{"GET", "/user/keys", false},
		{"POST", "/user/keys", true},
		{"PATCH", "/user/keys/{key_id}", true},
		{"DELETE", "/user/keys/{key_id}", true},
		{"GET", "/orgs/{organization}/membership/keys", true},
		{"POST", "/orgs/{organization}/membership/keys", true},
		{"PATCH", "/orgs/{organization}/membership/keys/{key_id}", true},
		{"DELETE", "/orgs/{organization}/membership/keys/{key_id}", true},
	} {
		r := findRoute(t, idSvc, tc.method, tc.path)
		if r == nil {
			t.Fatalf("missing route %s %s", tc.method, tc.path)
		}
		if r.RequireJWT != tc.wantJWT {
			t.Fatalf("%s %s: require_jwt = %v, want %v", tc.method, tc.path, r.RequireJWT, tc.wantJWT)
		}
	}
	// Custom roles POST /roles and GET /permissions present in built-in RBAC.
	if findRoute(t, idSvc, "POST", "/orgs/{organization}/roles") == nil || findRoute(t, idSvc, "GET", "/orgs/{organization}/permissions") == nil {
		t.Fatal("expected custom role routes in built-in RBAC mode")
	}

	// 2. Authorizer + roles (e.g. Cerbos with require_roles: true): Layer B kept, custom roles omitted.
	cerbos := baseRBACFlat()
	cerbos["authorizer"] = map[string]any{
		"mode":           "authzen",
		"roles_property": "cerbos.roles",
		"require_roles":  true,
	}
	for _, r := range cerbos["roles"].(map[string]any) {
		delete(r.(map[string]any), "permissions")
	}
	cChecked, errs, err := config.ParseAndCheck(cerbos)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid authorizer+roles config, got errs=%v err=%v", errs, err)
	}
	cID := cChecked.Services["identity"]
	if findRoute(t, cID, "GET", "/orgs/{organization}/bindings") == nil {
		t.Fatal("expected /bindings in authorizer+roles mode")
	}
	if findRoute(t, cID, "GET", "/orgs/{organization}/roles") == nil {
		t.Fatal("expected read-only GET /roles in authorizer+roles mode")
	}
	if findRoute(t, cID, "POST", "/orgs/{organization}/roles") != nil || findRoute(t, cID, "GET", "/orgs/{organization}/permissions") != nil {
		t.Fatal("custom-role mutation and /permissions routes must be omitted when authorizer is configured")
	}
	servedCerbos, err := config.ServedOf(cChecked)
	if err != nil {
		t.Fatal(err)
	}
	authzObj := servedCerbos.Gateway["authorizer"].(map[string]any)
	if authzObj["require_roles"] != true || authzObj["roles_property"] != "cerbos.roles" {
		t.Fatalf("unexpected served authorizer: %+v", authzObj)
	}

	// 3. Authorizer-only (e.g. Topaz with permission_separator: "_"): Layer A stays live, Layer B omitted.
	topaz := baseRBACFlat()
	delete(topaz, "roles")
	delete(topaz, "creator_role")
	topaz["permission_separator"] = "_"
	topaz["kinds"].(map[string]any)["organization"].(map[string]any)["list_permission"] = "organization_read"
	proj := topaz["kinds"].(map[string]any)["project"].(map[string]any)
	proj["list_permission"] = "project_read"
	delete(proj, "bind_creator")
	topaz["authorizer"] = map[string]any{"mode": "authzen"}
	tChecked, errs, err := config.ParseAndCheck(topaz)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid authorizer-only config, got errs=%v err=%v", errs, err)
	}
	tID := tChecked.Services["identity"]
	if findRoute(t, tID, "GET", "/orgs/{organization}/membership") == nil {
		t.Fatal("Layer A GET /membership must remain live in authorizer-only mode")
	}
	if findRoute(t, tID, "GET", "/orgs/{organization}/membership/bindings") != nil || findRoute(t, tID, "GET", "/orgs/{organization}/bindings") != nil || findRoute(t, tID, "GET", "/orgs/{organization}/groups") != nil {
		t.Fatal("Layer B routes must be omitted in authorizer-only mode")
	}
	if r := findRoute(t, tID, "GET", "/orgs/{organization}"); r == nil || len(r.Permissions.Permissions) != 1 || r.Permissions.Permissions[0] != "organization_read" {
		t.Fatalf("expected underscore permission_separator, got %+v", r)
	}
	if r := findRoute(t, tChecked.Services["audit"], "GET", "/orgs/{organization}/audit-events"); r == nil || r.Permissions.Permissions[0] != "audit_read" {
		t.Fatalf("expected audit_read with underscore separator, got %+v", r)
	}
}

func TestWrapPrecedenceExcludeAndOverrides(t *testing.T) {
	flat := baseRBACFlat()
	// User api service wraps POST /orgs and POST /orgs/{organization}/projects.
	apiScopes := flat["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)
	apiScopes["user"] = map[string]any{
		"routes": []any{
			map[string]any{"path": "/orgs", "upstream": "/orgs", "methods": []any{"POST"}},
		},
	}
	apiScopes["organization"] = map[string]any{
		"upstream_prefix": "/orgs/{organization.id}",
		"routes": []any{
			map[string]any{
				"path":    "/projects",
				"methods": map[string]any{"POST": map[string]any{"permissions": "project:create"}},
			},
		},
	}
	flat["identity"] = map[string]any{
		"exclude": []any{"DELETE /user"},
		"overrides": map[string]any{
			"GET /orgs/{organization}/members": map[string]any{
				"rate_limit": false,
			},
		},
	}

	checked, errs, err := config.ParseAndCheck(flat)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected wrap precedence + exclude + override to succeed, got errs=%v err=%v", errs, err)
	}
	if findRoute(t, checked.Services["identity"], "POST", "/orgs") != nil {
		t.Fatal("identity POST /orgs should yield to user api service")
	}
	if findRoute(t, checked.Services["identity"], "POST", "/orgs/{organization}/projects") != nil {
		t.Fatal("identity POST /orgs/{organization}/projects should yield to user api service")
	}
	if findRoute(t, checked.Services["identity"], "DELETE", "/user") != nil {
		t.Fatal("excluded DELETE /user should be absent")
	}
	if r := findRoute(t, checked.Services["identity"], "GET", "/orgs/{organization}/members"); r == nil || len(r.RateLimit) != 0 {
		t.Fatalf("expected rate_limit override to empty slice, got %+v", r)
	}

	// Typo in exclude or overriding a wrapped route must fail cleanly.
	flat["identity"] = map[string]any{
		"exclude": []any{"POST /does-not-exist"},
		"overrides": map[string]any{
			"POST /orgs": map[string]any{"audit": false},
		},
	}
	_, errs, err = config.ParseAndCheck(flat)
	if err != nil || len(errs) < 2 {
		t.Fatalf("expected 2 errors for bogus exclude and wrapped override, got errs=%v err=%v", errs, err)
	}
}

func TestSemanticContractEnforcement(t *testing.T) {
	// 1. Node-scoped route missing {<scope>.id} in upstream fails.
	missingID := baseRBACFlat()
	missingID["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["project"] = map[string]any{
		"routes": []any{
			map[string]any{
				"path":    "/tasks",
				"methods": map[string]any{"GET": map[string]any{"permissions": "project:read"}},
			},
		},
	}
	_, errs, err := config.ParseAndCheck(missingID)
	if err != nil || len(errs) == 0 || !strings.Contains(errs[0].Message, "{project.id}") {
		t.Fatalf("expected missing {project.id} error, got errs=%v err=%v", errs, err)
	}

	// 2. Service name regex forbids underscores/uppercase (unified ^[a-z][a-z0-9-]{0,63}$).
	badSvc := baseRBACFlat()
	badSvc["services"].(map[string]any)["Bad_Service"] = badSvc["services"].(map[string]any)["api"]
	delete(badSvc["services"].(map[string]any), "api")
	_, errs, err = config.ParseAndCheck(badSvc)
	if err != nil || len(errs) == 0 {
		t.Fatalf("expected invalid service name error, got errs=%v err=%v", errs, err)
	}

	// 3. require_jwt forbidden in public scope, allowed in user & kind scopes.
	pubJWT := baseRBACFlat()
	pubJWT["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["public"] = map[string]any{
		"routes": []any{
			map[string]any{"path": "/health", "require_jwt": true, "methods": []any{"GET"}},
		},
	}
	_, errs, err = config.ParseAndCheck(pubJWT)
	if err != nil || len(errs) == 0 || !strings.Contains(errs[0].Message, "require_jwt") {
		t.Fatalf("expected require_jwt error in public scope, got errs=%v err=%v", errs, err)
	}

	// 4. authorizer.require_roles forbidden without top-level roles.
	badAuthz := baseRBACFlat()
	delete(badAuthz, "roles")
	delete(badAuthz, "creator_role")
	delete(badAuthz["kinds"].(map[string]any)["project"].(map[string]any), "bind_creator")
	badAuthz["authorizer"] = map[string]any{"mode": "authzen", "require_roles": true}
	_, errs, err = config.ParseAndCheck(badAuthz)
	if err != nil || len(errs) == 0 {
		t.Fatalf("expected require_roles without roles to fail, got errs=%v err=%v", errs, err)
	}

	// 5. Conflict between top-level identity: true and services.identity.
	conflict := baseRBACFlat()
	conflict["services"].(map[string]any)["identity"] = conflict["services"].(map[string]any)["api"]
	_, errs, err = config.ParseAndCheck(conflict)
	if err != nil || len(errs) == 0 || !strings.Contains(errs[0].Message, "both top-level identity") {
		t.Fatalf("expected identity conflict error, got errs=%v err=%v", errs, err)
	}
}

func TestServedServicesFeedAndPlan(t *testing.T) {
	checked, errs, err := config.ParseAndCheck(baseRBACFlat())
	if err != nil || len(errs) > 0 {
		t.Fatalf("unexpected errs=%v err=%v", errs, err)
	}
	served, err := config.ServedOf(checked)
	if err != nil {
		t.Fatal(err)
	}
	svcs := served.Services["services"].(map[string]any)
	apiEntry := svcs["api"].(map[string]any)
	if apiEntry["builtin"] != nil {
		t.Fatalf("user service should not set builtin: %+v", apiEntry)
	}
	if svcs["identity"].(map[string]any)["builtin"] != true {
		t.Fatalf("identity service should set builtin: true")
	}
	foundTask := false
	for _, raw := range apiEntry["routes"].([]any) {
		r := raw.(map[string]any)
		if r["method"] == "GET" && r["upstream"] == "/projects/{project.id}/tasks" {
			foundTask = true
			if r["node_param"] != "project.id" || r["scope"] != "project" {
				t.Fatalf("unexpected catalog route: %+v", r)
			}
		}
	}
	if !foundTask {
		t.Fatal("expected GET /projects/{project.id}/tasks in /internal/services feed")
	}

	// Plan against empty revision shows additions; re-planning same served is empty.
	plan1, refused := config.MakePlan(context.Background(), 0, nil, served, config.NoCounts{}, "req-1")
	if refused != nil || plan1.IsEmpty() {
		t.Fatalf("expected non-empty initial plan, got plan=%+v refused=%v", plan1, refused)
	}
	plan2, refused := config.MakePlan(context.Background(), 1, served, served, config.NoCounts{}, "req-2")
	if refused != nil || !plan2.IsEmpty() {
		t.Fatalf("expected empty no-op plan, got plan=%+v refused=%v", plan2, refused)
	}

	// Removing a kind with live nodes blocks ApplyPlan.
	withoutProj := baseRBACFlat()
	delete(withoutProj["kinds"].(map[string]any), "project")
	withoutProj["roles"].(map[string]any)["admin"].(map[string]any)["bindable_at"] = []any{"organization"}
	delete(withoutProj["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any), "project")
	c2, errs, err := config.ParseAndCheck(withoutProj)
	if err != nil || len(errs) > 0 {
		t.Fatalf("unexpected errs=%v err=%v", errs, err)
	}
	s2, err := config.ServedOf(c2)
	if err != nil {
		t.Fatal(err)
	}
	fakeCounts := countsFunc(func(context.Context, config.CountsRequest, string) (config.CountsResponse, error) {
		return config.CountsResponse{
			Kinds: map[string]config.KindCount{"project": {Nodes: 2, Sample: []string{"01A", "01B"}}},
		}, nil
	})
	_, refused = config.ApplyPlan(context.Background(), 1, served, s2, &config.Expect{Revision: 1}, fakeCounts, "req-3")
	if refused == nil || refused.Kind != config.RefusedInvalid || len(refused.Fields) != 1 || refused.Fields[0].Path != "kinds.project" {
		t.Fatalf("expected blocked kind refusal, got %+v", refused)
	}
}

type countsFunc func(context.Context, config.CountsRequest, string) (config.CountsResponse, error)

func (f countsFunc) PlanCounts(ctx context.Context, req config.CountsRequest, reqID string) (config.CountsResponse, error) {
	return f(ctx, req, reqID)
}

func TestExactKeyFirstClaimsAndMultiIssuerAuthConfigs(t *testing.T) {
	claims := map[string]any{
		"https://app.example/roles": []any{"platform-admin"},
		"cognito:groups":            []any{"ops"},
		"org":                       map[string]any{"sso": "okta"},
		"a.b":                       "flat-wins",
		"a":                         map[string]any{"b": "nested-loses"},
	}
	if v, ok := config.ClaimAt(claims, "https://app.example/roles"); !ok || !config.ClaimValueMatches("https://app.example/roles", v, []string{"platform-*"}) {
		t.Fatalf("URI claim lookup failed: %v %v", v, ok)
	}
	if v, ok := config.ClaimAt(claims, "cognito:groups"); !ok || !config.ClaimValueMatches("cognito:groups", v, []string{"ops"}) {
		t.Fatalf("Cognito claim lookup failed: %v %v", v, ok)
	}
	if v, ok := config.ClaimAt(claims, "org.sso"); !ok || v != "okta" {
		t.Fatalf("nested claim lookup failed: %v %v", v, ok)
	}
	if v, ok := config.ClaimAt(claims, "a.b"); !ok || v != "flat-wins" {
		t.Fatalf("exact top-level key must win over dot traversal, got %v %v", v, ok)
	}

	// Valid multi-issuer IDP config with Auth0 URI claim mapping and email opt-out.
	idpYAML := `
issuers:
  - name: auth0
    issuer: https://acme.us.auth0.com/
    audiences: [https://api.acme.example]
    email_claim: https://acme.example/email
    trust_email_claim: true
    policy_claims:
      roles: https://acme.example/roles
  - name: legacy
    issuer: https://legacy.acme.example
    audiences: [plat5]
    email_claim: ""
`
	idpCfg, errs, err := config.ParseIDPConfig([]byte(idpYAML))
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid IDP config, got errs=%v err=%v", errs, err)
	}
	if idpCfg.Issuers[0].ResolvePolicyClaimKey("roles") != "https://acme.example/roles" || idpCfg.Issuers[0].ResolvePolicyClaimKey("amr") != "amr" {
		t.Fatalf("unexpected policy claim resolution: %+v", idpCfg.Issuers[0])
	}
	if idpCfg.Issuers[1].EffectiveEmailClaim() != "" {
		t.Fatalf("explicit empty email_claim must stay empty, got %q", idpCfg.Issuers[1].EffectiveEmailClaim())
	}

	// Wildcard audience must be rejected in IDP_CONFIG_FILE and AUTH_CONFIG_FILE.
	badIDP := `
issuers:
  - name: bad
    issuer: https://idp.example
    audiences: ["*"]
`
	if _, errs, err := config.ParseIDPConfig([]byte(badIDP)); err != nil || len(errs) == 0 {
		t.Fatalf("expected wildcard audience refusal, got errs=%v err=%v", errs, err)
	}

	cpAuthYAML := `
issuers:
  - name: auth0
    issuer: https://acme.us.auth0.com/
    audiences: [plat5-control-plane]
    rules:
      - access: apply
        claims:
          https://app.example/roles: ["platform-*"]
`
	cpCfg, errs, err := config.ParseControlPlaneAuth([]byte(cpAuthYAML))
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid control-plane auth config with URI claim key, got errs=%v err=%v", errs, err)
	}
	if !cpCfg.Issuers[0].Rules[0].Matches(claims) {
		t.Fatal("expected control-plane auth rule to match Auth0 URI claim")
	}
}

func TestLoadManyOverlaysAndSourceAttribution(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("plat5.yml", `
kinds:
  organization:
    path: /orgs/{organization}
    list_permission: organization:read
roles:
  admin:
    bindable_at: [organization]
    permissions: ["*"]
creator_role: admin
identity: true
services:
  - services/api.yml
`)
	mustWrite("services/api.yml", `
api:
  url: http://api:3000
  scopes:
    organization:
      upstream_prefix: /orgs/{organization.id}
      routes:
        - path: /items
          methods:
            GET: { permissions: organization:read }
`)
	mustWrite("plat5.prod.yml", `
services:
  api:
    url: https://api.prod.internal
`)

	lc, err := config.LoadMany(filepath.Join(dir, "plat5.yml"), filepath.Join(dir, "plat5.prod.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, msgs, err := lc.Validate(); err != nil || len(msgs) > 0 {
		t.Fatalf("expected valid overlaid config, got msgs=%v err=%v", msgs, err)
	}
	if got := lc.FileOf("services.api.url"); got != "plat5.prod.yml" {
		t.Fatalf("expected overlay attribution plat5.prod.yml, got %q", got)
	}
	if got := lc.FileOf("services.api.scopes.organization.routes[0].path"); got != "services/api.yml" {
		t.Fatalf("expected service file attribution services/api.yml, got %q", got)
	}
}
