package config_test

import (
	"encoding/json"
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
	if r := findRoute(t, idSvc, "GET", "/orgs/{organization}/membership"); r == nil || r.Upstream != "/nodes/{organization.id}/members/{member.id}" {
		t.Fatalf("expected Layer A GET /membership -> /members/{member.id}, got %+v", r)
	}
	if r := findRoute(t, idSvc, "GET", "/orgs/{organization}/membership/bindings"); r == nil || r.Upstream != "/nodes/{organization.id}/memberships/{member.id}" {
		t.Fatalf("expected Layer B GET /membership/bindings, got %+v", r)
	}
	if r := findRoute(t, idSvc, "GET", "/orgs/{organization}/projects/{project}/membership/bindings"); r == nil {
		t.Fatal("expected Layer B GET /membership/bindings on child kind")
	}
	if r := findRoute(t, idSvc, "POST", "/orgs/{organization}/members/lookup"); r == nil || r.Permissions == nil || !r.Permissions.AnyMember || r.Audit {
		t.Fatalf("unexpected POST /members/lookup route: %+v", r)
	}
	// JWT-only mutations on /user, /user/keys, /membership, /membership/keys, /security-policy (S-3).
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
		{"GET", "/orgs/{organization}/membership", false},
		{"DELETE", "/orgs/{organization}/membership", true},
		{"GET", "/orgs/{organization}/security-policy", false},
		{"PATCH", "/orgs/{organization}/security-policy", true},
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
	if findRoute(t, idSvc, "POST", "/orgs/{organization}/roles") == nil || findRoute(t, idSvc, "GET", "/orgs/{organization}/permissions") == nil {
		t.Fatal("expected custom role routes in built-in RBAC mode")
	}

	// 2. Authorizer + roles (e.g. Cerbos with require_roles: true): Layer B kept, custom roles omitted, required_features emitted.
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
	if rf, ok := servedCerbos.Gateway["required_features"].([]any); !ok || len(rf) != 1 || rf[0] != config.FeatureAuthorizerRequireRoles {
		t.Fatalf("expected gateway required_features=[%s], got %+v", config.FeatureAuthorizerRequireRoles, servedCerbos.Gateway["required_features"])
	}
	if rf, ok := servedCerbos.Identity["required_features"].([]any); !ok || len(rf) != 1 || rf[0] != config.FeatureAuthorizerRequireRoles {
		t.Fatalf("expected identity required_features=[%s], got %+v", config.FeatureAuthorizerRequireRoles, servedCerbos.Identity["required_features"])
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

func TestSemanticContractEnforcementAndErrorClarity(t *testing.T) {
	// 1. Contract 1 error includes actionable upstream_prefix hint.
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
	if err != nil || len(errs) == 0 || !strings.Contains(errs[0].Message, "{project.id}") || !strings.Contains(errs[0].Message, "upstream_prefix") {
		t.Fatalf("expected missing {project.id} with upstream_prefix hint, got errs=%v err=%v", errs, err)
	}

	// 2. Semantic authz errors are NOT shadowed by JSON Schema false schemas.
	badAuthz := baseRBACFlat()
	delete(badAuthz, "roles")
	delete(badAuthz, "creator_role")
	badAuthz["custom_roles"] = true
	badAuthz["authorizer"] = map[string]any{"mode": "authzen", "require_roles": true, "roles_property": "roles"}
	_, errs, err = config.ParseAndCheck(badAuthz)
	if err != nil || len(errs) < 3 {
		t.Fatalf("expected clear semantic authz errors, got errs=%v err=%v", errs, err)
	}
	joined := config.JoinFieldErrors(errs)
	for _, want := range []string{
		"custom_roles: cannot be set when authorizer is configured",
		"authorizer.require_roles: requires top-level roles",
		"authorizer.roles_property: requires top-level roles",
		"kinds.project.bind_creator: cannot be set when authorizer is configured without roles",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected semantic message %q in %q", want, joined)
		}
	}

	// Explicit empty permissions: [] under authorizer + roles must still be rejected.
	emptyPerms := baseRBACFlat()
	emptyPerms["authorizer"] = map[string]any{"mode": "authzen"}
	for _, r := range emptyPerms["roles"].(map[string]any) {
		r.(map[string]any)["permissions"] = []any{}
	}
	_, errs, err = config.ParseAndCheck(emptyPerms)
	if err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "external authorizer evaluates role permissions") {
		t.Fatalf("expected explicit empty permissions refusal under authorizer, got errs=%v err=%v", errs, err)
	}

	// 3. Broken patternHints key for kinds.*.path now shows human hint.
	badKindPath := baseRBACFlat()
	badKindPath["kinds"].(map[string]any)["organization"].(map[string]any)["path"] = "/ORGS"
	_, errs, err = config.ParseAndCheck(badKindPath)
	if err != nil || len(errs) == 0 || !strings.Contains(errs[0].Message, "canonical path like /orgs/{organization}") {
		t.Fatalf("expected kinds.*.path pattern hint, got errs=%v err=%v", errs, err)
	}

	// 4. Union (oneOf/anyOf) errors collapse noisy leaf dumps cleanly.
	badUnion := baseRBACFlat()
	badUnion["identity"] = 42
	_, errs, err = config.ParseAndCheck(badUnion)
	if err != nil || len(errs) != 1 || !strings.Contains(errs[0].Message, "boolean or a built-in service object") {
		t.Fatalf("expected collapsed single union error for identity=42, got errs=%v err=%v", errs, err)
	}
	badNested := baseRBACFlat()
	badNested["identity"] = map[string]any{"url": "ftp://bad"}
	_, errs, err = config.ParseAndCheck(badNested)
	if err != nil || len(errs) != 1 || errs[0].Path != "identity.url" {
		t.Fatalf("expected single deeper error at identity.url (no boolean noise), got errs=%v err=%v", errs, err)
	}

	// 5. Integer maximum bounds reject huge max_body_bytes and rate limit requests.
	hugeBody := baseRBACFlat()
	hugeBody["defaults"].(map[string]any)["max_body_bytes"] = int64(10_000_000_000)
	if _, errs, err := config.ParseAndCheck(hugeBody); err != nil || len(errs) == 0 {
		t.Fatalf("expected max_body_bytes maximum violation, got errs=%v err=%v", errs, err)
	}
	hugeRL := baseRBACFlat()
	hugeRL["rate_limits"].(map[string]any)["standard"].(map[string]any)["requests"] = int64(2_000_000_000)
	if _, errs, err := config.ParseAndCheck(hugeRL); err != nil || len(errs) == 0 {
		t.Fatalf("expected rate_limits requests maximum violation, got errs=%v err=%v", errs, err)
	}

	// 6. Path & upstream traversal / query / fragment / encoded-slash rejection.
	for _, bad := range []string{"/a?x=1", "/a#frag", "/a/../b", "/a/./b", "/a//b", `/a\b`, "/a/%2fb", "/a/%5cb", "/a/%00"} {
		if _, msg := config.CheckPath(bad); msg == "" {
			t.Fatalf("CheckPath(%q) should fail", bad)
		}
		badUp := baseRBACFlat()
		badUp["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["public"] = map[string]any{
			"routes": []any{
				map[string]any{"path": "/ok", "upstream": bad, "methods": []any{"GET"}},
			},
		}
		if _, errs, err := config.ParseAndCheck(badUp); err != nil || len(errs) == 0 {
			t.Fatalf("upstream %q should be rejected, got errs=%v err=%v", bad, errs, err)
		}
	}
}

func TestMarshalJSONRoundTripAndImmutableSchemaBundle(t *testing.T) {
	// Symmetric MarshalJSON for CustomRoles, BuiltinService, Methods.
	cases := []struct {
		name string
		raw  string
	}{
		{"custom_roles_bool", `true`},
		{"custom_roles_false", `false`},
		{"custom_roles_obj", `{"permissions":{"a:read":{"description":"read a","bindable_at":["organization"]}}}`},
	}
	for _, tc := range cases {
		var cr config.CustomRoles
		if err := json.Unmarshal([]byte(tc.raw), &cr); err != nil {
			t.Fatalf("%s unmarshal: %v", tc.name, err)
		}
		out, err := json.Marshal(cr)
		if err != nil {
			t.Fatalf("%s marshal: %v", tc.name, err)
		}
		var cr2 config.CustomRoles
		if err := json.Unmarshal(out, &cr2); err != nil {
			t.Fatalf("%s roundtrip unmarshal (%s): %v", tc.name, string(out), err)
		}
		if cr2.Enabled != cr.Enabled || len(cr2.Permissions) != len(cr.Permissions) {
			t.Fatalf("%s roundtrip mismatch: got %+v want %+v", tc.name, cr2, cr)
		}
	}

	for _, raw := range []string{`true`, `false`, `{"url":"http://id:3000","exclude":["DELETE /user"]}`} {
		var bs config.BuiltinService
		if err := json.Unmarshal([]byte(raw), &bs); err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(bs)
		if err != nil {
			t.Fatal(err)
		}
		var bs2 config.BuiltinService
		if err := json.Unmarshal(out, &bs2); err != nil {
			t.Fatalf("BuiltinService roundtrip (%s): %v", string(out), err)
		}
		if bs2.Enabled != bs.Enabled || bs2.URL != bs.URL || len(bs2.Exclude) != len(bs.Exclude) {
			t.Fatalf("BuiltinService mismatch: %+v vs %+v", bs2, bs)
		}
	}

	for _, raw := range []string{`["GET","POST"]`, `{"GET":null,"POST":{"audit":false}}`} {
		var m config.Methods
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var m2 config.Methods
		if err := json.Unmarshal(out, &m2); err != nil {
			t.Fatalf("Methods roundtrip (%s): %v", string(out), err)
		}
		if len(m2.List) != len(m.List) || len(m2.Map) != len(m.Map) {
			t.Fatalf("Methods mismatch: %+v vs %+v", m2, m)
		}
	}

	// SchemaBundle must return an immutable fresh copy per call.
	b1, err := config.SchemaBundle()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b1["plat5-file.json"]; !ok {
		t.Fatal("expected plat5-file.json in SchemaBundle")
	}
	b1["mutated"] = true
	delete(b1, "config.json")

	b2, err := config.SchemaBundle()
	if err != nil {
		t.Fatal(err)
	}
	if _, mutated := b2["mutated"]; mutated {
		t.Fatal("SchemaBundle leaked caller mutation")
	}
	if _, ok := b2["config.json"]; !ok {
		t.Fatal("SchemaBundle lost config.json after caller delete")
	}

	// ValidateFileSchema accepts services as a list of YAML files.
	diskCfg := baseRBACFlat()
	diskCfg["services"] = []any{"services/api.yml"}
	norm, _, err := config.NormalizeJSON(diskCfg)
	if err != nil {
		t.Fatal(err)
	}
	if errs, err := config.ValidateFileSchema(norm); err != nil || len(errs) > 0 {
		t.Fatalf("expected plat5-file.json to accept services list, got errs=%v err=%v", errs, err)
	}
}

func TestServicesFeedMergeAndParse(t *testing.T) {
	// Two gateway routes pointing to the same (method, upstream) must merge permissions.
	flat := baseRBACFlat()
	flat["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["project"] = map[string]any{
		"upstream_prefix": "/projects/{project.id}",
		"routes": []any{
			map[string]any{
				"path":     "/alias-a",
				"upstream": "/projects/{project.id}/shared",
				"methods":  map[string]any{"GET": map[string]any{"permissions": "project:read"}},
			},
			map[string]any{
				"path":     "/alias-b",
				"upstream": "/projects/{project.id}/shared",
				"methods":  map[string]any{"GET": map[string]any{"permissions": "project:export"}},
			},
			map[string]any{
				"path":     "/alias-c",
				"upstream": "/projects/{project.id}/any",
				"methods":  map[string]any{"GET": map[string]any{"permissions": "project:read"}},
			},
			map[string]any{
				"path":     "/alias-d",
				"upstream": "/projects/{project.id}/any",
				"methods":  map[string]any{"GET": map[string]any{"permissions": "any_member"}},
			},
		},
	}
	checked, errs, err := config.ParseAndCheck(flat)
	if err != nil || len(errs) > 0 {
		t.Fatalf("unexpected errs=%v err=%v", errs, err)
	}
	served, err := config.ServedOf(checked)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(config.FeedBody(7, served.Services))
	if err != nil {
		t.Fatal(err)
	}
	feed, err := config.ParseServicesFeed(raw)
	if err != nil {
		t.Fatalf("ParseServicesFeed: %v", err)
	}
	if feed.Revision != 7 {
		t.Fatalf("revision = %d, want 7", feed.Revision)
	}
	api := feed.Services["api"]
	byUp := map[string]config.ServiceCatalogRoute{}
	for _, r := range api.Routes {
		byUp[r.Upstream] = r
	}
	shared := byUp["/projects/{project.id}/shared"]
	if shared.Permissions == nil || shared.Permissions.String() != "project:export, project:read" {
		t.Fatalf("expected merged permissions union, got %+v", shared.Permissions)
	}
	anyRoute := byUp["/projects/{project.id}/any"]
	if anyRoute.Permissions == nil || !anyRoute.Permissions.AnyMember {
		t.Fatalf("expected any_member when colliding with specific perm, got %+v", anyRoute.Permissions)
	}

	// ParseServicesFeed rejects unknown fields and bad timeouts.
	if _, err := config.ParseServicesFeed([]byte(`{"revision":1,"unknown":true,"services":{}}`)); err == nil {
		t.Fatal("expected unknown field error")
	}
	if missing := config.CheckRequiredFeatures([]string{"future_v99", config.FeatureAuthorizerRequireRoles}, []string{config.FeatureAuthorizerRequireRoles}); len(missing) != 1 || missing[0] != "future_v99" {
		t.Fatalf("unexpected missing features: %v", missing)
	}
}

func TestExactKeyFirstClaims(t *testing.T) {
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
}
