package config_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/plat5/pkg/config"
)

func baseRBACFlat() map[string]any {
	return map[string]any{
		"tenancy": map[string]any{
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
		},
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
	if !idSvc.Builtin || idSvc.URL != config.DefaultIdentityURL || idSvc.MaxBodyBytes != config.DefaultBuiltinMaxBodyBytes {
		t.Fatalf("unexpected identity service metadata: %+v", idSvc)
	}
	if auditSvc := checked.Services["audit"]; !auditSvc.Builtin || auditSvc.MaxBodyBytes != config.DefaultBuiltinMaxBodyBytes {
		t.Fatalf("unexpected audit service metadata: %+v", auditSvc)
	}
	if apiSvc := checked.Services["api"]; apiSvc.MaxBodyBytes != config.DefaultMaxBodyBytes {
		t.Fatalf("expected user service to keep defaults.max_body_bytes, got %+v", apiSvc)
	}
	explicitBody := baseRBACFlat()
	explicitBody["identity"] = map[string]any{"max_body_bytes": 131072}
	explicitChecked, errs, err := config.ParseAndCheck(explicitBody)
	if err != nil || len(errs) > 0 || explicitChecked.Services["identity"].MaxBodyBytes != 131072 {
		t.Fatalf("explicit identity max_body_bytes override failed: errs=%v err=%v got=%+v", errs, err, explicitChecked)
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
		{"GET", "/user/keys", true},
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
	if r := findRoute(t, idSvc, "GET", "/user/memberships"); r == nil || r.Upstream != "/users/{user.id}/memberships" || r.RequireJWT {
		t.Fatalf("expected GET /user/memberships -> /users/{user.id}/memberships, got %+v", r)
	}
	// Disabled custom_roles must omit custom-role mutation and /permissions routes.
	for _, tc := range []struct{ method, path string }{
		{"POST", "/orgs/{organization}/roles"},
		{"PATCH", "/orgs/{organization}/roles/{role_id}"},
		{"DELETE", "/orgs/{organization}/roles/{role_id}"},
		{"GET", "/orgs/{organization}/permissions"},
	} {
		if findRoute(t, idSvc, tc.method, tc.path) != nil {
			t.Fatalf("%s %s must be omitted when custom_roles is disabled", tc.method, tc.path)
		}
	}
	if findRoute(t, idSvc, "GET", "/orgs/{organization}/roles") == nil || findRoute(t, idSvc, "GET", "/orgs/{organization}/roles/{role_id}") == nil {
		t.Fatal("expected read-only GET /roles routes when custom_roles is disabled")
	}
	if r := findRoute(t, idSvc, "GET", "/orgs/{organization}/projects"); r == nil || r.Permissions == nil || !r.Permissions.AnyMember || len(r.CredentialPermissions) != 1 || r.CredentialPermissions[0] != "project:read" {
		t.Fatalf("expected child list GET /orgs/{organization}/projects with any_member + credential_permissions=[project:read], got %+v", r)
	}
	servedRBAC, err := config.ServedOf(checked)
	if err != nil {
		t.Fatal(err)
	}
	if _, hasMode := servedRBAC.Gateway["authz_mode"]; hasMode {
		t.Fatalf("gateway feed must omit redundant authz_mode, got %v", servedRBAC.Gateway["authz_mode"])
	}
	if _, hasMode := servedRBAC.Identity["authz_mode"]; hasMode {
		t.Fatalf("identity feed must omit redundant authz_mode, got %v", servedRBAC.Identity["authz_mode"])
	}
	if checked.Config.AuthzMode() != config.AuthzModeRBAC {
		t.Fatalf("expected derived AuthzMode=%q, got %q", config.AuthzModeRBAC, checked.Config.AuthzMode())
	}

	// Enabling custom_roles in RBAC mode mounts all 4 custom-role/permission routes.
	crFlat := baseRBACFlat()
	crFlat["tenancy"].(map[string]any)["custom_roles"] = true
	crChecked, errs, err := config.ParseAndCheck(crFlat)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid RBAC+custom_roles config, got errs=%v err=%v", errs, err)
	}
	crID := crChecked.Services["identity"]
	for _, tc := range []struct{ method, path string }{
		{"POST", "/orgs/{organization}/roles"},
		{"PATCH", "/orgs/{organization}/roles/{role_id}"},
		{"DELETE", "/orgs/{organization}/roles/{role_id}"},
		{"GET", "/orgs/{organization}/permissions"},
	} {
		if findRoute(t, crID, tc.method, tc.path) == nil {
			t.Fatalf("expected %s %s when custom_roles is enabled", tc.method, tc.path)
		}
	}

	// 2. Authorizer + roles (e.g. Cerbos with require_roles: true): Layer B kept, custom roles omitted, required_features emitted.
	cerbos := baseRBACFlat()
	cerbos["authorizer"] = map[string]any{
		"mode":           "authzen",
		"roles_property": "cerbos.roles",
		"require_roles":  true,
	}
	for _, r := range cerbos["tenancy"].(map[string]any)["roles"].(map[string]any) {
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
	if cChecked.Config.AuthzMode() != config.AuthzModeExternalWithRoles {
		t.Fatalf("expected AuthzMode=%q, got %q", config.AuthzModeExternalWithRoles, cChecked.Config.AuthzMode())
	}
	// Hybrid mode roles must omit "permissions" rather than emitting fake [].
	servedRoles := servedCerbos.Identity["roles"].(map[string]any)
	for slug, rawRole := range servedRoles {
		if _, hasPerms := rawRole.(map[string]any)["permissions"]; hasPerms {
			t.Fatalf("hybrid role %q must omit permissions, got %+v", slug, rawRole)
		}
	}
	authzObj := servedCerbos.Gateway["authorizer"].(map[string]any)
	if authzObj["require_roles"] != true || authzObj["roles_property"] != "cerbos.roles" {
		t.Fatalf("unexpected served authorizer: %+v", authzObj)
	}
	if rf, ok := servedCerbos.Gateway["required_features"].([]any); !ok || len(rf) != 3 || rf[0] != config.FeatureAuthorizerRequireRoles || rf[1] != config.FeatureCredentialPermissions || rf[2] != config.FeatureRouteRequireJWT {
		t.Fatalf("expected gateway required_features=[%s %s %s], got %+v", config.FeatureAuthorizerRequireRoles, config.FeatureCredentialPermissions, config.FeatureRouteRequireJWT, servedCerbos.Gateway["required_features"])
	}
	if rf, ok := servedCerbos.Identity["required_features"].([]any); !ok || len(rf) != 1 || rf[0] != config.FeatureAuthorizerRequireRoles {
		t.Fatalf("expected identity required_features=[%s], got %+v", config.FeatureAuthorizerRequireRoles, servedCerbos.Identity["required_features"])
	}

	// 3. Authorizer-only (e.g. Topaz with permission_separator: "_"): Layer A stays live, Layer B omitted.
	topaz := baseRBACFlat()
	topazTen := topaz["tenancy"].(map[string]any)
	delete(topazTen, "roles")
	delete(topazTen, "creator_role")
	topaz["permission_separator"] = "_"
	topazTen["kinds"].(map[string]any)["organization"].(map[string]any)["list_permission"] = "organization_read"
	proj := topazTen["kinds"].(map[string]any)["project"].(map[string]any)
	proj["list_permission"] = "project_read"
	delete(proj, "bind_creator")
	topaz["authorizer"] = map[string]any{"mode": "authzen"}
	tChecked, errs, err := config.ParseAndCheck(topaz)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid authorizer-only config, got errs=%v err=%v", errs, err)
	}
	if tChecked.Config.AuthzMode() != config.AuthzModeExternal {
		t.Fatalf("expected AuthzMode=%q, got %q", config.AuthzModeExternal, tChecked.Config.AuthzMode())
	}
	tID := tChecked.Services["identity"]
	if findRoute(t, tID, "GET", "/user/memberships") == nil {
		t.Fatal("Layer A GET /user/memberships must remain live in authorizer-only mode")
	}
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
	badTen := badAuthz["tenancy"].(map[string]any)
	delete(badTen, "roles")
	delete(badTen, "creator_role")
	badTen["custom_roles"] = true
	badAuthz["authorizer"] = map[string]any{"mode": "authzen", "require_roles": true, "roles_property": "roles"}
	_, errs, err = config.ParseAndCheck(badAuthz)
	if err != nil || len(errs) < 3 {
		t.Fatalf("expected clear semantic authz errors, got errs=%v err=%v", errs, err)
	}
	joined := config.JoinFieldErrors(errs)
	for _, want := range []string{
		"tenancy.custom_roles: cannot be set when authorizer is configured",
		"authorizer.require_roles: requires tenancy.roles",
		"authorizer.roles_property: requires tenancy.roles",
		"tenancy.kinds.project.bind_creator: cannot be set when authorizer is configured without tenancy.roles",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected semantic message %q in %q", want, joined)
		}
	}

	// Explicit empty permissions: [] under authorizer + roles must still be rejected.
	emptyPerms := baseRBACFlat()
	emptyPerms["authorizer"] = map[string]any{"mode": "authzen"}
	for _, r := range emptyPerms["tenancy"].(map[string]any)["roles"].(map[string]any) {
		r.(map[string]any)["permissions"] = []any{}
	}
	_, errs, err = config.ParseAndCheck(emptyPerms)
	if err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "external authorizer evaluates role permissions") {
		t.Fatalf("expected explicit empty permissions refusal under authorizer, got errs=%v err=%v", errs, err)
	}

	// 3. Broken patternHints key for kinds.*.path now shows human hint.
	badKindPath := baseRBACFlat()
	badKindPath["tenancy"].(map[string]any)["kinds"].(map[string]any)["organization"].(map[string]any)["path"] = "/ORGS"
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

	// ParseServicesFeed ignores unknown additive fields for forward-compatible rolling upgrades,
	// preserves required_features, and still rejects bad timeouts and trailing data.
	additiveFeed, err := config.ParseServicesFeed([]byte(`{
		"revision": 2,
		"unknown_top_level": true,
		"required_features": ["future_feature"],
		"services": {
			"api": {
				"url": "http://api:3000",
				"future_service_field": {"nested": 123},
				"routes": [
					{"method": "GET", "upstream": "/health", "scope": "public", "future_route_flag": true}
				]
			}
		}
	}`))
	if err != nil {
		t.Fatalf("ParseServicesFeed must ignore unknown fields: %v", err)
	}
	if additiveFeed.Revision != 2 || len(additiveFeed.RequiredFeatures) != 1 || additiveFeed.RequiredFeatures[0] != "future_feature" {
		t.Fatalf("unexpected parsed services feed: %+v", additiveFeed)
	}
	if _, err := config.ParseServicesFeed([]byte(`{"revision":1,"services":{"api":{"url":"http://api:3000","timeouts":{"read":"bogus"}}}}`)); err == nil {
		t.Fatal("expected bad timeout error")
	}
	if _, err := config.ParseServicesFeed([]byte(`{"revision":1,"services":{}}{"trailing":1}`)); err == nil {
		t.Fatal("expected trailing data error")
	}
	if missing := config.CheckRequiredFeatures([]string{"future_v99", config.FeatureAuthorizerRequireRoles}, []string{config.FeatureAuthorizerRequireRoles}); len(missing) != 1 || missing[0] != "future_v99" {
		t.Fatalf("unexpected missing features: %v", missing)
	}
}

func TestNormalizeJSONBoundedWriter(t *testing.T) {
	// 1. Oversized single string fails fast with ErrNormalizedJSONTooLarge.
	bigStr := strings.Repeat("a", (16<<20)+1)
	if _, _, err := config.NormalizeJSON(map[string]any{"big": bigStr}); !errors.Is(err, config.ErrNormalizedJSONTooLarge) {
		t.Fatalf("expected ErrNormalizedJSONTooLarge for oversized string, got %v", err)
	}

	// 2. Shared-slice DAG expansion bomb (exponentially >16 MiB) aborts quickly with minimal memory.
	lvl := any(strings.Repeat("x", 1024))
	for range 8 {
		arr := make([]any, 10)
		for i := range arr {
			arr[i] = lvl
		}
		lvl = arr
	}
	start := time.Now()
	if _, _, err := config.NormalizeJSON(map[string]any{"bomb": lvl}); !errors.Is(err, config.ErrNormalizedJSONTooLarge) {
		t.Fatalf("expected ErrNormalizedJSONTooLarge for DAG bomb, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("NormalizeJSON DAG bomb took too long: %v", elapsed)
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

func TestRoleMarshalJSONOmitsNilPermissions(t *testing.T) {
	// nil Permissions (hybrid mode) must omit "permissions".
	hybrid := config.Role{BindableAt: []string{"organization"}}
	raw, err := json.Marshal(hybrid)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["permissions"]; ok {
		t.Fatalf("nil Permissions should omit key, got %s", string(raw))
	}

	// Non-nil empty Permissions slice marshals as [].
	empty := config.Role{BindableAt: []string{"organization"}, Permissions: []string{}}
	raw, err = json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	m = nil
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	perms, ok := m["permissions"].([]any)
	if !ok || len(perms) != 0 {
		t.Fatalf("non-nil empty Permissions should marshal as [], got %s", string(raw))
	}

	// Non-empty Permissions marshals as list.
	full := config.Role{BindableAt: []string{"organization"}, Permissions: []string{"*"}}
	raw, err = json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	m = nil
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	perms, ok = m["permissions"].([]any)
	if !ok || len(perms) != 1 || perms[0] != "*" {
		t.Fatalf("expected [*], got %s", string(raw))
	}
}

func TestRolesPropertyFlatKeyCollision(t *testing.T) {
	makeHybrid := func(prop string) map[string]any {
		flat := baseRBACFlat()
		for _, r := range flat["tenancy"].(map[string]any)["roles"].(map[string]any) {
			delete(r.(map[string]any), "permissions")
		}
		flat["authorizer"] = map[string]any{
			"mode":           "authzen",
			"roles_property": prop,
		}
		return flat
	}

	for _, bad := range []string{"root_id", "member_type"} {
		_, errs, err := config.ParseAndCheck(makeHybrid(bad))
		if err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "reserved subject property") {
			t.Fatalf("roles_property=%q should be rejected, got errs=%v err=%v", bad, errs, err)
		}
	}
	// Flat keys with dot prefixes are NOT nested objects in AuthZEN subject.properties,
	// so root_id.roles / member_type.x do NOT collide with root_id / member_type.
	for _, good := range []string{"root_id.roles", "member_type.roles", "cerbos.roles", "roles"} {
		_, errs, err := config.ParseAndCheck(makeHybrid(good))
		if err != nil || len(errs) > 0 {
			t.Fatalf("roles_property=%q should be accepted, got errs=%v err=%v", good, errs, err)
		}
	}
}

func TestPerRootCreatorRoleAndMultiRootScoping(t *testing.T) {
	multiRoot := func() map[string]any {
		return map[string]any{
			"tenancy": map[string]any{
				"kinds": map[string]any{
					"organization": map[string]any{
						"path":            "/orgs/{organization}",
						"list_permission": "organization:read",
						"creator_role":    "org_admin",
					},
					"project": map[string]any{
						"parent":          "organization",
						"path":            "/projects/{project}",
						"list_permission": "project:read",
						"bind_creator":    false,
					},
					"workspace": map[string]any{
						"path":            "/workspaces/{workspace}",
						"list_permission": "workspace:read",
						"creator_role":    "ws_owner",
					},
					"board": map[string]any{
						"parent":          "workspace",
						"path":            "/boards/{board}",
						"list_permission": "board:read",
					},
				},
				"roles": map[string]any{
					// org_admin is NOT bindable at project (bind_creator=false) or workspace/board — must still pass!
					"org_admin": map[string]any{
						"bindable_at": []any{"organization"},
						"permissions": []any{"*"},
					},
					"ws_owner": map[string]any{
						"bindable_at": []any{"workspace", "board"},
						"permissions": []any{"*"},
					},
				},
			},
			"identity": true,
			"services": map[string]any{
				"api": map[string]any{
					"url": "http://api:3000",
					"scopes": map[string]any{
						"project": map[string]any{
							"upstream_prefix": "/projects/{project.id}",
							"routes": []any{
								map[string]any{
									"path":    "/tasks",
									"methods": map[string]any{"GET": map[string]any{"permissions": "task:read"}},
								},
							},
						},
						"board": map[string]any{
							"upstream_prefix": "/boards/{board.id}",
							"routes": []any{
								map[string]any{
									"path":    "/cards",
									"methods": map[string]any{"GET": map[string]any{"permissions": "card:read"}},
								},
							},
						},
					},
				},
			},
		}
	}

	// 1. Both roots define kinds.<root>.creator_role, top-level creator_role omitted,
	//    and project has bind_creator: false so org_admin need not be bindable at project.
	checked, errs, err := config.ParseAndCheck(multiRoot())
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid multi-root config, got errs=%v err=%v", errs, err)
	}
	if got := checked.Config.CreatorRoleFor("organization"); got != "org_admin" {
		t.Fatalf("CreatorRoleFor(organization) = %q, want org_admin", got)
	}
	if got := checked.Config.CreatorRoleFor("project"); got != "org_admin" {
		t.Fatalf("CreatorRoleFor(project) = %q, want org_admin", got)
	}
	if got := checked.Config.CreatorRoleFor("board"); got != "ws_owner" {
		t.Fatalf("CreatorRoleFor(board) = %q, want ws_owner", got)
	}

	// Served identity feed emits kinds.*.creator_role and scopes tree-specific permissions in permission_catalog.
	served, err := config.ServedOf(checked)
	if err != nil {
		t.Fatal(err)
	}
	if _, hasTopCreator := served.Identity["creator_role"]; hasTopCreator {
		t.Fatalf("top-level creator_role should be omitted when unset, got %v", served.Identity["creator_role"])
	}
	servedKinds := served.Identity["kinds"].(map[string]any)
	if servedKinds["organization"].(map[string]any)["creator_role"] != "org_admin" {
		t.Fatalf("expected organization.creator_role=org_admin, got %+v", servedKinds["organization"])
	}
	idFeats, _ := served.Identity["required_features"].([]any)
	if !strings.Contains(strings.Join(toStrings(idFeats), ","), config.FeaturePerRootCreatorRole) {
		t.Fatalf("expected identity required_features to include %s, got %+v", config.FeaturePerRootCreatorRole, idFeats)
	}
	gwFeats, _ := served.Gateway["required_features"].([]any)
	if strings.Contains(strings.Join(toStrings(gwFeats), ","), config.FeaturePerRootCreatorRole) {
		t.Fatalf("gateway required_features should not include %s, got %+v", config.FeaturePerRootCreatorRole, gwFeats)
	}
	// RootKindOf returns "" for unknown kinds instead of echoing the unknown name.
	if got := checked.Config.RootKindOf("nonexistent"); got != "" {
		t.Fatalf("RootKindOf(nonexistent) = %q, want empty", got)
	}
	if got := checked.Config.RootKindOf(""); got != "" {
		t.Fatalf("RootKindOf(\"\") = %q, want empty", got)
	}
	if got := checked.Config.RootKindOf("board"); got != "workspace" {
		t.Fatalf("RootKindOf(board) = %q, want workspace", got)
	}
	if got := checked.Config.RootKindOf("organization"); got != "organization" {
		t.Fatalf("RootKindOf(organization) = %q, want organization", got)
	}
	catalog := served.Identity["permission_catalog"].(map[string]any)
	taskBindable := catalog["task:read"].(map[string]any)["bindable_at"].([]any)
	if len(taskBindable) != 2 || taskBindable[0] != "organization" || taskBindable[1] != "project" {
		t.Fatalf("expected task:read scoped to org subtree, got %+v", taskBindable)
	}
	cardBindable := catalog["card:read"].(map[string]any)["bindable_at"].([]any)
	if len(cardBindable) != 2 || cardBindable[0] != "board" || cardBindable[1] != "workspace" {
		t.Fatalf("expected card:read scoped to workspace subtree, got %+v", cardBindable)
	}

	// 2. Fallback to tenancy.creator_role on roots without tenancy.kinds.<root>.creator_role.
	mixed := multiRoot()
	mixedTen := mixed["tenancy"].(map[string]any)
	delete(mixedTen["kinds"].(map[string]any)["organization"].(map[string]any), "creator_role")
	mixedTen["creator_role"] = "org_admin"
	mixedChecked, errs, err := config.ParseAndCheck(mixed)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected mixed fallback config to pass, got errs=%v err=%v", errs, err)
	}
	if got := mixedChecked.Config.CreatorRoleFor("organization"); got != "org_admin" {
		t.Fatalf("fallback CreatorRoleFor(organization) = %q, want org_admin", got)
	}
	if got := mixedChecked.Config.CreatorRoleFor("workspace"); got != "ws_owner" {
		t.Fatalf("override CreatorRoleFor(workspace) = %q, want ws_owner", got)
	}

	// 3. Reject creator_role on a non-root kind.
	nonRoot := multiRoot()
	nonRoot["tenancy"].(map[string]any)["kinds"].(map[string]any)["project"].(map[string]any)["creator_role"] = "org_admin"
	_, errs, err = config.ParseAndCheck(nonRoot)
	if err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "tenancy.kinds.project.creator_role: creator_role can only be set on a root kind") {
		t.Fatalf("expected non-root creator_role error, got errs=%v err=%v", errs, err)
	}

	// 4. Reject per-root creator_role when not bindable at a bind_creator=true child in its tree.
	missingChild := multiRoot()
	missingChild["tenancy"].(map[string]any)["roles"].(map[string]any)["ws_owner"].(map[string]any)["bindable_at"] = []any{"workspace"}
	_, errs, err = config.ParseAndCheck(missingChild)
	if err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "tenancy.kinds.workspace.creator_role") || !strings.Contains(config.JoinFieldErrors(errs), "board") {
		t.Fatalf("expected ws_owner bindable_at error mentioning board, got errs=%v err=%v", errs, err)
	}

	// 5. Reject tenancy.kinds.<root>.creator_role in standalone external authorizer mode.
	extOnly := baseRBACFlat()
	extTen := extOnly["tenancy"].(map[string]any)
	delete(extTen, "roles")
	delete(extTen, "creator_role")
	delete(extTen["kinds"].(map[string]any)["project"].(map[string]any), "bind_creator")
	extTen["kinds"].(map[string]any)["organization"].(map[string]any)["creator_role"] = "admin"
	extOnly["authorizer"] = map[string]any{"mode": "authzen"}
	_, errs, err = config.ParseAndCheck(extOnly)
	if err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "tenancy.kinds.organization.creator_role: cannot be set when authorizer is configured without tenancy.roles") {
		t.Fatalf("expected standalone authorizer creator_role error, got errs=%v err=%v", errs, err)
	}
}

func TestUpstreamPrefixRootAvoidsDoubleSlash(t *testing.T) {
	flat := baseRBACFlat()
	flat["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["public"] = map[string]any{
		"upstream_prefix": "/",
		"routes": []any{
			map[string]any{"path": "/", "methods": []any{"GET"}},
			map[string]any{"path": "/tasks", "methods": []any{"GET"}},
		},
	}
	flat["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["user"] = map[string]any{
		"upstream_prefix": "/",
		"routes": []any{
			map[string]any{"path": "/profile", "methods": []any{"GET"}},
		},
	}

	checked, errs, err := config.ParseAndCheck(flat)
	if err != nil || len(errs) > 0 {
		t.Fatalf("ParseAndCheck failed: errs=%v err=%v", errs, err)
	}
	apiSvc := checked.Services["api"]
	for _, tc := range []struct {
		method, path, wantUpstream string
	}{
		{"GET", "/", "/"},
		{"GET", "/tasks", "/tasks"},
		{"GET", "/profile", "/profile"},
	} {
		r := findRoute(t, apiSvc, tc.method, tc.path)
		if r == nil {
			t.Fatalf("missing route %s %s", tc.method, tc.path)
		}
		if r.Upstream != tc.wantUpstream {
			t.Fatalf("%s %s: upstream = %q, want %q", tc.method, tc.path, r.Upstream, tc.wantUpstream)
		}
	}
}

func TestRequiredFeaturesExpansion(t *testing.T) {
	// 1. No identity builtin, no require_jwt, no policy_claims, no authorizer.require_roles -> no required_features.
	plain := baseRBACFlat()
	delete(plain, "identity")
	delete(plain, "audit")
	checked, errs, err := config.ParseAndCheck(plain)
	if err != nil || len(errs) > 0 {
		t.Fatalf("plain ParseAndCheck failed: errs=%v err=%v", errs, err)
	}
	served, err := config.ServedOf(checked)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := served.Gateway["required_features"]; ok {
		t.Fatalf("plain gateway should omit required_features, got %v", served.Gateway["required_features"])
	}
	if _, ok := served.Identity["required_features"]; ok {
		t.Fatalf("plain identity should omit required_features, got %v", served.Identity["required_features"])
	}
	if _, ok := served.Services["required_features"]; ok {
		t.Fatalf("plain services should omit required_features, got %v", served.Services["required_features"])
	}

	// 2. User route with require_jwt: true emits route_require_jwt on gateway only (not identity or services).
	withJWT := baseRBACFlat()
	delete(withJWT, "identity")
	delete(withJWT, "audit")
	withJWT["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["project"].(map[string]any)["routes"].([]any)[0].(map[string]any)["methods"].(map[string]any)["POST"].(map[string]any)["require_jwt"] = true
	checkedJWT, errs, err := config.ParseAndCheck(withJWT)
	if err != nil || len(errs) > 0 {
		t.Fatalf("withJWT ParseAndCheck failed: errs=%v err=%v", errs, err)
	}
	servedJWT, err := config.ServedOf(checkedJWT)
	if err != nil {
		t.Fatal(err)
	}
	if rf, ok := servedJWT.Gateway["required_features"].([]any); !ok || len(rf) != 1 || rf[0] != config.FeatureRouteRequireJWT {
		t.Fatalf("gateway required_features = %+v, want [%s]", servedJWT.Gateway["required_features"], config.FeatureRouteRequireJWT)
	}
	if _, ok := servedJWT.Identity["required_features"]; ok {
		t.Fatalf("identity should not emit route_require_jwt, got %+v", servedJWT.Identity["required_features"])
	}
	if _, ok := servedJWT.Services["required_features"]; ok {
		t.Fatalf("services should not emit route_require_jwt, got %+v", servedJWT.Services["required_features"])
	}

	// 3. policy_claims emits policy_claims on BOTH gateway and identity, never on /internal/services.
	withClaims := baseRBACFlat()
	delete(withClaims, "identity")
	delete(withClaims, "audit")
	withClaims["tenancy"].(map[string]any)["policy_claims"] = []any{"amr", "idp_connection"}
	checkedClaims, errs, err := config.ParseAndCheck(withClaims)
	if err != nil || len(errs) > 0 {
		t.Fatalf("withClaims ParseAndCheck failed: errs=%v err=%v", errs, err)
	}
	servedClaims, err := config.ServedOf(checkedClaims)
	if err != nil {
		t.Fatal(err)
	}
	if rf, ok := servedClaims.Gateway["required_features"].([]any); !ok || len(rf) != 1 || rf[0] != config.FeaturePolicyClaims {
		t.Fatalf("gateway required_features = %+v, want [%s]", servedClaims.Gateway["required_features"], config.FeaturePolicyClaims)
	}
	if rf, ok := servedClaims.Identity["required_features"].([]any); !ok || len(rf) != 1 || rf[0] != config.FeaturePolicyClaims {
		t.Fatalf("identity required_features = %+v, want [%s]", servedClaims.Identity["required_features"], config.FeaturePolicyClaims)
	}
	if _, ok := servedClaims.Services["required_features"]; ok {
		t.Fatalf("services should not emit policy_claims, got %+v", servedClaims.Services["required_features"])
	}

	// 4. All features enabled together emit sorted slices cleanly.
	allThree := baseRBACFlat()
	allThree["tenancy"].(map[string]any)["policy_claims"] = []any{"amr"}
	allThree["authorizer"] = map[string]any{
		"mode":           "authzen",
		"roles_property": "roles",
		"require_roles":  true,
	}
	for _, r := range allThree["tenancy"].(map[string]any)["roles"].(map[string]any) {
		delete(r.(map[string]any), "permissions")
	}
	checkedAll, errs, err := config.ParseAndCheck(allThree)
	if err != nil || len(errs) > 0 {
		t.Fatalf("allThree ParseAndCheck failed: errs=%v err=%v", errs, err)
	}
	servedAll, err := config.ServedOf(checkedAll)
	if err != nil {
		t.Fatal(err)
	}
	if rf, ok := servedAll.Gateway["required_features"].([]any); !ok || len(rf) != 4 ||
		rf[0] != config.FeatureAuthorizerRequireRoles || rf[1] != config.FeatureCredentialPermissions || rf[2] != config.FeaturePolicyClaims || rf[3] != config.FeatureRouteRequireJWT {
		t.Fatalf("gateway required_features = %+v, want all 4 sorted", servedAll.Gateway["required_features"])
	}
	if rf, ok := servedAll.Identity["required_features"].([]any); !ok || len(rf) != 2 ||
		rf[0] != config.FeatureAuthorizerRequireRoles || rf[1] != config.FeaturePolicyClaims {
		t.Fatalf("identity required_features = %+v, want 2 sorted", servedAll.Identity["required_features"])
	}
	if _, ok := servedAll.Services["required_features"]; ok {
		t.Fatalf("services should omit customer-only features, got %+v", servedAll.Services["required_features"])
	}
}

func TestUserRouteCredentialPermissionsAndAuthzenResources(t *testing.T) {
	// 1. User routes with credential_permissions (narrowing-only), plus built-in overrides.
	flat := baseRBACFlat()
	flat["identity"] = map[string]any{
		"overrides": map[string]any{
			"GET /user":             map[string]any{"credential_permissions": "user:read"},
			"GET /user/memberships": map[string]any{"credential_permissions": []any{"user:memberships:read", "bot:use"}},
			// Overriding require_jwt: false alongside credential_permissions on a default require_jwt route is valid.
			"DELETE /user": map[string]any{"require_jwt": false, "credential_permissions": "user:delete"},
		},
	}
	flat["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["user"] = map[string]any{
		"path_prefix":     "/user/api",
		"upstream_prefix": "/users/{user.id}/api",
		"routes": []any{
			map[string]any{
				"path":                   "/notes",
				"credential_permissions": "personal:notes:read",
				"methods": map[string]any{
					"GET":  nil,
					"POST": map[string]any{"credential_permissions": []any{"personal:notes:write", "bot:write"}},
				},
			},
			map[string]any{
				"path":    "/unscoped",
				"methods": []any{"GET"},
			},
		},
	}

	checked, errs, err := config.ParseAndCheck(flat)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid user-route credential_permissions config, got errs=%v err=%v", errs, err)
	}
	apiSvc := checked.Services["api"]
	if r := findRoute(t, apiSvc, "GET", "/user/api/notes"); r == nil || r.Permissions != nil || strings.Join(r.CredentialPermissions, ",") != "personal:notes:read" || r.Upstream != "/users/{user.id}/api/notes" {
		t.Fatalf("unexpected GET /user/api/notes: %+v", r)
	}
	if r := findRoute(t, apiSvc, "POST", "/user/api/notes"); r == nil || r.Permissions != nil || strings.Join(r.CredentialPermissions, ",") != "personal:notes:write,bot:write" {
		t.Fatalf("unexpected POST /user/api/notes: %+v", r)
	}
	if r := findRoute(t, apiSvc, "GET", "/user/api/unscoped"); r == nil || r.Permissions != nil || len(r.CredentialPermissions) != 0 {
		t.Fatalf("unexpected GET /user/api/unscoped: %+v", r)
	}
	idSvc := checked.Services["identity"]
	if r := findRoute(t, idSvc, "GET", "/user"); r == nil || strings.Join(r.CredentialPermissions, ",") != "user:read" {
		t.Fatalf("unexpected GET /user override: %+v", r)
	}
	if r := findRoute(t, idSvc, "GET", "/user/memberships"); r == nil || strings.Join(r.CredentialPermissions, ",") != "user:memberships:read,bot:use" {
		t.Fatalf("unexpected GET /user/memberships override: %+v", r)
	}
	if r := findRoute(t, idSvc, "DELETE", "/user"); r == nil || r.RequireJWT || strings.Join(r.CredentialPermissions, ",") != "user:delete" {
		t.Fatalf("unexpected DELETE /user override: %+v", r)
	}

	served, err := config.ServedOf(checked)
	if err != nil {
		t.Fatal(err)
	}
	gwFeats, _ := served.Gateway["required_features"].([]any)
	if !strings.Contains(strings.Join(toStrings(gwFeats), ","), config.FeatureCredentialPermissions) {
		t.Fatalf("expected gateway required_features to contain %s, got %+v", config.FeatureCredentialPermissions, gwFeats)
	}
	if _, ok := served.Services["required_features"]; ok {
		t.Fatalf("services feed should omit required_features, got %+v", served.Services["required_features"])
	}
	// User-only credential_permissions must NOT pollute root custom-role permission_catalog.
	catalog := served.Identity["permission_catalog"].(map[string]any)
	for _, userOnly := range []string{"personal:notes:read", "personal:notes:write", "user:read", "user:memberships:read"} {
		if _, leaked := catalog[userOnly]; leaked {
			t.Fatalf("user-only permission %q must not enter root permission_catalog", userOnly)
		}
	}

	// 2. Reject any_member on user routes, permissions without authorizer/resource on user routes, and credential_permissions + require_jwt: true.
	badAnyMember := baseRBACFlat()
	badAnyMember["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["user"] = map[string]any{
		"routes": []any{
			map[string]any{"path": "/user/me", "methods": map[string]any{"GET": map[string]any{"permissions": "any_member"}}},
		},
	}
	if _, errs, err := config.ParseAndCheck(badAnyMember); err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "any_member is only valid in a kind scope") {
		t.Fatalf("expected any_member rejection on user route, got errs=%v err=%v", errs, err)
	}

	badUserPermsNoRes := baseRBACFlat()
	badUserPermsNoRes["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["user"] = map[string]any{
		"routes": []any{
			map[string]any{"path": "/user/me", "methods": map[string]any{"GET": map[string]any{"permissions": "user:read"}}},
		},
	}
	if _, errs, err := config.ParseAndCheck(badUserPermsNoRes); err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "require resource") {
		t.Fatalf("expected permissions-without-resource rejection on user route, got errs=%v err=%v", errs, err)
	}

	badReqJWT := baseRBACFlat()
	badReqJWT["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["user"] = map[string]any{
		"routes": []any{
			map[string]any{
				"path":                   "/user/secret",
				"credential_permissions": "user:secret",
				"require_jwt":            true,
				"methods":                []any{"POST"},
			},
		},
	}
	if _, errs, err := config.ParseAndCheck(badReqJWT); err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "cannot be combined with require_jwt: true") {
		t.Fatalf("expected require_jwt + credential_permissions rejection on user route, got errs=%v err=%v", errs, err)
	}

	badOvJWT := baseRBACFlat()
	badOvJWT["identity"] = map[string]any{
		"overrides": map[string]any{
			"DELETE /user": map[string]any{"credential_permissions": "user:delete"},
		},
	}
	if _, errs, err := config.ParseAndCheck(badOvJWT); err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "cannot be combined with require_jwt: true") {
		t.Fatalf("expected require_jwt + credential_permissions rejection on built-in user override, got errs=%v err=%v", errs, err)
	}

	// 3. Public routes reject both permissions and credential_permissions.
	badPublic := baseRBACFlat()
	badPublic["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["public"] = map[string]any{
		"routes": []any{
			map[string]any{"path": "/health", "permissions": "health:read", "methods": []any{"GET"}},
		},
	}
	if _, errs, err := config.ParseAndCheck(badPublic); err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "a public route takes no permissions") {
		t.Fatalf("expected public permissions rejection, got errs=%v err=%v", errs, err)
	}
}

func TestOptionalTenancyAndUserFirstAuthzen(t *testing.T) {
	// 1. Pure Layer 0 deployment: no tenancy, no authorizer.
	layer0 := map[string]any{
		"identity": true,
		"audit":    true,
		"services": map[string]any{
			"api": map[string]any{
				"url": "http://api:3000",
				"scopes": map[string]any{
					"user": map[string]any{
						"path_prefix":     "/api",
						"upstream_prefix": "/api",
						"routes": []any{
							map[string]any{
								"path": "/me",
								"methods": map[string]any{
									"GET": map[string]any{"credential_permissions": "me_read"},
								},
							},
						},
					},
				},
			},
		},
	}
	c0, errs, err := config.ParseAndCheck(layer0)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid Layer 0 config, got errs=%v err=%v", errs, err)
	}
	if c0.Config.HasTenancy() || c0.Config.AuthzMode() != config.AuthzModeNone {
		t.Fatalf("unexpected Layer 0 flags: HasTenancy=%v AuthzMode=%q", c0.Config.HasTenancy(), c0.Config.AuthzMode())
	}
	// Built-in identity omits tree-only user routes (/user/nodes, /user/memberships, /user/invites/redeem).
	id0 := c0.Services["identity"]
	for _, omitted := range []string{"/user/nodes", "/user/memberships", "/user/invites/redeem"} {
		if findRoute(t, id0, "GET", omitted) != nil || findRoute(t, id0, "POST", omitted) != nil {
			t.Fatalf("tree-only route %s must be omitted when tenancy is absent", omitted)
		}
	}
	if findRoute(t, id0, "GET", "/user") == nil || findRoute(t, id0, "POST", "/user/keys") == nil {
		t.Fatal("expected /user and /user/keys routes in Layer 0 deployment")
	}
	if findRoute(t, c0.Services["audit"], "GET", "/user/audit-events") == nil {
		t.Fatal("expected GET /user/audit-events in Layer 0 deployment")
	}

	// 2. Layer 0 + AuthZEN (Yabro shape): no tenancy, record-level user routes with resource + permissions + require_jwt.
	yabro := map[string]any{
		"permission_separator": "_",
		"authorizer":           map[string]any{"mode": "authzen"},
		"identity":             true,
		"audit":                true,
		"services": map[string]any{
			"api": map[string]any{
				"url": "http://api:3000",
				"scopes": map[string]any{
					"user": map[string]any{
						"path_prefix":     "/api",
						"upstream_prefix": "/api",
						"routes": []any{
							map[string]any{
								"path": "/todos",
								"methods": map[string]any{
									"GET":  map[string]any{"credential_permissions": "todos_read"},
									"POST": map[string]any{"credential_permissions": "todos_write"},
								},
							},
							map[string]any{
								"path":     "/todos/{todo_id}",
								"resource": map[string]any{"type": "todo", "id": "{user.id}:{todo_id}"},
								"methods": map[string]any{
									"GET":    map[string]any{"permissions": "todos_read"},
									"PATCH":  map[string]any{"permissions": "todos_write"},
									"DELETE": map[string]any{"permissions": "todos_delete", "require_jwt": true},
								},
							},
						},
					},
				},
			},
		},
	}
	cy, errs, err := config.ParseAndCheck(yabro)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid user-first AuthZEN config, got errs=%v err=%v", errs, err)
	}
	delTodo := findRoute(t, cy.Services["api"], "DELETE", "/api/todos/{todo_id}")
	if delTodo == nil || !delTodo.RequireJWT || delTodo.Resource == nil || delTodo.Resource.Type != "todo" || delTodo.Resource.ID != "{user.id}:{todo_id}" || delTodo.Permissions.String() != "todos_delete" {
		t.Fatalf("unexpected DELETE /api/todos/{todo_id}: %+v", delTodo)
	}
	sy, err := config.ServedOf(cy)
	if err != nil {
		t.Fatal(err)
	}
	gwFeats := strings.Join(toStrings(sy.Gateway["required_features"].([]any)), ",")
	for _, want := range []string{config.FeatureCredentialPermissions, config.FeatureOptionalTenancy, config.FeatureRouteRequireJWT, config.FeatureUserRouteAuthorizer} {
		if !strings.Contains(gwFeats, want) {
			t.Fatalf("expected gateway required_features to contain %s, got %q", want, gwFeats)
		}
	}

	// 3. Reject resource on user route without permissions, and reject authorizer.require_roles without tenancy.roles.
	badResOnly := map[string]any{
		"authorizer": map[string]any{"mode": "authzen", "require_roles": true},
		"services": map[string]any{
			"api": map[string]any{
				"url": "http://api:3000",
				"scopes": map[string]any{
					"user": map[string]any{
						"routes": []any{
							map[string]any{
								"path":     "/todos/{todo_id}",
								"resource": map[string]any{"type": "todo", "id": "{todo_id}"},
								"methods":  []any{"GET"},
							},
						},
					},
				},
			},
		},
	}
	_, errs, err = config.ParseAndCheck(badResOnly)
	if err != nil || len(errs) < 2 {
		t.Fatalf("expected errors for require_roles without tenancy.roles and resource without permissions, got errs=%v err=%v", errs, err)
	}
	joined := config.JoinFieldErrors(errs)
	if !strings.Contains(joined, "authorizer.require_roles: requires tenancy.roles") || !strings.Contains(joined, "resource on a user route requires permissions") {
		t.Fatalf("unexpected errors: %s", joined)
	}
}

func TestScopePathPrefix(t *testing.T) {
	// 1. Valid path_prefix across user, public, and kind scopes (with "/" route, explicit upstream, and wrap precedence).
	flat := baseRBACFlat()
	scopes := flat["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)
	scopes["user"] = map[string]any{
		"path_prefix":     "/user/api",
		"upstream_prefix": "/users/{user.id}/api",
		"routes": []any{
			map[string]any{"path": "/", "methods": []any{"GET"}},
			map[string]any{"path": "/people/{person_id}", "methods": []any{"GET"}},
			map[string]any{"path": "/custom", "upstream": "/users/{user.id}/override", "methods": []any{"POST"}},
		},
	}
	scopes["public"] = map[string]any{
		"path_prefix": "/api/v1",
		"routes": []any{
			map[string]any{"path": "/", "methods": []any{"GET"}},
			map[string]any{"path": "/health", "methods": []any{"GET"}},
		},
	}
	scopes["project"] = map[string]any{
		"path_prefix":     "/billing",
		"upstream_prefix": "/projects/{project.id}",
		"routes": []any{
			map[string]any{"path": "/", "methods": map[string]any{"GET": map[string]any{"permissions": "project:read"}}},
			map[string]any{"path": "/invoices", "methods": map[string]any{"GET": map[string]any{"permissions": "project:read"}}},
		},
	}
	scopes["organization"] = map[string]any{
		"path_prefix":     "/",
		"upstream_prefix": "/orgs/{organization.id}",
		"routes": []any{
			map[string]any{"path": "/summary", "methods": map[string]any{"GET": map[string]any{"permissions": "organization:read"}}},
		},
	}

	checked, errs, err := config.ParseAndCheck(flat)
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid path_prefix config, got errs=%v err=%v", errs, err)
	}
	apiSvc := checked.Services["api"]
	for _, tc := range []struct {
		method, path, wantUpstream string
	}{
		{"GET", "/user/api", "/users/{user.id}/api"},
		{"GET", "/user/api/people/{person_id}", "/users/{user.id}/api/people/{person_id}"},
		{"POST", "/user/api/custom", "/users/{user.id}/override"},
		{"GET", "/api/v1", "/"},
		{"GET", "/api/v1/health", "/health"},
		{"GET", "/orgs/{organization}/projects/{project}/billing", "/projects/{project.id}"},
		{"GET", "/orgs/{organization}/projects/{project}/billing/invoices", "/projects/{project.id}/invoices"},
		{"GET", "/orgs/{organization}/summary", "/orgs/{organization.id}/summary"},
	} {
		r := findRoute(t, apiSvc, tc.method, tc.path)
		if r == nil {
			t.Fatalf("missing route %s %s", tc.method, tc.path)
		}
		if r.Upstream != tc.wantUpstream {
			t.Fatalf("%s %s: upstream = %q, want %q", tc.method, tc.path, r.Upstream, tc.wantUpstream)
		}
	}

	// 2. Reject {params}, trailing slash, uppercase, and dot segments in path_prefix.
	for _, badPrefix := range []string{"/user/{uid}", "/user/api/", "/User/api", "/user/../api", "/user//api"} {
		bad := baseRBACFlat()
		bad["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["user"] = map[string]any{
			"path_prefix":     badPrefix,
			"upstream_prefix": "/users/{user.id}",
			"routes": []any{
				map[string]any{"path": "/notes", "methods": []any{"GET"}},
			},
		}
		if _, errs, err := config.ParseAndCheck(bad); err != nil || len(errs) == 0 {
			t.Fatalf("path_prefix %q should be rejected, got errs=%v err=%v", badPrefix, errs, err)
		}
	}

	// 3. Child collection shadowing catches kind path_prefix + route.path under child collection.
	shadow := baseRBACFlat()
	shadow["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["organization"] = map[string]any{
		"path_prefix":     "/projects",
		"upstream_prefix": "/orgs/{organization.id}",
		"routes": []any{
			map[string]any{"path": "/archived", "methods": map[string]any{"GET": map[string]any{"permissions": "organization:read"}}},
		},
	}
	if _, errs, err := config.ParseAndCheck(shadow); err != nil || len(errs) == 0 || !strings.Contains(config.JoinFieldErrors(errs), "would be shadowed") {
		t.Fatalf("expected child collection shadowing error with path_prefix, got errs=%v err=%v", errs, err)
	}

	// 4. Per-route path_prefix override (`""` opt-out to wrap built-in routes, or custom prefix).
	override := baseRBACFlat()
	override["identity"] = true
	ovScopes := override["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)
	ovScopes["user"] = map[string]any{
		"path_prefix":     "/user/api",
		"upstream_prefix": "/users/{user.id}/api",
		"routes": []any{
			map[string]any{"path": "/notes", "methods": []any{"GET"}},
			map[string]any{"path_prefix": "", "path": "/orgs", "upstream": "/users/{user.id}/orgs", "methods": []any{"POST"}},
			map[string]any{"path_prefix": "/v2/user", "path": "/profile", "methods": []any{"GET"}},
		},
	}
	ovScopes["organization"] = map[string]any{
		"path_prefix":     "/api",
		"upstream_prefix": "/orgs/{organization.id}",
		"routes": []any{
			map[string]any{"path": "/summary", "methods": map[string]any{"GET": map[string]any{"permissions": "organization:read"}}},
			map[string]any{"path_prefix": "", "path": "/", "methods": map[string]any{"DELETE": map[string]any{"permissions": "organization:delete"}}},
		},
	}
	ovChecked, ovErrs, ovErr := config.ParseAndCheck(override)
	if ovErr != nil || len(ovErrs) > 0 {
		t.Fatalf("expected valid per-route path_prefix override, got errs=%v err=%v", ovErrs, ovErr)
	}
	ovAPI := ovChecked.Services["api"]
	if r := findRoute(t, ovAPI, "GET", "/user/api/notes"); r == nil {
		t.Fatalf("missing inherited user route /user/api/notes")
	}
	if r := findRoute(t, ovAPI, "POST", "/orgs"); r == nil {
		t.Fatalf("missing opted-out wrapped route POST /orgs")
	}
	if findRoute(t, ovChecked.Services["identity"], "POST", "/orgs") != nil {
		t.Fatalf("POST /orgs should be wrapped by api and omitted from built-in identity")
	}
	if r := findRoute(t, ovAPI, "GET", "/v2/user/profile"); r == nil || r.Upstream != "/users/{user.id}/api/profile" {
		t.Fatalf("unexpected custom route path_prefix expansion: %+v", r)
	}
	if r := findRoute(t, ovAPI, "DELETE", "/orgs/{organization}"); r == nil {
		t.Fatalf("missing opted-out kind wrapped route DELETE /orgs/{organization}")
	}
	if findRoute(t, ovChecked.Services["identity"], "DELETE", "/orgs/{organization}") != nil {
		t.Fatalf("DELETE /orgs/{organization} should be wrapped by api and omitted from built-in identity")
	}
	// Built-in GET /user/keys defaults to require_jwt: true.
	if r := findRoute(t, ovChecked.Services["identity"], "GET", "/user/keys"); r == nil || !r.RequireJWT {
		t.Fatalf("expected built-in GET /user/keys to set require_jwt: true, got %+v", r)
	}
	// GET /internal/services emits user_param for user routes carrying {user.id}.
	ovServed, err := config.ServedOf(ovChecked)
	if err != nil {
		t.Fatalf("ServedOf failed: %v", err)
	}
	svcsMap := ovServed.Services["services"].(map[string]any)
	apiEntry := svcsMap["api"].(map[string]any)
	var sawUserParam bool
	for _, rawRoute := range apiEntry["routes"].([]any) {
		rm := rawRoute.(map[string]any)
		if rm["scope"] == "user" && rm["upstream"] == "/users/{user.id}/api/notes" {
			if rm["user_param"] != "user.id" {
				t.Fatalf("expected user_param=user.id on user catalog route, got %+v", rm)
			}
			sawUserParam = true
		}
	}
	if !sawUserParam {
		t.Fatalf("did not find user catalog route in GET /internal/services")
	}

	// 5. Invalid scope path_prefix is still rejected even if every route opts out, and invalid route path_prefix is rejected.
	badScopeOverride := baseRBACFlat()
	badScopeOverride["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["user"] = map[string]any{
		"path_prefix": "/bad/{uid}",
		"routes": []any{
			map[string]any{"path_prefix": "", "path": "/notes", "methods": []any{"GET"}},
		},
	}
	if _, errs, err := config.ParseAndCheck(badScopeOverride); err != nil || len(errs) == 0 {
		t.Fatalf("expected invalid scope path_prefix to be rejected even when route opts out")
	}
	badRouteOverride := baseRBACFlat()
	badRouteOverride["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["user"] = map[string]any{
		"routes": []any{
			map[string]any{"path_prefix": "/bad/{uid}", "path": "/notes", "methods": []any{"GET"}},
		},
	}
	if _, errs, err := config.ParseAndCheck(badRouteOverride); err != nil || len(errs) == 0 {
		t.Fatalf("expected invalid route path_prefix to be rejected")
	}
}

func toStrings(items []any) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
