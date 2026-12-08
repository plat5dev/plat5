package rbac

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	apierrors "github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/id"
)

func TestExternalAuthorizerDisablesAllRBACRoutesWith404(t *testing.T) {
	snap, err := feed.ParseWithAuthorizer([]byte(`{
		"revision": 1,
		"deletion_grace": "30d",
		"authorizer": { "mode": "authzen" },
		"kinds": { "organization": { "list_permission": "organization:read" } }
	}`), &feed.Authorizer{URL: "http://topaz:8383", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	NewHandler(NewStore(nil, nil), feed.Static(snap)).Mount(app)

	nodeID, bindingID, groupID, memberID, roleID := id.New(), id.New(), id.New(), id.New(), id.New()
	routes := []struct {
		method, path, body string
	}{
		{"GET", "/nodes/" + nodeID + "/roles", ""},
		{"POST", "/nodes/" + nodeID + "/roles", `{"display_name":"x","permissions":[],"bindable_at":["organization"]}`},
		{"GET", "/nodes/" + nodeID + "/roles/" + roleID, ""},
		{"PATCH", "/nodes/" + nodeID + "/roles/" + roleID, `{"display_name":"y"}`},
		{"DELETE", "/nodes/" + nodeID + "/roles/" + roleID, ""},
		{"GET", "/nodes/" + nodeID + "/permissions", ""},
		{"GET", "/nodes/" + nodeID + "/bindings", ""},
		{"POST", "/nodes/" + nodeID + "/bindings", `{"member_id":"` + memberID + `","role":"admin"}`},
		{"PATCH", "/nodes/" + nodeID + "/bindings/" + bindingID, `{"role":"admin"}`},
		{"DELETE", "/nodes/" + nodeID + "/bindings/" + bindingID, ""},
		{"GET", "/nodes/" + nodeID + "/memberships/" + memberID, ""},
		{"GET", "/nodes/" + nodeID + "/groups", ""},
		{"POST", "/nodes/" + nodeID + "/groups", `{"name":"ops"}`},
		{"GET", "/nodes/" + nodeID + "/groups/" + groupID, ""},
		{"PATCH", "/nodes/" + nodeID + "/groups/" + groupID, `{"name":"ops2"}`},
		{"DELETE", "/nodes/" + nodeID + "/groups/" + groupID, ""},
		{"GET", "/nodes/" + nodeID + "/groups/" + groupID + "/members", ""},
		{"POST", "/nodes/" + nodeID + "/groups/" + groupID + "/members", `{"member_id":"` + memberID + `"}`},
		{"DELETE", "/nodes/" + nodeID + "/groups/" + groupID + "/members/" + memberID, ""},
	}
	for _, tc := range routes {
		var rd io.Reader
		if tc.body != "" {
			rd = strings.NewReader(tc.body)
		}
		req := httptest.NewRequest(tc.method, tc.path, rd)
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		errObj, _ := body["error"].(map[string]any)
		if resp.StatusCode != 404 || errObj["code"] != "NOT_FOUND" {
			t.Errorf("%s %s: got %d %s, want 404 NOT_FOUND", tc.method, tc.path, resp.StatusCode, raw)
		}
		if tc.path == "/nodes/"+nodeID+"/memberships/"+memberID {
			details, _ := errObj["details"].(map[string]any)
			if details["resource"] != "rbac" || details["id"] != nil {
				t.Errorf("Membership disabled 404 must report resource=rbac with nil id, got %s", raw)
			}
		}
	}
}

func TestBindingAndRoleResponseShapes(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	mid := id.New()
	rawB, err := json.Marshal(bindingResponse(&Binding{
		ID:        id.New(),
		MemberID:  &mid,
		NodeID:    id.New(),
		Role:      "admin",
		Inherited: false,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	if err != nil {
		t.Fatal(err)
	}
	var bm map[string]any
	if err := json.Unmarshal(rawB, &bm); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"principal", "guest", "name"} {
		if _, ok := bm[forbidden]; ok {
			t.Errorf("BindingResponse must not contain %q: %s", forbidden, rawB)
		}
	}

	rawR, err := json.Marshal(roleResponse(RoleView{
		ID:          "admin",
		DisplayName: "admin",
		Source:      RoleSourcePredefined,
		Permissions: []string{"*"},
		BindableAt:  []string{"organization"},
	}, false))
	if err != nil {
		t.Fatal(err)
	}
	var rm map[string]any
	if err := json.Unmarshal(rawR, &rm); err != nil {
		t.Fatal(err)
	}
	if _, hasSlug := rm["slug"]; hasSlug {
		t.Errorf("RoleResponse must not contain slug: %s", rawR)
	}
	if _, hasPerms := rm["permissions"]; !hasPerms {
		t.Errorf("built-in RBAC RoleResponse must include permissions: %s", rawR)
	}

	rawExtR, err := json.Marshal(roleResponse(RoleView{
		ID:          "admin",
		DisplayName: "admin",
		Source:      RoleSourcePredefined,
		BindableAt:  []string{"organization"},
	}, true))
	if err != nil {
		t.Fatal(err)
	}
	var extRM map[string]any
	if err := json.Unmarshal(rawExtR, &extRM); err != nil {
		t.Fatal(err)
	}
	if _, hasPerms := extRM["permissions"]; hasPerms {
		t.Errorf("external-authz RoleResponse must omit permissions: %s", rawExtR)
	}

	// MembershipResponse omits permissions when nil (external authorizer mode).
	rawExtM, err := json.Marshal(MembershipResponse{
		MemberID: mid,
		Status:   StatusActive,
		Bindings: []BindingResponse{},
	})
	if err != nil {
		t.Fatal(err)
	}
	var extMM map[string]any
	if err := json.Unmarshal(rawExtM, &extMM); err != nil {
		t.Fatal(err)
	}
	if _, hasPerms := extMM["permissions"]; hasPerms {
		t.Errorf("external-authz MembershipResponse must omit permissions: %s", rawExtM)
	}
}

func TestAuthorizerWithRolesRBAC404Matrix(t *testing.T) {
	snap, err := feed.ParseWithAuthorizer([]byte(`{
		"revision": 1,
		"deletion_grace": "30d",
		"authorizer": { "mode": "authzen", "roles_property": "roles" },
		"kinds": { "organization": { "list_permission": "organization:read" } },
		"roles": {
			"admin": { "bindable_at": ["organization"] },
			"viewer": { "bindable_at": ["organization"] }
		},
		"creator_role": "admin"
	}`), &feed.Authorizer{URL: "http://cerbos:3592", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !snap.ExternalAuthz() || !snap.ManagesRoles() {
		t.Fatal("expected authorizer + roles snapshot")
	}
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	NewHandler(NewStore(nil, nil), feed.Static(snap)).Mount(app)

	nodeID, bindingID, groupID, roleID := id.New(), id.New(), id.New(), id.New()

	// Custom-role mutations and permission catalog are disabled (404 NOT_FOUND) when authorizer is configured.
	disabled := []struct {
		method, path, body string
	}{
		{"POST", "/nodes/" + nodeID + "/roles", `{"display_name":"x","permissions":[],"bindable_at":["organization"]}`},
		{"PATCH", "/nodes/" + nodeID + "/roles/" + roleID, `{"display_name":"y"}`},
		{"DELETE", "/nodes/" + nodeID + "/roles/" + roleID, ""},
		{"GET", "/nodes/" + nodeID + "/permissions", ""},
	}
	for _, tc := range disabled {
		var rd io.Reader
		if tc.body != "" {
			rd = strings.NewReader(tc.body)
		}
		req := httptest.NewRequest(tc.method, tc.path, rd)
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		errObj, _ := body["error"].(map[string]any)
		if resp.StatusCode != 404 || errObj["code"] != "NOT_FOUND" {
			t.Errorf("%s %s: got %d %s, want 404 NOT_FOUND", tc.method, tc.path, resp.StatusCode, raw)
		}
	}

	// Predefined roles, bindings, and groups remain active when authorizer + roles are configured
	// (invalid query/body reaches input validation -> 422/400 instead of 404).
	active := []struct {
		method, path, body string
		wantStatus         int
	}{
		{"GET", "/nodes/" + nodeID + "/roles?all=maybe", "", 422},
		{"GET", "/nodes/" + nodeID + "/bindings?inherited=maybe", "", 422},
		{"POST", "/nodes/" + nodeID + "/bindings", `{}`, 422},
		{"PATCH", "/nodes/" + nodeID + "/bindings/" + bindingID, `{"role":null}`, 422},
		{"GET", "/nodes/" + nodeID + "/groups?limit=0", "", 422},
		{"POST", "/nodes/" + nodeID + "/groups", `not-json`, 400},
		{"PATCH", "/nodes/" + nodeID + "/groups/" + groupID, `not-json`, 400},
		{"GET", "/nodes/" + nodeID + "/groups/" + groupID + "/members?limit=0", "", 422},
		{"POST", "/nodes/" + nodeID + "/groups/" + groupID + "/members", `not-json`, 400},
	}
	for _, tc := range active {
		var rd io.Reader
		if tc.body != "" {
			rd = strings.NewReader(tc.body)
		}
		req := httptest.NewRequest(tc.method, tc.path, rd)
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.wantStatus {
			t.Errorf("%s %s: got %d %s, want %d (route must stay enabled when authorizer + roles are configured)", tc.method, tc.path, resp.StatusCode, raw, tc.wantStatus)
		}
	}
}

func TestMultiRootRolePermissionAndCustomRoleScoping(t *testing.T) {
	snap, err := feed.Parse([]byte(`{
		"revision": 1,
		"deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read", "creator_role": "org_admin" },
			"project": { "parent": "organization", "list_permission": "project:read" },
			"workspace": { "list_permission": "workspace:read", "creator_role": "ws_owner" },
			"board": { "parent": "workspace", "list_permission": "board:read" }
		},
		"roles": {
			"org_admin": { "bindable_at": ["organization", "project"], "permissions": ["*"] },
			"ws_owner": { "bindable_at": ["workspace", "board"], "permissions": ["*"] },
			"shared_viewer": { "bindable_at": ["project", "board"], "permissions": ["shared:read"] }
		},
		"custom_roles": { "permissions": {} },
		"permission_catalog": {
			"task:read": { "bindable_at": ["organization", "project"], "assignable": true },
			"card:read": { "bindable_at": ["board", "workspace"], "assignable": true },
			"shared:read": { "bindable_at": ["board", "project"], "assignable": true },
			"audit:read": { "bindable_at": [], "assignable": true }
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	// 1. listPredefinedRolesForNode with all=true on organization returns org_admin and shared_viewer (scoped to [project]), NOT ws_owner.
	orgRoles := listPredefinedRolesForNode(snap, "organization", true)
	if len(orgRoles) != 2 || orgRoles[0].ID != "org_admin" || orgRoles[1].ID != "shared_viewer" {
		t.Fatalf("org all roles = %+v, want [org_admin shared_viewer]", orgRoles)
	}
	if len(orgRoles[1].BindableAt) != 1 || orgRoles[1].BindableAt[0] != "project" {
		t.Fatalf("shared_viewer bindable_at under org = %v, want [project]", orgRoles[1].BindableAt)
	}

	// 2. getPredefinedRoleForRoot denies ws_owner under organization, accepts it under workspace.
	if _, ok := getPredefinedRoleForRoot(snap, "organization", "ws_owner"); ok {
		t.Fatal("ws_owner must not be visible under organization root")
	}
	if r, ok := getPredefinedRoleForRoot(snap, "organization", "shared_viewer"); !ok || len(r.BindableAt) != 1 || r.BindableAt[0] != "project" {
		t.Fatalf("shared_viewer under organization = %+v (%v)", r, ok)
	}
	if r, ok := getPredefinedRoleForRoot(snap, "workspace", "ws_owner"); !ok || len(r.BindableAt) != 2 {
		t.Fatalf("ws_owner under workspace = %+v (%v)", r, ok)
	}

	// 3. listPermissionsForRoot omits card:read under organization and scopes shared:read to [project].
	orgPerms := listPermissionsForRoot(snap, "organization")
	byName := map[string]PermissionView{}
	for _, p := range orgPerms {
		byName[p.Name] = p
	}
	if _, hasCard := byName["card:read"]; hasCard {
		t.Fatalf("organization permissions must omit card:read: %+v", orgPerms)
	}
	if _, hasTask := byName["task:read"]; !hasTask {
		t.Fatalf("organization permissions must include task:read: %+v", orgPerms)
	}
	if _, hasAudit := byName["audit:read"]; !hasAudit {
		t.Fatalf("organization permissions must include unconstrained audit:read: %+v", orgPerms)
	}
	if sh, ok := byName["shared:read"]; !ok || len(sh.BindableAt) != 1 || sh.BindableAt[0] != "project" {
		t.Fatalf("shared:read under organization = %+v (%v)", sh, ok)
	}

	// 4. validateCustomRoleFields rejects foreign-tree kinds and foreign-tree permissions.
	if _, _, err := validateCustomRoleFields(snap, "organization", []string{"board"}, []string{"audit:read"}); err == nil {
		t.Fatal("expected error when binding organization custom role at board")
	}
	if _, _, err := validateCustomRoleFields(snap, "organization", []string{"project"}, []string{"card:read"}); err == nil {
		t.Fatal("expected error when assigning workspace-only card:read to organization custom role")
	}
	kinds, perms, err := validateCustomRoleFields(snap, "organization", []string{"project"}, []string{"task:read", "shared:read", "audit:read"})
	if err != nil || len(kinds) != 1 || kinds[0] != "project" || len(perms) != 3 {
		t.Fatalf("valid organization custom role failed: kinds=%v perms=%v err=%v", kinds, perms, err)
	}

	// 5. collidesWithPredefinedRole only checks predefined roles in the root's own subtree.
	if collidesWithPredefinedRole(snap, "organization", "ws_owner") {
		t.Fatal("ws_owner from another tree should not collide under organization")
	}
	if !collidesWithPredefinedRole(snap, "organization", "org_admin") {
		t.Fatal("org_admin should collide under organization")
	}
}
