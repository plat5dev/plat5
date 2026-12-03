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
