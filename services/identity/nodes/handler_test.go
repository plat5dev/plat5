package nodes

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"

	apierrors "github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/auditx"
	"github.com/plat5dev/plat5/identity/internal/id"
)

func (e *env) app() *fiber.App {
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	NewHandler(e.store, feed.Static(e.snap)).Mount(app)
	return app
}

func call(t *testing.T, app *fiber.App, method, path, body string) (int, map[string]any, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	return resp.StatusCode, out, resp.Header.Get(auditx.Header)
}

func errorCode(body map[string]any) string {
	e, _ := body["error"].(map[string]any)
	code, _ := e["code"].(string)
	return code
}

func TestRoutes(t *testing.T) {
	e := setup(t)
	app := e.app()
	org := e.create(nil, "organization", "Gruow")
	folder := e.create(org, "folder", "Apps")
	project := e.create(folder, "project", "Web")

	status, body, _ := call(t, app, "GET", "/nodes/"+project.ID, "")
	if status != 200 || body["slug"] != "web" || body["parent_id"] != folder.ID || body["root_id"] != org.ID || body["deleted_at"] != nil ||
		body["purge_after"] != nil || body["status"] != "active" || body["display_name"] != "Web" {
		t.Fatalf("get: %d %v", status, body)
	}
	if _, ok := body["deletion_id"]; ok {
		t.Fatal("deletion_id is internal")
	}
	if _, ok := body["rate_limit_tier"]; ok {
		t.Fatal("rate_limit_tier is a root sub-resource, not a node field")
	}
	// Root-only rate-limit-tier sub-resource.
	if status, body, _ := call(t, app, "GET", "/nodes/"+org.ID+"/rate-limit-tier", ""); status != 200 || body["rate_limit_tier"] != nil {
		t.Fatalf("get default tier: %d %v", status, body)
	}
	if status, body, details := call(t, app, "PATCH", "/nodes/"+org.ID+"/rate-limit-tier", `{"rate_limit_tier":"enterprise"}`); status != 200 || body["rate_limit_tier"] != "enterprise" || details != `{"rate_limit_tier":{"from":null,"to":"enterprise"}}` {
		t.Fatalf("patch tier: %d %v %s", status, body, details)
	}
	if status, body, _ := call(t, app, "GET", "/nodes/"+org.ID+"/rate-limit-tier", ""); status != 200 || body["rate_limit_tier"] != "enterprise" {
		t.Fatalf("get updated tier: %d %v", status, body)
	}
	if status, body, _ := call(t, app, "GET", "/nodes/"+project.ID+"/rate-limit-tier", ""); status != 404 || errorCode(body) != "NOT_FOUND" {
		t.Fatalf("get tier on child: %d %v", status, body)
	}
	if status, body, _ := call(t, app, "PATCH", "/nodes/"+project.ID+"/rate-limit-tier", `{"rate_limit_tier":"pro"}`); status != 404 || errorCode(body) != "NOT_FOUND" {
		t.Fatalf("patch tier on child: %d %v", status, body)
	}
	ancestors, _ := json.Marshal(body["ancestors"])
	want := `[{"display_name":"Gruow","id":"` + org.ID + `","kind":"organization","slug":"gruow"},{"display_name":"Apps","id":"` + folder.ID + `","kind":"folder","slug":"apps"}]`
	if string(ancestors) != want {
		t.Fatalf("ancestors: %s", ancestors)
	}
	if _, body, _ := call(t, app, "GET", "/nodes/"+org.ID, ""); fmt.Sprint(body["ancestors"]) != "[]" {
		t.Fatalf("a root's ancestors: %v", body["ancestors"])
	}
	for _, missing := range []string{id.New(), "gruow", strings.ToUpper(org.ID)} {
		if status, body, _ := call(t, app, "GET", "/nodes/"+missing, ""); status != 404 || errorCode(body) != "NOT_FOUND" {
			t.Fatalf("get %s: %d %v", missing, status, body)
		}
	}

	status, body, details := call(t, app, "PATCH", "/nodes/"+project.ID, `{"display_name":"Website"}`)
	if status != 200 || body["display_name"] != "Website" || details != `{"display_name":{"from":"Web","to":"Website"}}` {
		t.Fatalf("patch: %d %v %s", status, body, details)
	}
	for _, bad := range []string{`{"display_name":""}`, `{}`} {
		if status, body, _ := call(t, app, "PATCH", "/nodes/"+project.ID, bad); status != 422 || errorCode(body) != "VALIDATION_ERROR" {
			t.Fatalf("patch %s: %d %v", bad, status, body)
		}
	}

	status, _, details = call(t, app, "DELETE", "/nodes/"+org.ID, "")
	if status != 204 || details != `{"status":{"from":"active","to":"deleted"}}` {
		t.Fatalf("delete: %d %s", status, details)
	}
	if status, _, details := call(t, app, "DELETE", "/nodes/"+org.ID, ""); status != 204 || details != "" {
		t.Fatalf("delete again: %d %s", status, details)
	}
	if status, body, _ := call(t, app, "POST", "/nodes/"+project.ID+"/restore", ""); status != 409 || errorCode(body) != "PARENT_DELETED" {
		t.Fatalf("restore under deleted parent: %d %v", status, body)
	}
	status, body, _ = call(t, app, "GET", "/nodes/"+org.ID, "")
	if status != 200 || body["status"] != "deleted" || body["deleted_at"] == nil || body["purge_after"] == nil {
		t.Fatalf("get deleted: %d %v", status, body)
	}
	status, body, _ = call(t, app, "POST", "/nodes/"+org.ID+"/restore", "")
	if status != 200 || body["status"] != "active" {
		t.Fatalf("restore: %d %v", status, body)
	}
	if status, _, details := call(t, app, "POST", "/nodes/"+org.ID+"/restore", ""); status != 200 || details != "" {
		t.Fatalf("restore live: %d %s", status, details)
	}
	if status, body, _ := call(t, app, "POST", "/nodes/"+org.ID+"/release-slug", ""); status != 409 || errorCode(body) != "SLUG_NOT_RELEASABLE" {
		t.Fatalf("release a live slug: %d %v", status, body)
	}

	status, body, _ = call(t, app, "GET", "/nodes?kind=project&limit=10", "")
	if status != 200 || body["has_more"] != false || len(body["nodes"].([]any)) != 1 {
		t.Fatalf("list: %d %v", status, body)
	}
	if n := body["nodes"].([]any)[0].(map[string]any); len(n["ancestors"].([]any)) != 2 {
		t.Fatalf("listed nodes carry ancestors: %v", n)
	}
	for _, bad := range []string{"?status=gone", "?starting_after=m_" + id.New(), "?limit=0"} {
		if status, _, _ := call(t, app, "GET", "/nodes"+bad, ""); status != 422 {
			t.Fatalf("list %s: %d", bad, status)
		}
	}
}

// The tree lock: a create racing a delete either lands before it and is
// deleted with it, or after it and is refused. Never live under a deleted node.
func TestCreatesRacingADelete(t *testing.T) {
	e := setup(t)
	org := e.create(nil, "organization", "Gruow")
	folder := e.create(org, "folder", "Apps")

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.store.Create(e.ctx, e.snap, CreateInput{ParentID: folder.ID, Kind: "project", DisplayName: "P"})
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.delete(org)
	}()
	wg.Wait()

	if n := e.count(`
		SELECT count(*) FROM nodes c JOIN nodes p ON p.id = c.parent_id
		WHERE c.status = 'active' AND p.status <> 'active'`); n != 0 {
		t.Fatalf("%d live nodes under deleted parents", n)
	}
	if n := e.count(`SELECT count(DISTINCT slug) FROM nodes WHERE parent_id = $1`, folder.ID); n != e.count(`SELECT count(*) FROM nodes WHERE parent_id = $1`, folder.ID) {
		t.Fatal("generated slugs collided")
	}
}

func TestPlanCountsRoute(t *testing.T) {
	e := setup(t)
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	NewHandler(e.store, feed.Static(e.snap)).MountInternal(app)
	org := e.create(nil, "organization", "Gruow")
	f := e.create(org, "folder", "Apps")
	status, body, _ := call(t, app, "POST", "/plan", `{"kinds": ["folder"]}`)
	want := fmt.Sprint(map[string]any{"kinds": map[string]any{"folder": map[string]any{"nodes": 1.0, "sample": []any{f.ID}}}})
	if status != 200 || fmt.Sprint(body) != want {
		t.Fatalf("plan: %d %v", status, body)
	}
	if status, _, _ := call(t, app, "POST", "/plan", `{"kinds": [""]}`); status != 422 {
		t.Fatalf("empty kind: %d", status)
	}
}

func TestSetRateLimitTierRejectsUnknownAndInvalidTiersWith422(t *testing.T) {
	snap := snapshot(t, "30d", baseKinds)
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	NewHandler(NewStore(nil), feed.Static(snap)).Mount(app)
	orgID := id.New()

	for _, tc := range []struct {
		name string
		body string
	}{
		{"unknown_tier", `{"rate_limit_tier":"gold"}`},
		{"invalid_format", `{"rate_limit_tier":"Enterprise!"}`},
		{"missing_field", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body, _ := call(t, app, "PATCH", "/nodes/"+orgID+"/rate-limit-tier", tc.body)
			if status != 422 || errorCode(body) != "VALIDATION_ERROR" {
				t.Fatalf("%s: got %d %v, want 422 VALIDATION_ERROR", tc.name, status, body)
			}
		})
	}
}
