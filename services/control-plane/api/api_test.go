package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/plat5dev/plat5/control-plane/api"
	"github.com/plat5dev/plat5/control-plane/auth"
	"github.com/plat5dev/plat5/control-plane/db"
	"github.com/plat5dev/plat5/control-plane/feed"
	"github.com/plat5dev/plat5/control-plane/store"
	"github.com/plat5dev/plat5/pkg/config"
)

func testEnv(t *testing.T) (*api.Server, http.Handler, http.Handler) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("cp_test_%d", time.Now().UnixNano())
	pool, err := db.ConnectSchema(ctx, dsn, schema)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	if err := db.MigrateSchema(ctx, pool, schema); err != nil {
		pool.Close()
		t.Fatalf("migrate test schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
		pool.Close()
	})
	st := store.New(pool)
	srv := &api.Server{
		Store:        st,
		Feed:         feed.New(0),
		Counts:       config.NoCounts{},
		Auth:         auth.New("test-token", nil),
		LongPollWait: 100 * time.Millisecond,
	}
	return srv, srv.PublicHandler(), srv.InternalHandler()
}

func TestApplyFeedsStatusAndRevisions(t *testing.T) {
	_, pub, internal := testEnv(t)

	doReq := func(h http.Handler, method, path string, body any, token string) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Unauthenticated /config -> 401; /schema -> 200.
	if rr := doReq(pub, "GET", "/config", nil, ""); rr.Code != 401 {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
	if rr := doReq(pub, "GET", "/schema", nil, ""); rr.Code != 200 {
		t.Fatalf("expected 200 on /schema, got %d", rr.Code)
	}

	// Before first apply: feeds return 404.
	for _, feedPath := range []string{"/internal/gateway", "/internal/identity", "/internal/services"} {
		if rr := doReq(internal, "GET", feedPath, nil, ""); rr.Code != 404 {
			t.Fatalf("%s before apply: expected 404, got %d", feedPath, rr.Code)
		}
	}

	cfg := map[string]any{
		"kinds": map[string]any{
			"organization": map[string]any{
				"path":            "/orgs/{organization}",
				"list_permission": "organization:read",
			},
		},
		"roles": map[string]any{
			"admin": map[string]any{
				"bindable_at": []any{"organization"},
				"permissions": []any{"*"},
			},
		},
		"creator_role": "admin",
		"identity":     true,
		"audit":        true,
		"services": map[string]any{
			"api": map[string]any{
				"url": "http://api:3000",
				"scopes": map[string]any{
					"organization": map[string]any{
						"upstream_prefix": "/orgs/{organization.id}",
						"routes": []any{
							map[string]any{
								"path":    "/widgets",
								"methods": map[string]any{"GET": map[string]any{"permissions": "organization:read"}},
							},
						},
					},
				},
			},
		},
	}

	// Dry run returns plan + services.
	rr := doReq(pub, "POST", "/apply?dry_run=true", cfg, "test-token")
	if rr.Code != 200 {
		t.Fatalf("dry_run expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	// Apply without expect -> 422.
	if rr := doReq(pub, "POST", "/apply", cfg, "test-token"); rr.Code != 422 {
		t.Fatalf("apply without expect: expected 422, got %d", rr.Code)
	}

	// Apply with expect.revision=0 -> 200, revision=1.
	cfg["expect"] = map[string]any{"revision": 0}
	rr = doReq(pub, "POST", "/apply", cfg, "test-token")
	if rr.Code != 200 {
		t.Fatalf("apply expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var applied struct {
		Revision int64 `json:"revision"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &applied)
	if applied.Revision != 1 {
		t.Fatalf("expected revision 1, got %d", applied.Revision)
	}

	// Stale expect.revision=0 -> 409 PLAN_STALE.
	if rr := doReq(pub, "POST", "/apply", cfg, "test-token"); rr.Code != 409 {
		t.Fatalf("stale apply expected 409, got %d", rr.Code)
	}

	// All 3 internal feeds serve revision 1; gateway & identity reports show in /status.
	if rr := doReq(internal, "GET", "/internal/gateway?replica=gw-1&loaded=1", nil, ""); rr.Code != 200 {
		t.Fatalf("gateway feed expected 200, got %d", rr.Code)
	}
	if rr := doReq(internal, "GET", "/internal/identity?replica=id-1&loaded=0&refused=1&reason=missing+AUTHORIZER_URL", nil, ""); rr.Code != 200 {
		t.Fatalf("identity feed expected 200, got %d", rr.Code)
	}
	svcFeed := doReq(internal, "GET", "/internal/services", nil, "")
	if svcFeed.Code != 200 {
		t.Fatalf("services feed expected 200, got %d", svcFeed.Code)
	}
	var svcBody map[string]any
	_ = json.Unmarshal(svcFeed.Body.Bytes(), &svcBody)
	if svcBody["revision"] != float64(1) {
		t.Fatalf("expected services feed revision 1, got %v", svcBody["revision"])
	}
	if _, ok := svcBody["services"].(map[string]any)["api"]; !ok {
		t.Fatalf("expected api in services feed: %+v", svcBody)
	}

	// Long-poll after=1 returns 204 after wait.
	if rr := doReq(internal, "GET", "/internal/services?after=1", nil, ""); rr.Code != 204 {
		t.Fatalf("long-poll after=1 expected 204, got %d", rr.Code)
	}

	// GET /status reports both gateway and identity replicas including refusal reason.
	stRR := doReq(pub, "GET", "/status", nil, "test-token")
	if stRR.Code != 200 {
		t.Fatalf("status expected 200, got %d", stRR.Code)
	}
	var stBody map[string]any
	_ = json.Unmarshal(stRR.Body.Bytes(), &stBody)
	idReps := stBody["identity"].([]any)
	if len(idReps) != 1 || idReps[0].(map[string]any)["refused"].(map[string]any)["reason"] != "missing AUTHORIZER_URL" {
		t.Fatalf("unexpected identity replica status: %+v", idReps)
	}
}
