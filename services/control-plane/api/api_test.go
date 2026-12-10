package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/plat5dev/plat5/control-plane/api"
	"github.com/plat5dev/plat5/control-plane/auth"
	"github.com/plat5dev/plat5/control-plane/db"
	"github.com/plat5dev/plat5/control-plane/feed"
	"github.com/plat5dev/plat5/control-plane/store"
	cfgauth "github.com/plat5dev/plat5/pkg/config/auth"
	"github.com/plat5dev/plat5/pkg/config/plan"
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
		Counts:       plan.NoCounts{},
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
		"tenancy": map[string]any{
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
		},
		"identity": true,
		"audit":    true,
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

func TestHardeningExpectMultiReplicaSpinAndEnvelopes(t *testing.T) {
	srv, pub, internal := testEnv(t)

	doRaw := func(h http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 401 includes WWW-Authenticate and security headers.
	rr401 := doRaw(pub, "GET", "/config", "", "")
	if rr401.Code != 401 || rr401.Header().Get("WWW-Authenticate") == "" || rr401.Header().Get("Cache-Control") != "no-store" || rr401.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected 401 headers: code=%d headers=%v", rr401.Code, rr401.Header())
	}

	// 404 and 405 return Plat5 JSON envelopes (not net/http plain text).
	rr404 := doRaw(pub, "GET", "/does-not-exist", "", "test-token")
	if rr404.Code != 404 || !strings.Contains(rr404.Body.String(), `"NOT_FOUND"`) {
		t.Fatalf("expected JSON NOT_FOUND 404, got %d: %s", rr404.Code, rr404.Body.String())
	}
	rr405 := doRaw(pub, "DELETE", "/schema", "", "test-token")
	if rr405.Code != 405 || !strings.Contains(rr405.Body.String(), `"METHOD_NOT_ALLOWED"`) {
		t.Fatalf("expected JSON METHOD_NOT_ALLOWED 405, got %d: %s", rr405.Code, rr405.Body.String())
	}

	// Malformed JSON does not leak raw Go error strings.
	rrBad := doRaw(pub, "POST", "/apply", `{"broken":`, "test-token")
	if rrBad.Code != 400 || strings.Contains(rrBad.Body.String(), "unexpected EOF") {
		t.Fatalf("expected sanitized 400 JSON error, got %d: %s", rrBad.Code, rrBad.Body.String())
	}

	// expect: null and expect: {} MUST be rejected (422) on apply, but ignored on dry_run=true.
	baseCfg := `{"tenancy":{"kinds":{"organization":{"path":"/orgs/{organization}","list_permission":"organization:read"}},"roles":{"admin":{"bindable_at":["organization"],"permissions":["*"]}},"creator_role":"admin"}`
	for _, badExpect := range []string{`,"expect":null}`, `,"expect":{}}`, `,"expect":{"revision":-1}}`} {
		rr := doRaw(pub, "POST", "/apply", baseCfg+badExpect, "test-token")
		if rr.Code != 422 {
			t.Fatalf("bad expect %s: expected 422, got %d: %s", badExpect, rr.Code, rr.Body.String())
		}
	}
	if rr := doRaw(pub, "POST", "/apply?dry_run=true", baseCfg+`,"expect":null}`, "test-token"); rr.Code != 200 {
		t.Fatalf("dry_run=true must ignore expect:null, got %d: %s", rr.Code, rr.Body.String())
	}

	// Apply revision 1, then simulate Replica B whose local Feed head is still 0 (lagging behind DB rev 1).
	if rr := doRaw(pub, "POST", "/apply", baseCfg+`,"expect":{"revision":0}}`, "test-token"); rr.Code != 200 {
		t.Fatalf("apply rev 1 failed: %d %s", rr.Code, rr.Body.String())
	}
	replicaB := &api.Server{
		Store:        srv.Store,
		Feed:         feed.New(0), // stale head = 0 while DB has revision 1
		Counts:       srv.Counts,
		Auth:         srv.Auth,
		LongPollWait: 80 * time.Millisecond,
	}
	start := time.Now()
	rrPoll := doRaw(replicaB.InternalHandler(), "GET", "/internal/gateway?after=1", "", "")
	elapsed := time.Since(start)
	if rrPoll.Code != 204 || elapsed < 50*time.Millisecond {
		t.Fatalf("multi-replica ?after=1 must wait and return 204 (not 0ms spin 200): code=%d elapsed=%v", rrPoll.Code, elapsed)
	}
	if replicaB.Feed.Head() != 1 {
		t.Fatalf("replicaB feed must observe rev=1 after DB read, got %d", replicaB.Feed.Head())
	}

	// Draining flips /health/ready to 503.
	var draining atomic.Bool
	srv.Draining = &draining
	if rr := doRaw(internal, "GET", "/health/ready", "", ""); rr.Code != 200 {
		t.Fatalf("expected 200 ready, got %d", rr.Code)
	}
	draining.Store(true)
	if rr := doRaw(internal, "GET", "/health/ready", "", ""); rr.Code != 503 {
		t.Fatalf("expected 503 while draining, got %d", rr.Code)
	}
}

func TestYAMLAliasBombRejectedWith400(t *testing.T) {
	srv := &api.Server{
		Auth: auth.New("test-token", nil),
	}
	pub := srv.PublicHandler()

	// 1. Multi-alias bomb: &a payload + 1000 *a references.
	var sb strings.Builder
	sb.WriteString("a: &a ")
	sb.WriteString(strings.Repeat("x", 4096))
	sb.WriteString("\nrefs:\n")
	for range 1000 {
		sb.WriteString("  - *a\n")
	}
	// 2. Exponential billion-laughs nested alias bomb.
	billionLaughs := strings.Join([]string{
		"a: &a [lol, lol, lol, lol, lol, lol, lol, lol, lol, lol]",
		"b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]",
		"c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]",
		"d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]",
		"e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]",
		"f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]",
	}, "\n")
	// 3. Standalone anchor without alias must also be rejected.
	anchorOnly := "kinds: &k\n  organization:\n    path: /orgs/{organization}\n"

	for name, body := range map[string]string{
		"1000_alias_refs": sb.String(),
		"billion_laughs":  billionLaughs,
		"anchor_only":     anchorOnly,
	} {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()

			req := httptest.NewRequest(http.MethodPost, "/apply?dry_run=true", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/yaml")
			req.Header.Set("Authorization", "Bearer test-token")
			rr := httptest.NewRecorder()
			pub.ServeHTTP(rr, req)

			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), `"INVALID_REQUEST"`) {
				t.Fatalf("want 400 INVALID_REQUEST, got %d: %s", rr.Code, rr.Body.String())
			}
			if elapsed > 500*time.Millisecond {
				t.Fatalf("YAML bomb rejection took too long: %v", elapsed)
			}
			if allocDelta := after.TotalAlloc - before.TotalAlloc; allocDelta > 16<<20 {
				t.Fatalf("YAML bomb allocated too much memory: %d bytes", allocDelta)
			}
		})
	}

	// Normal YAML without anchors/aliases still decodes cleanly (hits 422 schema check, not 400).
	req := httptest.NewRequest(http.MethodPost, "/apply?dry_run=true", strings.NewReader("tenancy: {}\n"))
	req.Header.Set("Content-Type", "application/yaml")
	req.Header.Set("Authorization", "Bearer test-token")
	rr := httptest.NewRecorder()
	pub.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("valid YAML without anchors should reach schema validation (422), got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestHealthReadyGatesOnJWKSWhenOIDCOnly(t *testing.T) {
	srv, _, _ := testEnv(t)

	oidcCfg, errs, err := cfgauth.ParseControlPlaneAuth([]byte(`
issuers:
  - name: okta
    issuer: https://issuer.example.invalid
    audiences: [plat5-control-plane]
    rules:
      - access: apply
        claims:
          role: ["admin"]
`))
	if err != nil || len(errs) > 0 {
		t.Fatalf("parse oidc cfg: errs=%v err=%v", errs, err)
	}

	checkReady := func(a *auth.Authenticator) *httptest.ResponseRecorder {
		s := &api.Server{
			Store: srv.Store,
			Feed:  srv.Feed,
			Auth:  a,
		}
		req := httptest.NewRequest(http.MethodGet, "/health/ready", nil)
		rr := httptest.NewRecorder()
		s.InternalHandler().ServeHTTP(rr, req)
		return rr
	}

	// 1. OIDC-only without loaded JWKS MUST report 503 unhealthy (postgres_ready=true, jwks_ready=false).
	rrUnloaded := checkReady(auth.New("", oidcCfg))
	if rrUnloaded.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rrUnloaded.Body.String(), `"postgres_ready":true`) ||
		!strings.Contains(rrUnloaded.Body.String(), `"jwks_ready":false`) {
		t.Fatalf("OIDC-only without JWKS must return 503, got %d: %s", rrUnloaded.Code, rrUnloaded.Body.String())
	}

	// 2. OIDC + ADMIN_TOKEN fallback still reports 200 ready even before JWKS loads.
	rrHybrid := checkReady(auth.New("break-glass-token", oidcCfg))
	if rrHybrid.Code != http.StatusOK || !strings.Contains(rrHybrid.Body.String(), `"jwks_ready":false`) {
		t.Fatalf("OIDC + ADMIN_TOKEN must return 200 with jwks_ready:false, got %d: %s", rrHybrid.Code, rrHybrid.Body.String())
	}

	// 3. OIDC-only with loaded JWKS reports 200 ready.
	loadedAuth := auth.NewWithStaticJWKS("", oidcCfg, map[string]jose.JSONWebKeySet{
		"https://issuer.example.invalid": {Keys: []jose.JSONWebKey{{KeyID: "k1"}}},
	})
	rrLoaded := checkReady(loadedAuth)
	if rrLoaded.Code != http.StatusOK || !strings.Contains(rrLoaded.Body.String(), `"jwks_ready":true`) {
		t.Fatalf("OIDC-only with loaded JWKS must return 200, got %d: %s", rrLoaded.Code, rrLoaded.Body.String())
	}
}

func TestApplyRevisionWakesPeerReplicaViaPGListen(t *testing.T) {
	srv, pub, _ := testEnv(t)
	dsn := os.Getenv("TEST_DATABASE_URL")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Peer replica with its own Feed + LISTEN subscription on plat5_config_head.
	peerPool, err := db.ConnectSchema(ctx, dsn, "public")
	if err != nil {
		t.Fatalf("peer pool: %v", err)
	}
	defer peerPool.Close()

	peerFeed := feed.New(0).WithListen(peerPool, store.ConfigHeadNotifyChannel)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		peerFeed.Follow(ctx, srv.Store, nil)
	}()
	defer func() {
		cancel()
		wg.Wait()
	}()

	time.Sleep(100 * time.Millisecond) // allow LISTEN to subscribe
	woke := make(chan bool, 1)
	go func() {
		woke <- peerFeed.WaitPast(ctx, 0, 3*time.Second)
	}()
	time.Sleep(25 * time.Millisecond)

	body := `{"tenancy":{"kinds":{"organization":{"path":"/orgs/{organization}","list_permission":"organization:read"}},"roles":{"admin":{"bindable_at":["organization"],"permissions":["*"]}},"creator_role":"admin"},"expect":{"revision":0}}`
	start := time.Now()
	req := httptest.NewRequest(http.MethodPost, "/apply", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-token")
	rr := httptest.NewRecorder()
	pub.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("apply failed: %d %s", rr.Code, rr.Body.String())
	}

	select {
	case ok := <-woke:
		if !ok || peerFeed.Head() != 1 {
			t.Fatalf("peerFeed woke=%v head=%d, want true / 1", ok, peerFeed.Head())
		}
		if elapsed := time.Since(start); elapsed >= 750*time.Millisecond {
			t.Fatalf("peer replica took too long to wake via PG NOTIFY (expected <PollInterval): %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for peer replica PG LISTEN wakeup")
	}
}
