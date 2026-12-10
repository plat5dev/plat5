package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/members"
	"github.com/plat5dev/plat5/identity/middleware"
	"github.com/plat5dev/plat5/identity/nodes"
	"github.com/plat5dev/plat5/identity/rbac"
	"github.com/plat5dev/plat5/internal/svc/signing"
	"github.com/plat5dev/plat5/internal/svc/telemetry"
)

var fiberParamRe = regexp.MustCompile(`:([a-zA-Z0-9_]+)`)
var manifestParamRe = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)

func canonicalizeRoutePattern(p string) string {
	p = fiberParamRe.ReplaceAllString(p, "{}")
	p = manifestParamRe.ReplaceAllString(p, "{}")
	return p
}

func TestInternalRoutesManifestMatchesMountedPublicRoutes(t *testing.T) {
	// 1. Fetch manifest via /internal/routes.
	manifestApp := fiber.New()
	manifestApp.Get("/internal/routes", serveRouteManifest)
	resp, err := manifestApp.Test(httptest.NewRequest("GET", "/internal/routes", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var m RouteManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Service != "identity" {
		t.Fatalf("service = %q, want identity", m.Service)
	}

	// 2. Build the real public app and collect every mounted (METHOD, canonical path).
	src := &feed.Source{}
	app := newPublicApp(
		nil,
		nodes.NewHandler(nil, src),
		members.NewHandler(nil, src),
		rbac.NewHandler(nil, src),
		nil,
		false,
	)

	mounted := map[string]bool{}
	for _, rt := range app.GetRoutes(true) {
		if rt.Method == fiber.MethodHead || rt.Method == fiber.MethodOptions || rt.Method == "USE" {
			continue
		}
		mounted[rt.Method+" "+canonicalizeRoutePattern(rt.Path)] = true
	}

	manifestRoutes := map[string]bool{}
	for _, entry := range m.Routes {
		cp := canonicalizeRoutePattern(entry.Path)
		for _, method := range entry.Methods {
			key := method + " " + cp
			if manifestRoutes[key] {
				t.Errorf("duplicate route in manifest: %s (%s)", method, entry.Path)
			}
			manifestRoutes[key] = true
		}
	}

	var extraMounted, extraManifest []string
	for k := range mounted {
		if !manifestRoutes[k] {
			extraMounted = append(extraMounted, k)
		}
	}
	for k := range manifestRoutes {
		if !mounted[k] {
			extraManifest = append(extraManifest, k)
		}
	}
	sort.Strings(extraMounted)
	sort.Strings(extraManifest)
	if len(extraMounted) > 0 {
		t.Errorf("mounted public routes missing from identityRouteManifest: %v", extraMounted)
	}
	if len(extraManifest) > 0 {
		t.Errorf("identityRouteManifest entries not mounted on public app: %v", extraManifest)
	}
}

func TestPublicAppSignatureVerificationMiddleware(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opPub, opPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	custSigner, err := signing.NewSignerFromSeed(signing.PlaneCustomer, base64.RawURLEncoding.EncodeToString(priv.Seed()), "gw-1")
	if err != nil {
		t.Fatal(err)
	}
	opSigner, err := signing.NewSignerFromSeed(signing.PlaneOperator, base64.RawURLEncoding.EncodeToString(opPriv.Seed()), "op-1")
	if err != nil {
		t.Fatal(err)
	}
	verifier := signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys:        map[string]ed25519.PublicKey{"gw-1": pub},
		OperatorKeys:        map[string]ed25519.PublicKey{"op-1": opPub},
		ExpectedAuthorities: []string{"identity.internal:3000"},
		RequireBodyDigest:   true,
	})

	snap, err := feed.Parse([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": { "organization": { "list_permission": "organization:read" } },
		"roles": { "admin": { "permissions": ["*"], "bindable_at": ["organization"] } },
		"creator_role": "admin"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	src := feed.Static(snap)
	app := newPublicApp(
		nil,
		nodes.NewHandler(nil, src),
		members.NewHandler(nil, src),
		rbac.NewHandler(nil, src),
		verifier,
		true,
	)

	// Unsigned request must be rejected with 401 UNAUTHORIZED.
	req := httptest.NewRequest(http.MethodGet, "/users?issuer=&subject=", nil)
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned request: got %d, want 401", resp.StatusCode)
	}

	emptyDigest := signing.ContentDigest(nil)

	// Signed empty-body request WITHOUT Content-Digest MUST be rejected with 401.
	missingDigestReq := httptest.NewRequest(http.MethodGet, "http://identity.internal:3000/nodes/01n/roles?all=bogus", nil)
	missingDigestReq.Host = "identity.internal:3000"
	missingDigestReq.Header.Set("X-Request-ID", "req-no-digest")
	missingDigestReq.Header.Set(signing.HeaderName, custSigner.Sign(time.Now().Unix(), missingDigestReq.Host, http.MethodGet, "/nodes/01n/roles?all=bogus", "req-no-digest", "", nil))
	respNoDigest, err := app.Test(missingDigestReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoDigest.Body.Close()
	if respNoDigest.StatusCode != http.StatusUnauthorized {
		t.Fatalf("empty-body request without Content-Digest: got %d, want 401", respNoDigest.StatusCode)
	}

	// Customer-plane signature hitting an operator-only route MUST be rejected with 403 FORBIDDEN!
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/nodes?status=bogus"},
		{http.MethodPost, "/nodes/01n/members"},
		{http.MethodGet, "/nodes/01n/rate-limit-tier"},
		{http.MethodPatch, "/nodes/01n/rate-limit-tier"},
		{http.MethodPost, "/nodes/01n/release-slug"},
		{http.MethodGet, "/users?issuer=&subject="},
		{http.MethodPatch, "/users/01u/status"},
		{http.MethodGet, "/users/01u/rate-limit-tier"},
		{http.MethodPatch, "/users/01u/rate-limit-tier"},
		{http.MethodGet, "/users/01u/idp-links"},
		{http.MethodPost, "/users/01u/idp-links"},
		{http.MethodDelete, "/users/01u/idp-links/01l"},
		{http.MethodGet, "/members/01m/user"},
	} {
		custReq := httptest.NewRequest(tc.method, "http://identity.internal:3000"+tc.path, nil)
		custReq.Host = "identity.internal:3000"
		custReq.Header.Set("X-Request-ID", "req-op-block")
		custReq.Header.Set(signing.ContentDigestHeader, emptyDigest)
		custReq.Header.Set(signing.HeaderName, custSigner.Sign(time.Now().Unix(), custReq.Host, tc.method, tc.path, "req-op-block", emptyDigest, nil))
		r, err := app.Test(custReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("customer signature on operator-only %s %s: got %d, want 403", tc.method, tc.path, r.StatusCode)
		}
	}

	// Operator-plane signature on operator-only route passes middleware and reaches handler (422 missing issuer).
	opReq := httptest.NewRequest(http.MethodGet, "http://identity.internal:3000/users?issuer=&subject=", nil)
	opReq.Host = "identity.internal:3000"
	opReq.Header.Set("X-Request-ID", "req-sig-1")
	opReq.Header.Set(signing.ContentDigestHeader, emptyDigest)
	opReq.Header.Set(signing.HeaderName, opSigner.Sign(time.Now().Unix(), opReq.Host, http.MethodGet, "/users?issuer=&subject=", "req-sig-1", emptyDigest, nil))
	resp2, err := app.Test(opReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("operator signed request: got %d, want 422 (passed signature+plane check into handler)", resp2.StatusCode)
	}
	if got := resp2.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}

	// Customer-plane signature on a customer route passes middleware and reaches handler (422 bad ?all=).
	custOK := httptest.NewRequest(http.MethodGet, "http://identity.internal:3000/nodes/01n/roles?all=bogus", nil)
	custOK.Host = "identity.internal:3000"
	custOK.Header.Set("X-Request-ID", "req-cust-1")
	custOK.Header.Set(signing.ContentDigestHeader, emptyDigest)
	custOK.Header.Set(signing.HeaderName, custSigner.Sign(time.Now().Unix(), custOK.Host, http.MethodGet, "/nodes/01n/roles?all=bogus", "req-cust-1", emptyDigest, nil))
	resp3, err := app.Test(custOK)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("customer signed customer route: got %d, want 422", resp3.StatusCode)
	}

	// Customer-plane signature WITHOUT X-Plat5-Member-Id on ListChildren or ceiling-checked
	// kind-scoped write MUST fail closed with 403 FORBIDDEN!
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/nodes/01n/children/organization", ""},
		{http.MethodPost, "/nodes/01n/bindings", `{"member_id":"01m","role":"admin"}`},
	} {
		var bodyReader io.Reader
		digest := emptyDigest
		if tc.body != "" {
			bodyReader = strings.NewReader(tc.body)
			digest = signing.ContentDigest([]byte(tc.body))
		}
		fcReq := httptest.NewRequest(tc.method, "http://identity.internal:3000"+tc.path, bodyReader)
		fcReq.Host = "identity.internal:3000"
		if tc.body != "" {
			fcReq.Header.Set("Content-Type", "application/json")
		}
		fcReq.Header.Set(signing.ContentDigestHeader, digest)
		fcReq.Header.Set("X-Request-ID", "req-fc-1")
		fcReq.Header.Set(signing.HeaderName, custSigner.Sign(time.Now().Unix(), fcReq.Host, tc.method, tc.path, "req-fc-1", digest, nil))
		rFC, err := app.Test(fcReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = rFC.Body.Close()
		if rFC.StatusCode != http.StatusForbidden {
			t.Fatalf("customer signed %s %s without member header: got %d, want 403", tc.method, tc.path, rFC.StatusCode)
		}
	}

	// Staged rollout (requireSignature=false): unsigned request reaches handler,
	// while a verified customer signature on an operator-only route STILL gets 403!
	stagedApp := newPublicApp(
		nil,
		nodes.NewHandler(nil, src),
		members.NewHandler(nil, src),
		rbac.NewHandler(nil, src),
		verifier,
		false,
	)
	unsignedStaged := httptest.NewRequest(http.MethodGet, "http://identity.internal:3000/users?issuer=&subject=", nil)
	unsignedStaged.Host = "identity.internal:3000"
	rStaged, err := stagedApp.Test(unsignedStaged)
	if err != nil {
		t.Fatal(err)
	}
	_ = rStaged.Body.Close()
	if rStaged.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("staged unsigned request: got %d, want 422", rStaged.StatusCode)
	}

	custStaged := httptest.NewRequest(http.MethodGet, "http://identity.internal:3000/users?issuer=&subject=", nil)
	custStaged.Host = "identity.internal:3000"
	custStaged.Header.Set(signing.ContentDigestHeader, emptyDigest)
	custStaged.Header.Set(signing.HeaderName, custSigner.Sign(time.Now().Unix(), custStaged.Host, http.MethodGet, "/users?issuer=&subject=", "", emptyDigest, nil))
	rCustStaged, err := stagedApp.Test(custStaged)
	if err != nil {
		t.Fatal(err)
	}
	_ = rCustStaged.Body.Close()
	if rCustStaged.StatusCode != http.StatusForbidden {
		t.Fatalf("staged customer signature on /users: got %d, want 403", rCustStaged.StatusCode)
	}
}

func TestInternalHealthReadyReflectsDrainingAndConfig(t *testing.T) {
	var draining atomic.Bool
	src := &feed.Source{}
	app := newInternalApp(
		nil,
		nil,
		src,
		lifecycle.NewHandler(nil, time.Second),
		lifecycle.NewInvalidationHandler(nil, src, time.Second),
		nodes.NewHandler(nil, src),
		members.NewHandler(nil, src),
		access.NewHandler(nil, src),
		"",
		&draining,
	)

	// Before config loaded and without DB, /health/live is 200 and /health/ready is 503.
	liveResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = liveResp.Body.Close()
	if liveResp.StatusCode != http.StatusOK {
		t.Fatalf("/health/live = %d, want 200", liveResp.StatusCode)
	}

	readyResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(readyResp.Body)
	_ = readyResp.Body.Close()
	if readyResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/health/ready = %d, want 503", readyResp.StatusCode)
	}
	if !strings.Contains(string(raw), `"config_loaded":false`) || !strings.Contains(string(raw), `"draining":false`) {
		t.Fatalf("unexpected /health/ready payload: %s", raw)
	}

	draining.Store(true)
	drainResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(drainResp.Body)
	_ = drainResp.Body.Close()
	if drainResp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw2), `"draining":true`) {
		t.Fatalf("draining /health/ready = %d %s, want 503 with draining:true", drainResp.StatusCode, raw2)
	}
}

func TestInternalPlanWorksBeforeConfigLoads(t *testing.T) {
	// Unloaded feed.Source simulates an identity replica that refused a bad
	// control-plane snapshot and needs control-plane to plan a rollback.
	src := &feed.Source{}
	app := newInternalApp(
		nil,
		nil,
		src,
		lifecycle.NewHandler(nil, time.Second),
		lifecycle.NewInvalidationHandler(nil, src, time.Second),
		nodes.NewHandler(nodes.NewStore(nil), src),
		members.NewHandler(members.NewStore(nil, nodes.NewStore(nil), "plat5"), src),
		access.NewHandler(nil, src),
		"",
		nil,
	)

	// POST /internal/plan must NOT be blocked by requireConfig (reaches PlanCounts
	// validation and returns 422 VALIDATION_ERROR instead of 503 SERVICE_UNAVAILABLE).
	planReq := httptest.NewRequest(http.MethodPost, "/internal/plan", strings.NewReader(`{"kinds":[""]}`))
	planReq.Header.Set("Content-Type", "application/json")
	planResp, err := app.Test(planReq)
	if err != nil {
		t.Fatal(err)
	}
	planBody, _ := io.ReadAll(planResp.Body)
	_ = planResp.Body.Close()
	if planResp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(planBody), `"VALIDATION_ERROR"`) {
		t.Fatalf("POST /internal/plan with unloaded config = %d %s, want 422 VALIDATION_ERROR (not 503)", planResp.StatusCode, planBody)
	}

	// POST /internal/users/lookup also does not require loaded config and validates user_ids -> 422.
	lookupReq := httptest.NewRequest(http.MethodPost, "/internal/users/lookup", strings.NewReader(`{"user_ids":["not-a-ulid"]}`))
	lookupReq.Header.Set("Content-Type", "application/json")
	lookupResp, err := app.Test(lookupReq)
	if err != nil {
		t.Fatal(err)
	}
	lookupBody, _ := io.ReadAll(lookupResp.Body)
	_ = lookupResp.Body.Close()
	if lookupResp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(lookupBody), `"VALIDATION_ERROR"`) {
		t.Fatalf("POST /internal/users/lookup with unloaded config = %d %s, want 422 VALIDATION_ERROR (not 503)", lookupResp.StatusCode, lookupBody)
	}

	// Config-dependent internal routes (e.g. POST /internal/admit) remain gated by requireConfig -> 503.
	admitReq := httptest.NewRequest(http.MethodPost, "/internal/admit", strings.NewReader(`{}`))
	admitReq.Header.Set("Content-Type", "application/json")
	admitResp, err := app.Test(admitReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = admitResp.Body.Close()
	if admitResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST /internal/admit with unloaded config = %d, want 503", admitResp.StatusCode)
	}
}

func TestRequestIDMiddlewareCapturesSanitizedHeader(t *testing.T) {
	app := fiber.New()
	app.Use(middleware.RequestID())
	var captured string
	app.Get("/probe", func(c fiber.Ctx) error {
		captured = httpx.RequestID(c.Context())
		return c.SendStatus(fiber.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	req.Header.Set("X-Request-ID", "req-abc-123")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if captured != "req-abc-123" {
		t.Fatalf("captured request_id = %q, want req-abc-123", captured)
	}

	// Control characters / spaces are ignored cleanly.
	captured = ""
	badReq := httptest.NewRequest(http.MethodGet, "/probe", nil)
	badReq.Header.Set("X-Request-ID", "bad\nid")
	resp2, err := app.Test(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if captured != "" {
		t.Fatalf("expected invalid X-Request-ID to be ignored, got %q", captured)
	}
}

func TestInternalOrchestrationSurfaceAuthAndRouting(t *testing.T) {
	snap, err := feed.Parse([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"project": { "parent": "organization", "list_permission": "project:read" }
		},
		"roles": { "admin": { "permissions": ["*"], "bindable_at": ["organization", "project"] } },
		"creator_role": "admin"
	}`))
	if err != nil {
		t.Fatal(err)
	}

	routes := []struct {
		method, path, body string
	}{
		{http.MethodPost, "/internal/orchestration/roots/organization", `not-json`},
		{http.MethodPost, "/internal/orchestration/nodes/01jbx0000000000000000000n1/children/project", `not-json`},
		{http.MethodDelete, "/internal/orchestration/nodes/not-a-ulid", ""},
		{http.MethodPost, "/internal/orchestration/nodes/not-a-ulid/restore", ""},
	}

	// 1. Fail-closed when ORCHESTRATION_TOKEN is empty: none of the 4 routes are mounted (404).
	disabledSrc := feed.Static(snap)
	disabledApp := newInternalApp(
		nil, nil, disabledSrc,
		lifecycle.NewHandler(nil, time.Second),
		lifecycle.NewInvalidationHandler(nil, disabledSrc, time.Second),
		nodes.NewHandler(nodes.NewStore(nil), disabledSrc),
		members.NewHandler(members.NewStore(nil, nodes.NewStore(nil), "plat5"), disabledSrc),
		access.NewHandler(nil, disabledSrc),
		"",
		nil,
	)
	for _, rt := range routes {
		req := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
		req.Header.Set("Authorization", "Bearer anything")
		resp, err := disabledApp.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("disabled %s %s: got %d %s, want 404", rt.method, rt.path, resp.StatusCode, raw)
		}
		// Unmounted route returns Fiber 404, NOT node handler 404 ("resource":"node").
		if strings.Contains(string(raw), `"resource":"node"`) {
			t.Fatalf("disabled %s %s unexpectedly reached node handler: %s", rt.method, rt.path, raw)
		}
	}

	// 2. Enabled with ORCHESTRATION_TOKEN before config loads:
	//    missing/invalid tokens MUST fail 401 UNAUTHORIZED (before requireConfig);
	//    valid bearer token passes auth and hits requireConfig (503).
	const secretToken = "orch-token-super-secret"
	unloadedSrc := &feed.Source{}
	unloadedApp := newInternalApp(
		nil, nil, unloadedSrc,
		lifecycle.NewHandler(nil, time.Second),
		lifecycle.NewInvalidationHandler(nil, unloadedSrc, time.Second),
		nodes.NewHandler(nodes.NewStore(nil), unloadedSrc),
		members.NewHandler(members.NewStore(nil, nodes.NewStore(nil), "plat5"), unloadedSrc),
		access.NewHandler(nil, unloadedSrc),
		secretToken,
		nil,
	)
	for _, badAuth := range []string{"", "Basic dXNlcjpwYXNz", "Bearer ", "Bearer wrong-token", secretToken} {
		req := httptest.NewRequest(http.MethodPost, "/internal/orchestration/roots/organization", strings.NewReader(`{}`))
		if badAuth != "" {
			req.Header.Set("Authorization", badAuth)
		}
		resp, err := unloadedApp.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(raw), `"code":"UNAUTHORIZED"`) {
			t.Fatalf("auth=%q: got %d %s, want 401 UNAUTHORIZED", badAuth, resp.StatusCode, raw)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("WWW-Authenticate") == "" {
			t.Fatalf("auth=%q: missing security headers Cache-Control=%q WWW-Authenticate=%q", badAuth, resp.Header.Get("Cache-Control"), resp.Header.Get("WWW-Authenticate"))
		}
	}
	reqValidUnloaded := httptest.NewRequest(http.MethodPost, "/internal/orchestration/roots/organization", strings.NewReader(`{}`))
	reqValidUnloaded.Header.Set("Authorization", "Bearer "+secretToken)
	respUnloaded, err := unloadedApp.Test(reqValidUnloaded)
	if err != nil {
		t.Fatal(err)
	}
	_ = respUnloaded.Body.Close()
	if respUnloaded.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("valid token before config loaded: got %d, want 503", respUnloaded.StatusCode)
	}

	// 3. Enabled with loaded config: all 4 routes enforce Bearer auth and route to the right handlers.
	loadedSrc := feed.Static(snap)
	nodeStore := nodes.NewStore(nil)
	memberStore := members.NewStore(nil, nodeStore, "plat5")
	loadedApp := newInternalApp(
		nil, nil, loadedSrc,
		lifecycle.NewHandler(nil, time.Second),
		lifecycle.NewInvalidationHandler(nil, loadedSrc, time.Second),
		nodes.NewHandler(nodeStore, loadedSrc),
		members.NewHandler(memberStore, loadedSrc),
		access.NewHandler(nil, loadedSrc),
		secretToken,
		nil,
	)
	for _, rt := range routes {
		// Unauthenticated -> 401.
		reqBad := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
		respBad, err := loadedApp.Test(reqBad)
		if err != nil {
			t.Fatal(err)
		}
		_ = respBad.Body.Close()
		if respBad.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s: got %d, want 401", rt.method, rt.path, respBad.StatusCode)
		}

		// Authenticated -> reaches handler!
		reqOK := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
		reqOK.Header.Set("Authorization", "Bearer "+secretToken)
		if rt.body != "" {
			reqOK.Header.Set("Content-Type", "application/json")
		}
		respOK, err := loadedApp.Test(reqOK)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(respOK.Body)
		_ = respOK.Body.Close()
		if rt.body != "" {
			// POST routes fail JSON body decode in CreateRoot / CreateChild -> 400 INVALID_REQUEST.
			if respOK.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), `"code":"INVALID_REQUEST"`) {
				t.Fatalf("auth %s %s: got %d %s, want 400 INVALID_REQUEST from handler", rt.method, rt.path, respOK.StatusCode, raw)
			}
		} else {
			// DELETE / restore routes fail ULID validation in nodeStore.Delete / Restore -> 404 resource=node.
			if respOK.StatusCode != http.StatusNotFound || !strings.Contains(string(raw), `"resource":"node"`) {
				t.Fatalf("auth %s %s: got %d %s, want 404 resource=node from handler", rt.method, rt.path, respOK.StatusCode, raw)
			}
		}
	}
}

func TestPublicAppBodyLimit64KiBAndInternalApp1MiB(t *testing.T) {
	src := &feed.Source{}
	pubApp := newPublicApp(
		nil,
		nodes.NewHandler(nil, src),
		members.NewHandler(nil, src),
		rbac.NewHandler(nil, src),
		nil,
		false,
	)
	if got := pubApp.Config().BodyLimit; got != 64<<10 || httpx.PublicMaxBodyBytes != 64<<10 {
		t.Fatalf("public BodyLimit = %d (const %d), want %d (64 KiB)", got, httpx.PublicMaxBodyBytes, 64<<10)
	}
	pubApp.Post("/probe-413", func(c fiber.Ctx) error {
		return fiber.ErrRequestEntityTooLarge
	})

	// Exact 64 KiB body is within limit (reaches JSON decoder -> 400).
	exactBody := strings.Repeat("a", httpx.PublicMaxBodyBytes)
	reqOK := httptest.NewRequest(http.MethodPost, "/roots/organization", strings.NewReader(exactBody))
	reqOK.Header.Set("Content-Type", "application/json")
	respOK, err := pubApp.Test(reqOK)
	if err != nil {
		t.Fatalf("64 KiB public request should fit within BodyLimit: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode == http.StatusRequestEntityTooLarge {
		t.Fatalf("64 KiB public request should not return 413")
	}

	// 64 KiB + 1 byte is rejected by Fiber's fasthttp BodyLimit.
	overBody := strings.Repeat("a", httpx.PublicMaxBodyBytes+1)
	reqOver := httptest.NewRequest(http.MethodPost, "/roots/organization", strings.NewReader(overBody))
	reqOver.Header.Set("Content-Type", "application/json")
	if respOver, err := pubApp.Test(reqOver); err == nil {
		_ = respOver.Body.Close()
		if respOver.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("64 KiB + 1 public request: got %d, want 413 or body-limit error", respOver.StatusCode)
		}
	} else if !strings.Contains(strings.ToLower(err.Error()), "body size") {
		t.Fatalf("unexpected error for 64 KiB + 1 public request: %v", err)
	}

	// Public app's ErrorHandler reports max_size_bytes = 65536 on 413.
	resp413, err := pubApp.Test(httptest.NewRequest(http.MethodPost, "/probe-413", nil))
	if err != nil {
		t.Fatal(err)
	}
	raw413, _ := io.ReadAll(resp413.Body)
	_ = resp413.Body.Close()
	if resp413.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(raw413), `"max_size_bytes":65536`) {
		t.Fatalf("public 413 envelope = %d %s, want 413 with max_size_bytes:65536", resp413.StatusCode, raw413)
	}

	// Internal app retains 1 MiB BodyLimit so /internal/admit and /internal/plan are unaffected.
	intApp := newInternalApp(
		nil, nil, src,
		lifecycle.NewHandler(nil, time.Second),
		lifecycle.NewInvalidationHandler(nil, src, time.Second),
		nodes.NewHandler(nodes.NewStore(nil), src),
		members.NewHandler(members.NewStore(nil, nodes.NewStore(nil), "plat5"), src),
		access.NewHandler(nil, src),
		"",
		nil,
	)
	if got := intApp.Config().BodyLimit; got != 1<<20 || httpx.MaxBodyBytes != 1<<20 {
		t.Fatalf("internal BodyLimit = %d (const %d), want %d (1 MiB)", got, httpx.MaxBodyBytes, 1<<20)
	}
	intApp.Post("/probe-413", func(c fiber.Ctx) error {
		return fiber.ErrRequestEntityTooLarge
	})
	// >64 KiB payload reaches /internal/plan validation cleanly (not rejected by 64 KiB cap).
	bigPlanBody := strings.Repeat(" ", 70<<10) + `{"kinds":[""]}`
	reqInt := httptest.NewRequest(http.MethodPost, "/internal/plan", strings.NewReader(bigPlanBody))
	reqInt.Header.Set("Content-Type", "application/json")
	respInt, err := intApp.Test(reqInt)
	if err != nil {
		t.Fatalf("70 KiB internal request should fit within 1 MiB BodyLimit: %v", err)
	}
	_ = respInt.Body.Close()
	if respInt.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("70 KiB /internal/plan = %d, want 422", respInt.StatusCode)
	}
	respInt413, err := intApp.Test(httptest.NewRequest(http.MethodPost, "/probe-413", nil))
	if err != nil {
		t.Fatal(err)
	}
	rawInt413, _ := io.ReadAll(respInt413.Body)
	_ = respInt413.Body.Close()
	if respInt413.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(rawInt413), `"max_size_bytes":1048576`) {
		t.Fatalf("internal 413 envelope = %d %s, want 413 with max_size_bytes:1048576", respInt413.StatusCode, rawInt413)
	}
}

func TestInternalOrchestrationUnmatchedRouteRunsMiddlewareOnce(t *testing.T) {
	snap, err := feed.Parse([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": { "organization": { "list_permission": "organization:read" } },
		"roles": { "admin": { "permissions": ["*"], "bindable_at": ["organization"] } },
		"creator_role": "admin"
	}`))
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	telem, err := telemetry.Init(context.Background(), telemetry.Config{
		ServiceName: "identity",
		LogWriter:   &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = telem.Shutdown(context.Background()) }()

	const secretToken = "orch-token-super-secret"
	src := feed.Static(snap)
	app := newInternalApp(
		telem, nil, src,
		lifecycle.NewHandler(nil, time.Second),
		lifecycle.NewInvalidationHandler(nil, src, time.Second),
		nodes.NewHandler(nodes.NewStore(nil), src),
		members.NewHandler(members.NewStore(nil, nodes.NewStore(nil), "plat5"), src),
		access.NewHandler(nil, src),
		secretToken,
		nil,
	)

	// Unmatched route under /internal/orchestration/* with valid auth returns 404
	// and MUST emit exactly ONE access log entry (not double-wrapped by RequestLogger/OTel).
	req := httptest.NewRequest(http.MethodGet, "/internal/orchestration/does-not-exist", nil)
	req.Header.Set("Authorization", "Bearer "+secretToken)
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unmatched /internal/orchestration/does-not-exist = %d, want 404", resp.StatusCode)
	}
	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("expected exactly 1 RequestLogger line for unmatched /internal/orchestration route, got %d:\n%s", len(lines), logBuf.String())
	}
}
