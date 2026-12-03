package main

import (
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
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/members"
	"github.com/plat5dev/plat5/identity/nodes"
	"github.com/plat5dev/plat5/identity/rbac"
	"github.com/plat5dev/plat5/internal/svc/signing"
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
	seedB64 := base64.RawURLEncoding.EncodeToString(priv.Seed())
	signer, err := signing.NewSignerFromSeed(signing.PlaneCustomer, seedB64, "gw-1")
	if err != nil {
		t.Fatal(err)
	}
	verifier := signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys:      map[string]ed25519.PublicKey{"gw-1": pub},
		RequireBodyDigest: true,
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

	// Properly signed request passes middleware and reaches handler (422 missing issuer).
	signedReq := httptest.NewRequest(http.MethodGet, "http://identity.internal:3000/users?issuer=&subject=", nil)
	signedReq.Host = "identity.internal:3000"
	signedReq.Header.Set("X-Request-ID", "req-sig-1")
	sig := signer.Sign(time.Now().Unix(), signedReq.Host, http.MethodGet, "/users?issuer=&subject=", "req-sig-1", "", nil)
	signedReq.Header.Set(signing.HeaderName, sig)
	resp2, err := app.Test(signedReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("signed request: got %d, want 422 (passed signature check into handler)", resp2.StatusCode)
	}
	if got := resp2.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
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
		access.NewHandler(nil, src),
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
