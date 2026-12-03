package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/audit/events"
	"github.com/plat5dev/plat5/internal/svc/signing"
	svctelem "github.com/plat5dev/plat5/internal/svc/telemetry"
)

var fiberParamRe = regexp.MustCompile(`:([a-zA-Z0-9_]+)`)

func normalizeFiberPath(p string) string {
	return fiberParamRe.ReplaceAllString(p, "{$1}")
}

func TestInternalRoutesManifestMatchesFiberApp(t *testing.T) {
	telem, err := svctelem.Init(context.Background(), svctelem.Config{ServiceName: "audit-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = telem.Shutdown(context.Background()) }()

	pubApp := newPublicApp(telem, events.NewHandler(nil, time.Second), nil)

	// Extract actual public routes from the real Fiber app (Q-5).
	gotByPath := map[string][]string{}
	for _, r := range pubApp.GetRoutes(true) {
		if r.Method == http.MethodHead || r.Method == http.MethodOptions {
			continue
		}
		p := normalizeFiberPath(r.Path)
		gotByPath[p] = append(gotByPath[p], r.Method)
	}

	app := fiber.New()
	app.Get("/internal/routes", routesManifestHandler)
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/internal/routes", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	var manifest routeManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Service != "audit" {
		t.Fatalf("service = %q, want audit", manifest.Service)
	}

	wantByPath := map[string][]string{}
	for _, mr := range manifest.Routes {
		methods := slices.Clone(mr.Methods)
		slices.Sort(methods)
		wantByPath[mr.Path] = methods
	}
	if len(gotByPath) != len(wantByPath) {
		t.Fatalf("route count mismatch: fiber=%v manifest=%v", gotByPath, wantByPath)
	}
	for p, wantMethods := range wantByPath {
		gotMethods := slices.Clone(gotByPath[p])
		slices.Sort(gotMethods)
		if !slices.Equal(gotMethods, wantMethods) {
			t.Fatalf("route %s methods mismatch: fiber=%v manifest=%v", p, gotMethods, wantMethods)
		}
	}
}

func TestPublicAppSignatureMiddlewareAndSecurityHeaders(t *testing.T) {
	telem, err := svctelem.Init(context.Background(), svctelem.Config{ServiceName: "audit-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = telem.Shutdown(context.Background()) }()

	gwPub, gwPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	opPub, opPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gwSigner, err := signing.NewSignerFromSeed(signing.PlaneCustomer, base64.RawURLEncoding.EncodeToString(gwPriv.Seed()), "gw1")
	if err != nil {
		t.Fatal(err)
	}
	opSigner, err := signing.NewSignerFromSeed(signing.PlaneOperator, base64.RawURLEncoding.EncodeToString(opPriv.Seed()), "op1")
	if err != nil {
		t.Fatal(err)
	}
	verifier := signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys:      map[string]ed25519.PublicKey{"gw1": gwPub},
		OperatorKeys:      map[string]ed25519.PublicKey{"op1": opPub},
		RequireBodyDigest: true,
	})

	app := newPublicApp(telem, events.NewHandler(nil, time.Second), verifier)
	app.Get("/_sig_probe", func(c fiber.Ctx) error {
		return c.SendStatus(fiber.StatusNoContent)
	})

	// Unsigned request is rejected with 401 + WWW-Authenticate + security headers.
	req := httptest.NewRequest(http.MethodGet, "http://audit.internal:3002/_sig_probe", nil)
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned status = %d, want 401", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("missing WWW-Authenticate on 401")
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", resp.Header)
	}

	// Valid customer and operator plane v2 signatures pass.
	for name, signer := range map[string]*signing.Signer{"customer": gwSigner, "operator": opSigner} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://audit.internal:3002/_sig_probe?limit=10", nil)
			req.Host = "audit.internal:3002"
			req.Header.Set("X-Request-ID", "req-sig-1")
			sig := signer.Sign(time.Now().Unix(), req.Host, http.MethodGet, "/_sig_probe?limit=10", "req-sig-1", "", nil)
			req.Header.Set(signing.HeaderName, sig)
			resp, err := app.Test(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("%s signed status = %d, want 204", name, resp.StatusCode)
			}
		})
	}

	// Cross-plane key misuse (customer key claiming operator plane) is rejected.
	badSigner, err := signing.NewSignerFromSeed(signing.PlaneOperator, base64.RawURLEncoding.EncodeToString(gwPriv.Seed()), "gw1")
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "http://audit.internal:3002/_sig_probe", nil)
	req.Host = "audit.internal:3002"
	req.Header.Set(signing.HeaderName, badSigner.Sign(time.Now().Unix(), req.Host, http.MethodGet, "/_sig_probe", "", "", nil))
	resp, err = app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-plane status = %d, want 401", resp.StatusCode)
	}
}

func TestInternalHealthLiveAndDraining(t *testing.T) {
	telem, err := svctelem.Init(context.Background(), svctelem.Config{ServiceName: "audit-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = telem.Shutdown(context.Background()) }()

	var draining atomic.Bool
	app := newInternalApp(telem, nil, events.NewHandler(nil, time.Second), &draining)

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/health/live status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("missing Cache-Control: no-store on /health/live")
	}
}
