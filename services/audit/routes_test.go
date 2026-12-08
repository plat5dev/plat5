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
	"github.com/plat5dev/plat5/audit/internal/httpx"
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

	pubApp := newPublicApp(telem, events.NewHandler(nil, time.Second), nil, false)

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

	app := newPublicApp(telem, events.NewHandler(nil, time.Second), verifier, true)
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

	// Valid customer and operator plane v2 signatures pass (with empty-body Content-Digest).
	emptyDigest := signing.ContentDigest(nil)
	for name, signer := range map[string]*signing.Signer{"customer": gwSigner, "operator": opSigner} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://audit.internal:3002/_sig_probe?limit=10", nil)
			req.Host = "audit.internal:3002"
			req.Header.Set("X-Request-ID", "req-sig-1")
			req.Header.Set(signing.ContentDigestHeader, emptyDigest)
			sig := signer.Sign(time.Now().Unix(), req.Host, http.MethodGet, "/_sig_probe?limit=10", "req-sig-1", emptyDigest, nil)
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
	req.Header.Set(signing.ContentDigestHeader, emptyDigest)
	req.Header.Set(signing.HeaderName, badSigner.Sign(time.Now().Unix(), req.Host, http.MethodGet, "/_sig_probe", "", emptyDigest, nil))
	resp, err = app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-plane status = %d, want 401", resp.StatusCode)
	}

	// Staged rollout (requireSignature=false): unsigned allowed, invalid signature rejected.
	stagedApp := newPublicApp(telem, events.NewHandler(nil, time.Second), verifier, false)
	stagedApp.Get("/_sig_probe", func(c fiber.Ctx) error {
		return c.SendStatus(fiber.StatusNoContent)
	})
	resp, err = stagedApp.Test(httptest.NewRequest(http.MethodGet, "http://audit.internal:3002/_sig_probe", nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("staged unsigned status = %d, want 204", resp.StatusCode)
	}
	badStaged := httptest.NewRequest(http.MethodGet, "http://audit.internal:3002/_sig_probe", nil)
	badStaged.Host = "audit.internal:3002"
	badStaged.Header.Set(signing.ContentDigestHeader, emptyDigest)
	badStaged.Header.Set(signing.HeaderName, badSigner.Sign(time.Now().Unix(), badStaged.Host, http.MethodGet, "/_sig_probe", "", emptyDigest, nil))
	resp, err = stagedApp.Test(badStaged)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("staged invalid sig status = %d, want 401", resp.StatusCode)
	}
}

func TestPublicAppBodyLimit64KiBAndInternalApp1MiB(t *testing.T) {
	telem, err := svctelem.Init(context.Background(), svctelem.Config{ServiceName: "audit-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = telem.Shutdown(context.Background()) }()

	pubApp := newPublicApp(telem, events.NewHandler(nil, time.Second), nil, false)
	pubApp.Post("/_body_probe", func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusNoContent) })
	pubApp.Post("/_413_probe", func(c fiber.Ctx) error { return fiber.ErrRequestEntityTooLarge })

	if got := pubApp.Config().BodyLimit; got != httpx.PublicMaxBodyBytes {
		t.Fatalf("public app BodyLimit = %d, want %d", got, httpx.PublicMaxBodyBytes)
	}

	// Exact 64 KiB body succeeds on public app.
	exact64K := strings.Repeat("a", httpx.PublicMaxBodyBytes)
	respOK, err := pubApp.Test(httptest.NewRequest(http.MethodPost, "/_body_probe", strings.NewReader(exact64K)))
	if err != nil || respOK.StatusCode != http.StatusNoContent {
		t.Fatalf("public app exact 64 KiB: resp=%v err=%v, want 204", respOK, err)
	}
	_ = respOK.Body.Close()

	// 64 KiB + 1 byte is rejected by public app BodyLimit (fasthttp ErrBodyTooLarge or 413).
	over64K := strings.Repeat("a", httpx.PublicMaxBodyBytes+1)
	respOver, err := pubApp.Test(httptest.NewRequest(http.MethodPost, "/_body_probe", strings.NewReader(over64K)))
	if err == nil {
		_ = respOver.Body.Close()
		if respOver.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("public app over 64 KiB: got status %d, want 413 or body-limit error", respOver.StatusCode)
		}
	} else if !strings.Contains(err.Error(), "body size exceeds") {
		t.Fatalf("public app over 64 KiB: unexpected error %v", err)
	}

	// Public app ErrorHandler reports max_size_bytes: 65536 on 413.
	resp413, err := pubApp.Test(httptest.NewRequest(http.MethodPost, "/_413_probe", nil))
	if err != nil {
		t.Fatal(err)
	}
	raw413, _ := io.ReadAll(resp413.Body)
	_ = resp413.Body.Close()
	if resp413.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(raw413), `"max_size_bytes":65536`) {
		t.Fatalf("public app 413 envelope: got %d %s, want 413 with max_size_bytes=65536", resp413.StatusCode, raw413)
	}

	// Internal app retains 1 MiB BodyLimit so large audit details/ingestion payloads succeed.
	intApp := newInternalApp(telem, nil, events.NewHandler(nil, time.Second), nil)
	if got := intApp.Config().BodyLimit; got != httpx.MaxBodyBytes {
		t.Fatalf("internal app BodyLimit = %d, want %d", got, httpx.MaxBodyBytes)
	}
	intApp.Post("/internal/_body_probe", func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusNoContent) })
	resp2, err := intApp.Test(httptest.NewRequest(http.MethodPost, "/internal/_body_probe", strings.NewReader(over64K)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNoContent {
		t.Fatalf("internal app 64 KiB + 1: got %d, want 204 (1 MiB limit preserved)", resp2.StatusCode)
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
