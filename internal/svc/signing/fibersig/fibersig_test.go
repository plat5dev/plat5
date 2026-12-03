package fibersig_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/internal/svc/apierr/fibererr"
	"github.com/plat5dev/plat5/internal/svc/signing"
	"github.com/plat5dev/plat5/internal/svc/signing/fibersig"
)

func TestFiberSignatureMiddleware(t *testing.T) {
	seed := bytes.Repeat([]byte{3}, ed25519.SeedSize)
	seedB64 := base64.RawURLEncoding.EncodeToString(seed)
	signer, err := signing.NewSignerFromSeed(signing.PlaneCustomer, seedB64, "k1")
	if err != nil {
		t.Fatal(err)
	}
	_, pubB64, err := signing.PublicKeyFromSeed(seedB64)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := signing.ParsePublicKeys("k1=" + pubB64)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	verifier := signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys:      keys,
		RequireBodyDigest: true,
		Now:               func() time.Time { return now },
	})

	app := fiber.New(fiber.Config{ErrorHandler: fibererr.Handler(1024)})
	app.Use(fibersig.Middleware(verifier, func(c fiber.Ctx) bool {
		return c.Path() == "/health/live"
	}))
	app.Get("/health/live", func(c fiber.Ctx) error { return c.SendStatus(http.StatusOK) })
	app.Post("/nodes", func(c fiber.Ctx) error {
		v, _ := c.Locals(fibersig.VerifiedKey).(*signing.Verified)
		if v == nil || v.Plane != signing.PlaneCustomer {
			return fiber.ErrUnauthorized
		}
		return c.SendStatus(http.StatusCreated)
	})

	// Skipped route works unsigned.
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("health/live: resp=%v err=%v", resp, err)
	}

	// Unsigned request to protected route returns 401.
	resp, err = app.Test(httptest.NewRequest(http.MethodPost, "/nodes", bytes.NewReader([]byte(`{}`))))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unsigned, got resp=%v err=%v", resp, err)
	}

	// Signed request succeeds.
	body := []byte(`{"slug":"acme"}`)
	digest := signing.ContentDigest(body)
	req := httptest.NewRequest(http.MethodPost, "http://identity:3000/nodes", bytes.NewReader(body))
	req.Host = "identity:3000"
	req.Header.Set("X-Request-ID", "req-99")
	req.Header.Set("X-Plat5-User-Id", "01USR")
	req.Header.Set(signing.ContentDigestHeader, digest)
	req.Header.Set(signing.HeaderName, signer.Sign(now.Unix(), "identity:3000", "POST", "/nodes", "req-99", digest, []signing.Header{
		{Name: "X-Plat5-User-Id", Value: "01USR"},
	}))
	resp, err = app.Test(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 signed, got status=%d err=%v", resp.StatusCode, err)
	}
}
