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

	// Duplicate signature-bound headers MUST be rejected with 401.
	for _, hdr := range []string{signing.HeaderName, signing.ContentDigestHeader, "X-Request-ID"} {
		dupReq := httptest.NewRequest(http.MethodPost, "http://identity:3000/nodes", bytes.NewReader(body))
		dupReq.Host = "identity:3000"
		dupReq.Header.Set("X-Request-ID", "req-99")
		dupReq.Header.Set("X-Plat5-User-Id", "01USR")
		dupReq.Header.Set(signing.ContentDigestHeader, digest)
		dupReq.Header.Set(signing.HeaderName, signer.Sign(now.Unix(), "identity:3000", "POST", "/nodes", "req-99", digest, []signing.Header{
			{Name: "X-Plat5-User-Id", Value: "01USR"},
		}))
		dupReq.Header.Add(hdr, "dup-val")
		resp, err = app.Test(dupReq)
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("duplicate %s: expected 401, got status=%d err=%v", hdr, resp.StatusCode, err)
		}
	}
}

func TestStagedRolloutAndRequirePlane(t *testing.T) {
	custSeed := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	opSeed := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{6}, ed25519.SeedSize))
	custSigner, err := signing.NewSignerFromSeed(signing.PlaneCustomer, custSeed, "c1")
	if err != nil {
		t.Fatal(err)
	}
	opSigner, err := signing.NewSignerFromSeed(signing.PlaneOperator, opSeed, "o1")
	if err != nil {
		t.Fatal(err)
	}
	_, custPub, _ := signing.PublicKeyFromSeed(custSeed)
	_, opPub, _ := signing.PublicKeyFromSeed(opSeed)
	custKeys, _ := signing.ParsePublicKeys("c1=" + custPub)
	opKeys, _ := signing.ParsePublicKeys("o1=" + opPub)

	now := time.Unix(1700000000, 0).UTC()
	verifier := signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys:      custKeys,
		OperatorKeys:      opKeys,
		RequireBodyDigest: true,
		Now:               func() time.Time { return now },
	})

	for _, requireSig := range []bool{false, true} {
		name := "staged_false"
		if requireSig {
			name = "enforced_true"
		}
		t.Run(name, func(t *testing.T) {
			app := fiber.New(fiber.Config{ErrorHandler: fibererr.Handler(1024)})
			app.Use(fibersig.MiddlewareWithConfig(verifier, fibersig.Config{
				RequireSignature: requireSig,
			}))
			app.Get("/shared", func(c fiber.Ctx) error {
				return c.SendStatus(http.StatusOK)
			})
			app.Get("/operator-only", fibersig.RequirePlane(verifier, requireSig, signing.PlaneOperator), func(c fiber.Ctx) error {
				return c.SendStatus(http.StatusOK)
			})

			// 1. Unsigned request to /shared and /operator-only.
			wantUnsigned := http.StatusOK
			if requireSig {
				wantUnsigned = http.StatusUnauthorized
			}
			for _, path := range []string{"/shared", "/operator-only"} {
				req := httptest.NewRequest(http.MethodGet, "http://identity:3000"+path, nil)
				req.Host = "identity:3000"
				resp, err := app.Test(req)
				if err != nil || resp.StatusCode != wantUnsigned {
					t.Fatalf("unsigned %s: got %d err=%v, want %d", path, resp.StatusCode, err, wantUnsigned)
				}
			}

			// 2. Invalid signature is ALWAYS 401 (even in staged rollout!).
			badReq := httptest.NewRequest(http.MethodGet, "http://identity:3000/shared", nil)
			badReq.Host = "identity:3000"
			badReq.Header.Set(signing.HeaderName, "v2,plane=customer,kid=c1,t=1700000000,sig=invalid")
			resp, err := app.Test(badReq)
			if err != nil || resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("invalid sig: got %d err=%v, want 401", resp.StatusCode, err)
			}

			// 3. Valid customer signature passes /shared, ALWAYS gets 403 on /operator-only (even when requireSig=false!).
			emptyDigest := signing.ContentDigest(nil)
			custShared := httptest.NewRequest(http.MethodGet, "http://identity:3000/shared", nil)
			custShared.Host = "identity:3000"
			custShared.Header.Set(signing.ContentDigestHeader, emptyDigest)
			custShared.Header.Set(signing.HeaderName, custSigner.Sign(now.Unix(), "identity:3000", "GET", "/shared", "", emptyDigest, nil))
			resp, err = app.Test(custShared)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("customer /shared: got %d err=%v, want 200", resp.StatusCode, err)
			}

			// Empty-body request signed without Content-Digest is rejected with 401.
			custNoDigest := httptest.NewRequest(http.MethodGet, "http://identity:3000/shared", nil)
			custNoDigest.Host = "identity:3000"
			custNoDigest.Header.Set(signing.HeaderName, custSigner.Sign(now.Unix(), "identity:3000", "GET", "/shared", "", "", nil))
			resp, err = app.Test(custNoDigest)
			if err != nil || resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("customer /shared without empty-body digest: got %d err=%v, want 401", resp.StatusCode, err)
			}

			custOp := httptest.NewRequest(http.MethodGet, "http://identity:3000/operator-only", nil)
			custOp.Host = "identity:3000"
			custOp.Header.Set(signing.ContentDigestHeader, emptyDigest)
			custOp.Header.Set(signing.HeaderName, custSigner.Sign(now.Unix(), "identity:3000", "GET", "/operator-only", "", emptyDigest, nil))
			resp, err = app.Test(custOp)
			if err != nil || resp.StatusCode != http.StatusForbidden {
				t.Fatalf("customer /operator-only: got %d err=%v, want 403", resp.StatusCode, err)
			}

			// 4. Valid operator signature passes /operator-only.
			opReq := httptest.NewRequest(http.MethodGet, "http://identity:3000/operator-only", nil)
			opReq.Host = "identity:3000"
			opReq.Header.Set(signing.ContentDigestHeader, emptyDigest)
			opReq.Header.Set(signing.HeaderName, opSigner.Sign(now.Unix(), "identity:3000", "GET", "/operator-only", "", emptyDigest, nil))
			resp, err = app.Test(opReq)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("operator /operator-only: got %d err=%v, want 200", resp.StatusCode, err)
			}
		})
	}
}
