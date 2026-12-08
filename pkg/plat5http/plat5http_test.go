package plat5http_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plat5dev/plat5/pkg/plat5http"
)

func testSeedB64(b byte) string {
	seed := bytes.Repeat([]byte{b}, ed25519.SeedSize)
	return base64.RawURLEncoding.EncodeToString(seed)
}

func TestSigningV2RoundTripCrossPlaneAndAuthorities(t *testing.T) {
	custSeed := testSeedB64(7)
	opSeed := testSeedB64(9)

	custSigner, err := plat5http.NewSignerFromSeed(plat5http.PlaneCustomer, custSeed, "cust-1")
	if err != nil {
		t.Fatal(err)
	}
	opSigner, err := plat5http.NewSignerFromSeed(plat5http.PlaneOperator, opSeed, "op-1")
	if err != nil {
		t.Fatal(err)
	}
	_, custPubB64, err := plat5http.PublicKeyFromSeed(custSeed)
	if err != nil {
		t.Fatal(err)
	}
	_, opPubB64, err := plat5http.PublicKeyFromSeed(opSeed)
	if err != nil {
		t.Fatal(err)
	}

	custKeys, err := plat5http.ParsePublicKeys("cust-1=" + custPubB64)
	if err != nil {
		t.Fatal(err)
	}
	opKeys, err := plat5http.ParsePublicKeys("op-1=" + opPubB64)
	if err != nil {
		t.Fatal(err)
	}
	auths, err := plat5http.ParseAuthorities(" Identity:3000 , identity.internal:3000 ")
	if err != nil {
		t.Fatal(err)
	}

	fixedNow := time.Unix(1700000000, 0).UTC()
	v := plat5http.NewVerifier(plat5http.VerifierConfig{
		CustomerKeys:        custKeys,
		OperatorKeys:        opKeys,
		ExpectedAuthorities: auths,
		Now:                 func() time.Time { return fixedNow },
	})
	if !v.RequireSignature() {
		t.Fatalf("NewVerifier zero-value AllowUnsigned should default to RequireSignature()==true")
	}

	body := []byte(`{"name":"Acme"}`)
	digest := plat5http.ContentDigest(body)
	emptyDigest := plat5http.ContentDigest(nil)
	if emptyDigest != "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:" {
		t.Fatalf("empty ContentDigest = %q", emptyDigest)
	}
	if got := plat5http.ContentDigest([]byte("hello")); got != "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:" {
		t.Fatalf("hello ContentDigest = %q", got)
	}

	headers := []plat5http.Header{
		{Name: "X-Plat5-Project-Id", Value: "01PRJ"},
		{Name: "X-Plat5-Organization-Id", Value: "01ORG"},
		{Name: "X-Plat5-Member-Id", Value: "01MEM"},
		{Name: "X-Ignored", Value: "nope"},
	}

	// Exact canonical payload golden check matching Rust gateway & internal/svc/signing.
	wantPayload := "v2\n" +
		"customer\n" +
		"cust-1\n" +
		"1700000000\n" +
		"identity:3000\n" +
		"POST\n" +
		"/nodes/01ORG?x=1\n" +
		"req-1\n" +
		digest + "\n" +
		"x-plat5-member-id:01MEM\n" +
		"x-plat5-organization-id:01ORG\n" +
		"x-plat5-project-id:01PRJ\n"
	gotPayload := plat5http.CanonicalPayload(
		plat5http.PlaneCustomer, "cust-1", fixedNow.Unix(),
		"IDENTITY:3000", "post", "/nodes/01ORG?x=1", "req-1", digest, headers,
	)
	if gotPayload != wantPayload {
		t.Fatalf("CanonicalPayload mismatch:\ngot:\n%q\nwant:\n%q", gotPayload, wantPayload)
	}

	// Customer round-trip succeeds (case-insensitive authority canonicalization).
	sig := custSigner.Sign(fixedNow.Unix(), "identity:3000", "POST", "/nodes/01ORG?x=1", "req-1", digest, headers)
	res, err := v.Verify(plat5http.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes/01ORG?x=1",
		Authority:       "IDENTITY:3000",
		RequestID:       "req-1",
		SignatureHeader: sig,
		ContentDigest:   digest,
		Body:            body,
		Headers:         headers,
	})
	if err != nil {
		t.Fatalf("customer verify failed: %v", err)
	}
	if res.Plane != plat5http.PlaneCustomer || res.KID != "cust-1" || res.Timestamp != fixedNow.Unix() {
		t.Fatalf("unexpected verified: %+v", res)
	}

	// Operator round-trip succeeds (with empty-body Content-Digest).
	opSig := opSigner.Sign(fixedNow.Unix(), "identity.internal:3000", "GET", "/nodes/01ORG", "req-2", emptyDigest, []plat5http.Header{
		{Name: "X-Plat5-Operator-Id", Value: "op-123"},
	})
	res2, err := v.Verify(plat5http.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity.internal:3000",
		RequestID:       "req-2",
		SignatureHeader: opSig,
		ContentDigest:   emptyDigest,
		Headers:         []plat5http.Header{{Name: "X-Plat5-Operator-Id", Value: "op-123"}},
	})
	if err != nil || res2.Plane != plat5http.PlaneOperator || res2.KID != "op-1" {
		t.Fatalf("operator verify failed: res=%+v err=%v", res2, err)
	}

	// Cross-plane rejection: customer seed claiming plane=operator MUST fail with ErrUnknownKey.
	evilOp, err := plat5http.NewSignerFromSeed(plat5http.PlaneOperator, custSeed, "cust-1")
	if err != nil {
		t.Fatal(err)
	}
	evilSig := evilOp.Sign(fixedNow.Unix(), "identity:3000", "GET", "/nodes/01ORG", "req-3", emptyDigest, nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-3",
		SignatureHeader: evilSig,
		ContentDigest:   emptyDigest,
	}); !errors.Is(err, plat5http.ErrUnknownKey) {
		t.Fatalf("cross-plane customer->operator: got %v, want ErrUnknownKey", err)
	}

	// Reverse cross-plane rejection: operator seed claiming plane=customer MUST fail with ErrUnknownKey.
	evilCust, err := plat5http.NewSignerFromSeed(plat5http.PlaneCustomer, opSeed, "op-1")
	if err != nil {
		t.Fatal(err)
	}
	evilCustSig := evilCust.Sign(fixedNow.Unix(), "identity:3000", "GET", "/nodes/01ORG", "req-4", emptyDigest, nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-4",
		SignatureHeader: evilCustSig,
		ContentDigest:   emptyDigest,
	}); !errors.Is(err, plat5http.ErrUnknownKey) {
		t.Fatalf("cross-plane operator->customer: got %v, want ErrUnknownKey", err)
	}

	// Disallowed authority MUST fail with ErrAuthorityMismatch.
	badAuthSig := custSigner.Sign(fixedNow.Unix(), "audit:3002", "GET", "/nodes/01ORG", "req-5", emptyDigest, nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "audit:3002",
		RequestID:       "req-5",
		SignatureHeader: badAuthSig,
		ContentDigest:   emptyDigest,
	}); !errors.Is(err, plat5http.ErrAuthorityMismatch) {
		t.Fatalf("disallowed authority: got %v, want ErrAuthorityMismatch", err)
	}

	// Clock skew outside ±60s MUST fail with ErrExpiredSignature.
	oldSig := custSigner.Sign(fixedNow.Unix()-61, "identity:3000", "GET", "/nodes/01ORG", "req-6", emptyDigest, nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-6",
		SignatureHeader: oldSig,
		ContentDigest:   emptyDigest,
	}); !errors.Is(err, plat5http.ErrExpiredSignature) {
		t.Fatalf("expired sig: got %v, want ErrExpiredSignature", err)
	}

	// v1 downgrade rejected.
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-7",
		SignatureHeader: "v1,kid=cust-1,t=1700000000,sig=AAAA",
	}); !errors.Is(err, plat5http.ErrInvalidSignature) {
		t.Fatalf("v1 downgrade: got %v, want ErrInvalidSignature", err)
	}
}

func TestContentDigestBoundariesAndVerification(t *testing.T) {
	if plat5http.MaxDigestBodySize != 65536 {
		t.Fatalf("MaxDigestBodySize = %d, want 65536", plat5http.MaxDigestBodySize)
	}
	seed := testSeedB64(11)
	signer, err := plat5http.NewSignerFromSeed(plat5http.PlaneCustomer, seed, "k1")
	if err != nil {
		t.Fatal(err)
	}
	_, pubB64, err := plat5http.PublicKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := plat5http.ParsePublicKeys("k1=" + pubB64)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	v := plat5http.NewVerifier(plat5http.VerifierConfig{
		CustomerKeys: keys,
		Now:          func() time.Time { return now },
	})

	// 0. Missing Content-Digest on 0-byte empty body MUST fail with ErrMissingDigest.
	sigEmptyNoDigest := signer.Sign(now.Unix(), "api:3000", "POST", "/action", "req-empty", "", nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/action",
		Authority:       "api:3000",
		RequestID:       "req-empty",
		SignatureHeader: sigEmptyNoDigest,
	}); !errors.Is(err, plat5http.ErrMissingDigest) {
		t.Fatalf("empty body without digest: got %v, want ErrMissingDigest", err)
	}

	// 1. Missing Content-Digest on body <= 64 KiB (including exact 64 KiB) MUST fail with ErrMissingDigest.
	exact64K := bytes.Repeat([]byte{'a'}, plat5http.MaxDigestBodySize)
	sigNoDigest := signer.Sign(now.Unix(), "api:3000", "POST", "/items", "req-64k", "", nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/items",
		Authority:       "api:3000",
		RequestID:       "req-64k",
		SignatureHeader: sigNoDigest,
		Body:            exact64K,
	}); !errors.Is(err, plat5http.ErrMissingDigest) {
		t.Fatalf("64 KiB without digest: got %v, want ErrMissingDigest", err)
	}

	// 2. Body > 64 KiB (64 KiB + 1) without Content-Digest MUST be allowed when signed with empty digest.
	over64K := bytes.Repeat([]byte{'b'}, plat5http.MaxDigestBodySize+1)
	sigOverNoDigest := signer.Sign(now.Unix(), "api:3000", "POST", "/items", "req-over", "", nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/items",
		Authority:       "api:3000",
		RequestID:       "req-over",
		SignatureHeader: sigOverNoDigest,
		Body:            over64K,
	}); err != nil {
		t.Fatalf("64 KiB + 1 without digest: unexpected err %v", err)
	}

	// 3. Body > 64 KiB WITH Content-Digest MUST still verify full SHA-256.
	overDigest := plat5http.ContentDigest(over64K)
	sigOverWithDigest := signer.Sign(now.Unix(), "api:3000", "POST", "/items", "req-over-d", overDigest, nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/items",
		Authority:       "api:3000",
		RequestID:       "req-over-d",
		SignatureHeader: sigOverWithDigest,
		ContentDigest:   overDigest,
		Body:            over64K,
	}); err != nil {
		t.Fatalf("64 KiB + 1 with valid digest: unexpected err %v", err)
	}

	// 4. Wrong Content-Digest (tampered last byte on >64 KiB body) MUST fail with ErrDigestMismatch.
	tampered := append([]byte(nil), over64K...)
	tampered[len(tampered)-1] = 'z'
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/items",
		Authority:       "api:3000",
		RequestID:       "req-over-d",
		SignatureHeader: sigOverWithDigest,
		ContentDigest:   overDigest,
		Body:            tampered,
	}); !errors.Is(err, plat5http.ErrDigestMismatch) {
		t.Fatalf("tampered >64 KiB body: got %v, want ErrDigestMismatch", err)
	}

	// 5. Wrong Content-Digest on small body MUST fail with ErrDigestMismatch.
	smallBody := []byte(`{"task":"buy milk"}`)
	wrongDigest := plat5http.ContentDigest([]byte(`{"task":"evil"}`))
	sigWrong := signer.Sign(now.Unix(), "api:3000", "POST", "/items", "req-bad", wrongDigest, nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/items",
		Authority:       "api:3000",
		RequestID:       "req-bad",
		SignatureHeader: sigWrong,
		ContentDigest:   wrongDigest,
		Body:            smallBody,
	}); !errors.Is(err, plat5http.ErrDigestMismatch) {
		t.Fatalf("wrong small digest: got %v, want ErrDigestMismatch", err)
	}
}

func TestVerifyHTTPDuplicateHeaders(t *testing.T) {
	seed := testSeedB64(13)
	signer, err := plat5http.NewSignerFromSeed(plat5http.PlaneCustomer, seed, "k1")
	if err != nil {
		t.Fatal(err)
	}
	_, pubB64, err := plat5http.PublicKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := plat5http.ParsePublicKeys("k1=" + pubB64)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	v := plat5http.NewVerifier(plat5http.VerifierConfig{
		CustomerKeys: keys,
		Now:          func() time.Time { return now },
	})

	body := []byte(`{"ok":true}`)
	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://api:3000/items", bytes.NewReader(body))
		req.Host = "api:3000"
		req.Header.Set(plat5http.HeaderRequestID, "req-1")
		if err := signer.SignRequest(req, body, now.Unix()); err != nil {
			t.Fatal(err)
		}
		return req
	}

	if _, err := v.VerifyHTTP(makeReq(), body); err != nil {
		t.Fatalf("baseline VerifyHTTP failed: %v", err)
	}

	for _, hdr := range []string{plat5http.HeaderSignature, plat5http.HeaderContentDigest, plat5http.HeaderRequestID} {
		t.Run("dup_"+hdr, func(t *testing.T) {
			req := makeReq()
			req.Header.Add(hdr, "second")
			if _, err := v.VerifyHTTP(req, body); !errors.Is(err, plat5http.ErrDuplicateHeader) {
				t.Fatalf("duplicate %s: got %v, want ErrDuplicateHeader", hdr, err)
			}
		})
	}
}

func TestNewVerifierFromEnvAndParseAuthorities(t *testing.T) {
	custSeed := testSeedB64(21)
	opSeed := testSeedB64(22)
	custKID, custPub, err := plat5http.PublicKeyFromSeed(custSeed)
	if err != nil {
		t.Fatal(err)
	}
	_, opPub, err := plat5http.PublicKeyFromSeed(opSeed)
	if err != nil {
		t.Fatal(err)
	}

	lookup := func(env map[string]string) func(string) string {
		return func(k string) string { return env[k] }
	}

	// Valid full env with bare customer key (default KID) and named operator key.
	v, err := plat5http.NewVerifierFromLookup(lookup(map[string]string{
		"UPSTREAM_SIGNING_PUBLIC_KEYS": custPub,
		"OPERATOR_SIGNING_PUBLIC_KEYS": "op-main=" + opPub,
		"UPSTREAM_SIGNING_AUTHORITIES": "Api:3000, api.internal:3000",
		"REQUIRE_UPSTREAM_SIGNATURE":   "true",
	}))
	if err != nil {
		t.Fatalf("NewVerifierFromLookup valid: %v", err)
	}
	if !v.Enabled() || !v.RequireSignature() {
		t.Fatalf("expected enabled=true requireSignature=true")
	}

	// Sign with bare default KID and verify.
	signer, err := plat5http.NewSignerFromSeed(plat5http.PlaneCustomer, custSeed, "")
	if err != nil {
		t.Fatal(err)
	}
	if signer.KID() != custKID {
		t.Fatalf("KID = %q, want %q", signer.KID(), custKID)
	}
	now := time.Now().UTC().Unix()
	emptyDigest := plat5http.ContentDigest(nil)
	sig := signer.Sign(now, "api:3000", "GET", "/ping", "req-env", emptyDigest, nil)
	if _, err := v.Verify(plat5http.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/ping",
		Authority:       "api:3000",
		RequestID:       "req-env",
		SignatureHeader: sig,
		ContentDigest:   emptyDigest,
	}); err != nil {
		t.Fatalf("env verifier check failed: %v", err)
	}

	// REQUIRE_UPSTREAM_SIGNATURE=true with no keys MUST fail.
	if _, err := plat5http.NewVerifierFromLookup(lookup(map[string]string{
		"REQUIRE_UPSTREAM_SIGNATURE": "true",
	})); err == nil {
		t.Fatalf("expected error when REQUIRE_UPSTREAM_SIGNATURE=true without keys")
	}

	// Invalid boolean fails.
	if _, err := plat5http.NewVerifierFromLookup(lookup(map[string]string{
		"REQUIRE_UPSTREAM_SIGNATURE": "maybe",
	})); err == nil {
		t.Fatalf("expected error for invalid REQUIRE_UPSTREAM_SIGNATURE")
	}

	// Invalid authority (with scheme/path) fails.
	if _, err := plat5http.NewVerifierFromLookup(lookup(map[string]string{
		"UPSTREAM_SIGNING_AUTHORITIES": "https://api:3000",
	})); err == nil {
		t.Fatalf("expected error for invalid authority URL")
	}
}

func TestMiddlewareStagedRolloutBodyRestoreAndRequirePlane(t *testing.T) {
	custSeed := testSeedB64(31)
	opSeed := testSeedB64(32)
	custSigner, err := plat5http.NewSignerFromSeed(plat5http.PlaneCustomer, custSeed, "c1")
	if err != nil {
		t.Fatal(err)
	}
	opSigner, err := plat5http.NewSignerFromSeed(plat5http.PlaneOperator, opSeed, "o1")
	if err != nil {
		t.Fatal(err)
	}
	_, custPub, _ := plat5http.PublicKeyFromSeed(custSeed)
	_, opPub, _ := plat5http.PublicKeyFromSeed(opSeed)
	custKeys, _ := plat5http.ParsePublicKeys("c1=" + custPub)
	opKeys, _ := plat5http.ParsePublicKeys("o1=" + opPub)

	now := time.Unix(1700000000, 0).UTC()
	verifier := plat5http.NewVerifier(plat5http.VerifierConfig{
		CustomerKeys: custKeys,
		OperatorKeys: opKeys,
		Now:          func() time.Time { return now },
	})

	for _, requireSig := range []bool{false, true} {
		reqSig := requireSig
		name := "staged_false"
		if requireSig {
			name = "enforced_true"
		}
		t.Run(name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/health/live", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			mux.HandleFunc("/tasks", func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read restored body: %v", err)
				}
				v := plat5http.VerifiedFromContext(r.Context())
				plane := "none"
				if v != nil {
					plane = v.Plane
				}
				w.Header().Set("X-Seen-Plane", plane)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(raw)
			})
			mux.Handle("/operator-only", plat5http.RequirePlane(plat5http.PlaneOperator)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})))

			handler := plat5http.Middleware(verifier, plat5http.MiddlewareConfig{
				RequireSignature: &reqSig,
				MaxBodyBytes:     128,
				Skip: func(r *http.Request) bool {
					return strings.HasPrefix(r.URL.Path, "/health/")
				},
			})(mux)

			// 1. Skipped route always passes unsigned.
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api:3000/health/live", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("health/live: got %d, want 200", rec.Code)
			}

			// 2. Unsigned request to /tasks: allowed in staged rollout (200, Verified==nil), rejected when enforced (401).
			rec = httptest.NewRecorder()
			unsignedBody := []byte(`{"title":"hello"}`)
			req := httptest.NewRequest(http.MethodPost, "http://api:3000/tasks", bytes.NewReader(unsignedBody))
			handler.ServeHTTP(rec, req)
			if requireSig {
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("unsigned enforced /tasks: got %d, want 401", rec.Code)
				}
				if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer realm="plat5"` {
					t.Fatalf("401 WWW-Authenticate = %q, want Bearer realm=\"plat5\"", got)
				}
			} else {
				if rec.Code != http.StatusOK || rec.Header().Get("X-Seen-Plane") != "none" || rec.Body.String() != string(unsignedBody) {
					t.Fatalf("unsigned staged /tasks: code=%d plane=%q body=%q", rec.Code, rec.Header().Get("X-Seen-Plane"), rec.Body.String())
				}
			}

			// 3. Invalid signature is ALWAYS 401 (even in staged rollout!).
			rec = httptest.NewRecorder()
			badReq := httptest.NewRequest(http.MethodGet, "http://api:3000/tasks", nil)
			badReq.Header.Set(plat5http.HeaderSignature, "v2,plane=customer,kid=c1,t=1700000000,sig=invalid")
			handler.ServeHTTP(rec, badReq)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("invalid sig: got %d, want 401", rec.Code)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer realm="plat5"` {
				t.Fatalf("invalid sig WWW-Authenticate = %q", got)
			}

			// 4. Valid customer signature passes /tasks, restores body verbatim, and populates VerifiedFromContext.
			rec = httptest.NewRecorder()
			signedBody := []byte(`{"title":"restored-body"}`)
			goodReq := httptest.NewRequest(http.MethodPost, "http://api:3000/tasks", bytes.NewReader(signedBody))
			goodReq.Header.Set(plat5http.HeaderRequestID, "req-good")
			goodReq.Header.Set(plat5http.HeaderMemberID, "01MEM")
			if err := custSigner.SignRequest(goodReq, signedBody, now.Unix()); err != nil {
				t.Fatal(err)
			}
			handler.ServeHTTP(rec, goodReq)
			if rec.Code != http.StatusOK || rec.Header().Get("X-Seen-Plane") != plat5http.PlaneCustomer || rec.Body.String() != string(signedBody) {
				t.Fatalf("signed /tasks: code=%d plane=%q body=%q", rec.Code, rec.Header().Get("X-Seen-Plane"), rec.Body.String())
			}

			// 5. Body exceeding MaxBodyBytes (128) with Content-Digest returns 413 Payload Too Large with max_size_bytes.
			rec = httptest.NewRecorder()
			bigBody := bytes.Repeat([]byte{'x'}, 129)
			bigReq := httptest.NewRequest(http.MethodPost, "http://api:3000/tasks", bytes.NewReader(bigBody))
			if err := custSigner.SignRequest(bigReq, bigBody, now.Unix()); err != nil {
				t.Fatal(err)
			}
			handler.ServeHTTP(rec, bigReq)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("oversized body: got %d, want 413", rec.Code)
			}
			var errEnv struct {
				Error struct {
					Code    string         `json:"code"`
					Details map[string]any `json:"details"`
				} `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &errEnv); err != nil {
				t.Fatalf("decode 413 envelope: %v", err)
			}
			if errEnv.Error.Code != "PAYLOAD_TOO_LARGE" || errEnv.Error.Details["max_size_bytes"] != float64(128) {
				t.Fatalf("unexpected 413 envelope: %s", rec.Body.String())
			}

			// 6. Customer signature on /operator-only ALWAYS gets 403 Forbidden.
			rec = httptest.NewRecorder()
			custOpReq := httptest.NewRequest(http.MethodGet, "http://api:3000/operator-only", nil)
			if err := custSigner.SignRequest(custOpReq, nil, now.Unix()); err != nil {
				t.Fatal(err)
			}
			handler.ServeHTTP(rec, custOpReq)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("customer on /operator-only: got %d, want 403", rec.Code)
			}

			// 7. Operator signature on /operator-only gets 200 OK.
			rec = httptest.NewRecorder()
			opReq := httptest.NewRequest(http.MethodGet, "http://api:3000/operator-only", nil)
			if err := opSigner.SignRequest(opReq, nil, now.Unix()); err != nil {
				t.Fatal(err)
			}
			handler.ServeHTTP(rec, opReq)
			if rec.Code != http.StatusOK {
				t.Fatalf("operator on /operator-only: got %d, want 200", rec.Code)
			}

			// 8. Unsigned request on /operator-only fails closed (401 when enforced, 403 from RequirePlane when staged).
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api:3000/operator-only", nil))
			wantCode := http.StatusForbidden
			if requireSig {
				wantCode = http.StatusUnauthorized
			}
			if rec.Code != wantCode {
				t.Fatalf("unsigned on /operator-only: got %d, want %d", rec.Code, wantCode)
			}
		})
	}
}

func TestContextExtraction(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://api:3000/items", nil)
	req.Header.Set("X-Request-ID", "req-42")
	req.Header.Set("X-Plat5-Member-Id", "01MEM")
	req.Header.Set("X-Plat5-User-Id", "01USR")
	req.Header.Set("X-Plat5-Operator-Id", "01OPR")
	req.Header.Set("X-Plat5-Organization-Id", "01ORG")
	req.Header.Set("X-Plat5-Project-Id", "01PRJ")
	req.Header.Set("X-Plat5-Cost-Center-Id", "01CC")
	// Reserved headers that MUST NOT appear in Nodes:
	req.Header.Set("X-Plat5-Signature", "v2,plane=customer,kid=k,t=1,sig=abc")
	req.Header.Set("X-Plat5-Audit-Created", "01NEW")
	req.Header.Set("X-Plat5-Audit-Member-Id", "should-exclude")
	req.Header.Set("X-Plat5-Credential-Id", "should-exclude")
	req.Header.Set("X-Plat5-Allowed-Roots-Id", "should-exclude")
	req.Header.Set("X-Plat5-Signature-Id", "should-exclude")

	verified := &plat5http.Verified{Plane: plat5http.PlaneCustomer, KID: "k1", Timestamp: 1700000000}
	req = req.WithContext(plat5http.WithVerified(req.Context(), verified))

	// Customer-plane verified request MUST clear OperatorID so customer plane cannot spoof operator identity.
	ctx := plat5http.FromRequest(req)
	if ctx.RequestID != "req-42" || ctx.MemberID != "01MEM" || ctx.UserID != "01USR" || ctx.OperatorID != "" {
		t.Fatalf("unexpected customer-plane identity fields: %+v", ctx)
	}
	if ctx.Verified != verified {
		t.Fatalf("expected Verified pointer preserved")
	}

	// Operator-plane verified request preserves OperatorID.
	opVerified := &plat5http.Verified{Plane: plat5http.PlaneOperator, KID: "op1", Timestamp: 1700000000}
	opCtx := plat5http.FromRequest(req.WithContext(plat5http.WithVerified(context.Background(), opVerified)))
	if opCtx.OperatorID != "01OPR" {
		t.Fatalf("operator-plane OperatorID = %q, want 01OPR", opCtx.OperatorID)
	}

	// Unverified request (Verified == nil) preserves header OperatorID.
	unverifiedCtx := plat5http.FromRequest(req.WithContext(context.Background()))
	if unverifiedCtx.OperatorID != "01OPR" {
		t.Fatalf("unverified OperatorID = %q, want 01OPR", unverifiedCtx.OperatorID)
	}

	// Non-canonical map keys & deterministic duplicate-case header selection.
	rawHdr := http.Header{
		"x-request-id":        {"req-lower"},
		"x-plat5-member-id":   {"mem-lower"},
		"x-plat5-user-id":     {"usr-lower"},
		"x-plat5-operator-id": {"op-lower"},
		"x-plat5-project-id":  {"prj-lower"},
		"X-Plat5-Project-Id":  {"prj-upper"},
	}
	for i := 0; i < 20; i++ {
		hctx := plat5http.FromHeaders(rawHdr)
		if hctx.RequestID != "req-lower" || hctx.MemberID != "mem-lower" || hctx.UserID != "usr-lower" || hctx.OperatorID != "op-lower" {
			t.Fatalf("non-canonical FromHeaders failed: %+v", hctx)
		}
		// Sorted ASCII order puts "X-Plat5-Project-Id" before "x-plat5-project-id" deterministically.
		if hctx.Node("project") != "prj-upper" {
			t.Fatalf("duplicate-case project = %q, want deterministic prj-upper", hctx.Node("project"))
		}
	}
	wantNodes := map[string]string{
		"organization": "01ORG",
		"project":      "01PRJ",
		"cost_center":  "01CC",
	}
	if len(ctx.Nodes) != len(wantNodes) {
		t.Fatalf("Nodes = %v, want %v", ctx.Nodes, wantNodes)
	}
	for k, v := range wantNodes {
		if ctx.Node(k) != v {
			t.Fatalf("Node(%q) = %q, want %q", k, ctx.Node(k), v)
		}
	}
	if plat5http.KindHeaderName("cost_center") != "X-Plat5-Cost-Center-Id" {
		t.Fatalf("KindHeaderName(cost_center) = %q", plat5http.KindHeaderName("cost_center"))
	}
}

func TestAuditHeadersEncodingAndValidation(t *testing.T) {
	// Visible-ASCII escaping including BMP UTF-8, non-BMP emoji surrogate pairs, DEL (0x7f), and unescaped HTML chars.
	rec := httptest.NewRecorder()
	in := map[string]any{
		"title":   "Café 🚀 <a & b>",
		"del":     "\x7f",
		"control": "line1\nline2",
	}
	if err := plat5http.SetAuditDetails(rec, in); err != nil {
		t.Fatalf("SetAuditDetails failed: %v", err)
	}
	got := rec.Header().Get(plat5http.HeaderAuditDetails)
	if !strings.Contains(got, `\u00e9`) {
		t.Fatalf("expected BMP escape \\u00e9 in %q", got)
	}
	if !strings.Contains(got, `\ud83d\ude80`) {
		t.Fatalf("expected non-BMP surrogate pair \\ud83d\\ude80 in %q", got)
	}
	if !strings.Contains(got, `\u007f`) {
		t.Fatalf("expected DEL escape \\u007f in %q", got)
	}
	if !strings.Contains(got, "<a & b>") {
		t.Fatalf("expected HTML chars unescaped in %q", got)
	}
	for i := 0; i < len(got); i++ {
		if got[i] < 0x20 || got[i] > 0x7e {
			t.Fatalf("non-visible-ASCII byte 0x%02x at %d in %q", got[i], i, got)
		}
	}
	// Must round-trip through JSON unmarshal to exact original values!
	var decoded map[string]any
	if err := json.Unmarshal([]byte(got), &decoded); err != nil {
		t.Fatalf("unmarshal encoded details: %v", err)
	}
	if decoded["title"] != in["title"] || decoded["del"] != in["del"] || decoded["control"] != in["control"] {
		t.Fatalf("round-trip mismatch: got %#v want %#v", decoded, in)
	}

	// Non-object JSON values MUST be rejected.
	for _, bad := range []any{nil, []string{"a"}, "string", 42, true} {
		if err := plat5http.SetAuditDetails(httptest.NewRecorder(), bad); !errors.Is(err, plat5http.ErrInvalidAuditDetails) {
			t.Fatalf("non-object %#v: got %v, want ErrInvalidAuditDetails", bad, err)
		}
	}

	// Over 4096 bytes MUST be rejected without writing header.
	overRec := httptest.NewRecorder()
	err := plat5http.SetAuditDetails(overRec, map[string]any{"big": strings.Repeat("🚀", 400)}) // 400 * 12 = 4800 > 4096
	if !errors.Is(err, plat5http.ErrAuditDetailsTooLarge) {
		t.Fatalf("over 4096B: got %v, want ErrAuditDetailsTooLarge", err)
	}
	if overRec.Header().Get(plat5http.HeaderAuditDetails) != "" {
		t.Fatalf("header must not be written on error")
	}

	// SetAuditCreated validation (1..128 bytes visible ASCII, single segment without '/').
	createdRec := httptest.NewRecorder()
	if err := plat5http.SetAuditCreated(createdRec, "01jbx12345"); err != nil {
		t.Fatalf("SetAuditCreated valid: %v", err)
	}
	if createdRec.Header().Get(plat5http.HeaderAuditCreated) != "01jbx12345" {
		t.Fatalf("unexpected created header")
	}
	for _, badID := range []string{"", "a/b", "has space", "café", strings.Repeat("a", 129)} {
		r := httptest.NewRecorder()
		if err := plat5http.SetAuditCreated(r, badID); !errors.Is(err, plat5http.ErrInvalidAuditID) {
			t.Fatalf("bad created id %q: got %v, want ErrInvalidAuditID", badID, err)
		}
		if r.Header().Get(plat5http.HeaderAuditCreated) != "" {
			t.Fatalf("created header should stay empty on invalid id %q", badID)
		}
	}

	// SetAuditNodes validation (1..32 valid node IDs + valid member ID).
	nodesRec := httptest.NewRecorder()
	if err := plat5http.SetAuditNodes(nodesRec, []string{"01ORG", "01PRJ"}, "01MEM"); err != nil {
		t.Fatalf("SetAuditNodes valid: %v", err)
	}
	if nodesRec.Header().Get(plat5http.HeaderAuditNodes) != "01ORG,01PRJ" ||
		nodesRec.Header().Get(plat5http.HeaderAuditMember) != "01MEM" {
		t.Fatalf("unexpected audit nodes headers: %v", nodesRec.Header())
	}

	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = "01NODE"
	}
	for _, tc := range []struct {
		name   string
		nodes  []string
		member string
	}{
		{"empty_nodes", nil, "01MEM"},
		{"over_32", tooMany, "01MEM"},
		{"comma_in_node", []string{"01A,01B"}, "01MEM"},
		{"slash_in_node", []string{"01A/01B"}, "01MEM"},
		{"bad_member", []string{"01ORG"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRecorder()
			if err := plat5http.SetAuditNodes(r, tc.nodes, tc.member); err == nil {
				t.Fatalf("%s: expected error", tc.name)
			}
			if r.Header().Get(plat5http.HeaderAuditNodes) != "" || r.Header().Get(plat5http.HeaderAuditMember) != "" {
				t.Fatalf("%s: neither header should be written on error", tc.name)
			}
		})
	}
}

func TestLifecycleFollower200_204_And409Reset(t *testing.T) {
	var step atomic.Int32
	var seenQueries []string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/events" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		seenQueries = append(seenQueries, r.URL.RawQuery)
		mu.Unlock()

		switch step.Add(1) {
		case 1:
			// Initial poll returns 200 with 2 events.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"events": [
					{"id":"tl1:10:1","type":"node.purged","kind":"project","node_id":"01PRJ1","root_id":"01ORG1","occurred_at":"2026-10-27T09:14:03Z"},
					{"id":"tl1:11:2","type":"user.deleted","user_id":"01USR1","occurred_at":"2026-10-27T09:15:00Z"}
				],
				"has_more": false
			}`))
		case 2:
			// Second poll (after=tl1:11:2) gets 204 No Content.
			w.WriteHeader(http.StatusNoContent)
		case 3:
			// Third poll (still after=tl1:11:2) simulates DB timeline change -> 409 CURSOR_AHEAD.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{
				"error": {
					"type": "invalid_request_error",
					"code": "CURSOR_AHEAD",
					"message": "Cursor timeline mismatch.",
					"details": {"reason": "timeline_mismatch", "timeline": "tl2"}
				}
			}`))
		default:
			// Fourth poll (after reset -> no after param!) returns event from new timeline.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"events": [
					{"id":"tl2:1:1","type":"node.purged","kind":"project","node_id":"01PRJ2","root_id":"01ORG1","occurred_at":"2026-10-27T10:00:00Z"}
				],
				"has_more": false
			}`))
		}
	}))
	defer srv.Close()

	client := plat5http.NewLifecycleClient(srv.URL, srv.Client())
	if client.Timeout() != plat5http.DefaultLifecycleTimeout {
		t.Fatalf("expected bounded default timeout %v, got %v", plat5http.DefaultLifecycleTimeout, client.Timeout())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var received []plat5http.LifecycleEvent
	var resets []plat5http.CursorResetInfo

	err := client.FollowEvents(ctx, plat5http.FollowEventsOptions{
		Types:      []string{"node.purged", "user.deleted"},
		Limit:      50,
		RetryDelay: 10 * time.Millisecond,
		OnReset: func(ctx context.Context, info plat5http.CursorResetInfo) error {
			resets = append(resets, info)
			return nil
		},
		OnError: func(ctx context.Context, err error) error {
			return err
		},
	}, func(ctx context.Context, events []plat5http.LifecycleEvent) error {
		received = append(received, events...)
		if len(received) >= 3 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("FollowEvents returned %v, want context.Canceled", err)
	}

	if len(received) != 3 {
		t.Fatalf("received %d events, want 3: %+v", len(received), received)
	}
	if received[0].ID != "tl1:10:1" || received[1].ID != "tl1:11:2" || received[2].ID != "tl2:1:1" {
		t.Fatalf("unexpected event sequence: %+v", received)
	}
	if len(resets) != 1 || resets[0].PreviousCursor != "tl1:11:2" || resets[0].Reason != "timeline_mismatch" || resets[0].Timeline != "tl2" {
		t.Fatalf("unexpected resets: %+v", resets)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenQueries) != 4 {
		t.Fatalf("expected 4 HTTP requests, got %d: %v", len(seenQueries), seenQueries)
	}
	// Request 1: no after, has types & limit.
	if strings.Contains(seenQueries[0], "after=") || !strings.Contains(seenQueries[0], "limit=50") || !strings.Contains(seenQueries[0], "types=node.purged%2Cuser.deleted") {
		t.Fatalf("req 1 query unexpected: %q", seenQueries[0])
	}
	// Request 2 & 3: after=tl1:11:2 (204 must NOT clear or advance cursor).
	if !strings.Contains(seenQueries[1], "after=tl1%3A11%3A2") || !strings.Contains(seenQueries[2], "after=tl1%3A11%3A2") {
		t.Fatalf("req 2/3 queries unexpected: %q / %q", seenQueries[1], seenQueries[2])
	}
	// Request 4: after reset -> NO after param!
	if strings.Contains(seenQueries[3], "after=") {
		t.Fatalf("req 4 query should have cleared after after 409 reset: %q", seenQueries[3])
	}
}

func TestMiddlewareFailClosedWithoutKeys(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/items", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	boolPtr := func(b bool) *bool { return &b }

	// Zero-value MiddlewareConfig with nil verifier MUST fail closed (401).
	enforcedDefault := plat5http.Middleware(nil, plat5http.MiddlewareConfig{})(mux)
	rec := httptest.NewRecorder()
	enforcedDefault.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api:3000/items", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("nil verifier with zero-value MiddlewareConfig: got %d, want 401", rec.Code)
	}

	// Zero-value VerifierConfig (no keys) with zero-value MiddlewareConfig MUST fail closed (401).
	emptyVerifier := plat5http.NewVerifier(plat5http.VerifierConfig{})
	if !emptyVerifier.RequireSignature() {
		t.Fatalf("empty NewVerifier should default to RequireSignature()==true")
	}
	enforcedEmpty := plat5http.Middleware(emptyVerifier, plat5http.MiddlewareConfig{})(mux)
	rec = httptest.NewRecorder()
	enforcedEmpty.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api:3000/items", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("empty verifier with zero-value MiddlewareConfig: got %d, want 401", rec.Code)
	}

	// Explicit RequireSignature=&true with nil verifier fails closed (401).
	enforced := plat5http.Middleware(nil, plat5http.MiddlewareConfig{RequireSignature: boolPtr(true)})(mux)
	rec = httptest.NewRecorder()
	enforced.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api:3000/items", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("nil verifier with RequireSignature=&true: got %d, want 401", rec.Code)
	}

	// Explicit RequireSignature=&false with nil verifier acts as pass-through.
	passthrough := plat5http.Middleware(nil, plat5http.MiddlewareConfig{RequireSignature: boolPtr(false)})(mux)
	rec = httptest.NewRecorder()
	passthrough.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api:3000/items", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil verifier with RequireSignature=&false: got %d, want 200", rec.Code)
	}

	// AllowUnsigned=true on Verifier can be overridden per sub-router with RequireSignature=&true.
	stagedEmpty := plat5http.NewVerifier(plat5http.VerifierConfig{AllowUnsigned: true})
	rec = httptest.NewRecorder()
	plat5http.Middleware(stagedEmpty, plat5http.MiddlewareConfig{})(mux).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api:3000/items", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("staged empty verifier inheriting AllowUnsigned: got %d, want 200", rec.Code)
	}
	rec = httptest.NewRecorder()
	plat5http.Middleware(stagedEmpty, plat5http.MiddlewareConfig{RequireSignature: boolPtr(true)})(mux).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api:3000/items", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("staged empty verifier overridden with RequireSignature=&true: got %d, want 401", rec.Code)
	}
}

type trackingReadCloser struct {
	r         io.Reader
	bytesRead int
	closed    bool
	readErr   error
}

func (tr *trackingReadCloser) Read(p []byte) (int, error) {
	if tr.readErr != nil {
		return 0, tr.readErr
	}
	n, err := tr.r.Read(p)
	tr.bytesRead += n
	return n, err
}

func (tr *trackingReadCloser) Close() error {
	tr.closed = true
	return nil
}

func TestMiddlewarePreBodyValidationStreamingAndErrors(t *testing.T) {
	seed := testSeedB64(41)
	signer, err := plat5http.NewSignerFromSeed(plat5http.PlaneCustomer, seed, "k1")
	if err != nil {
		t.Fatal(err)
	}
	_, pub, _ := plat5http.PublicKeyFromSeed(seed)
	keys, _ := plat5http.ParsePublicKeys("k1=" + pub)
	now := time.Unix(1700000000, 0).UTC()

	v := plat5http.NewVerifier(plat5http.VerifierConfig{
		CustomerKeys:        keys,
		ExpectedAuthorities: []string{"api:3000"},
		Now:                 func() time.Time { return now },
	})

	// 1. Unauthenticated / invalid signature MUST NOT read a single byte of r.Body.
	for _, tc := range []struct {
		name string
		sig  string
		host string
	}{
		{"forged_sig_valid_kid", "v2,plane=customer,kid=k1,t=1700000000,sig=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64)), "api:3000"},
		{"unknown_kid", "v2,plane=customer,kid=nope,t=1700000000,sig=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64)), "api:3000"},
		{"expired", "v2,plane=customer,kid=k1,t=1600000000,sig=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64)), "api:3000"},
		{"wrong_authority", "v2,plane=customer,kid=k1,t=1700000000,sig=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64)), "evil:3000"},
		{"sig_with_newline", "v2,plane=customer,kid=k1,t=1700000000,sig=AAAA\nBBBB", "api:3000"},
	} {
		t.Run("no_body_read_"+tc.name, func(t *testing.T) {
			tracker := &trackingReadCloser{r: bytes.NewReader(bytes.Repeat([]byte{'a'}, 1024*1024))}
			req := httptest.NewRequest(http.MethodPost, "http://"+tc.host+"/upload", nil)
			req.Host = tc.host
			req.Body = tracker
			req.Header.Set(plat5http.HeaderSignature, tc.sig)
			req.Header.Set(plat5http.HeaderContentDigest, plat5http.ContentDigest([]byte("fake")))

			rec := httptest.NewRecorder()
			plat5http.Middleware(v, plat5http.MiddlewareConfig{MaxBodyBytes: 128})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Fatal("invalid request must not reach handler")
			})).ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("got status %d, want 401", rec.Code)
			}
			if tracker.bytesRead != 0 {
				t.Fatalf("unauthenticated request read %d body bytes, want 0", tracker.bytesRead)
			}
		})
	}

	// 2. Streaming > 1 MiB upload WITHOUT Content-Digest MUST pass through (NOT 413!)
	// even when MaxBodyBytes is small (128 bytes), restoring the entire body & Close().
	t.Run("streaming_over_max_body_bytes_without_digest", func(t *testing.T) {
		streamPayload := bytes.Repeat([]byte("stream-chunk-0123456789!"), 60000) // ~1.44 MiB > DefaultMaxBodyBytes
		tracker := &trackingReadCloser{r: bytes.NewReader(streamPayload)}
		req := httptest.NewRequest(http.MethodPost, "http://api:3000/upload", nil)
		req.Host = "api:3000"
		req.Body = tracker
		req.Header.Set(plat5http.HeaderRequestID, "req-stream")
		if err := signer.SignRequest(req, streamPayload, now.Unix()); err != nil {
			t.Fatal(err)
		}
		if req.Header.Get(plat5http.HeaderContentDigest) != "" {
			t.Fatalf("SignRequest should not emit Content-Digest for >64 KiB body")
		}

		var gotBody []byte
		rec := httptest.NewRecorder()
		plat5http.Middleware(v, plat5http.MiddlewareConfig{MaxBodyBytes: 128})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tracker.bytesRead > plat5http.MaxDigestBodySize+4096 {
				t.Errorf("middleware peeked too much before handler: %d bytes", tracker.bytesRead)
			}
			var readErr error
			gotBody, readErr = io.ReadAll(r.Body)
			if readErr != nil {
				t.Errorf("read streamed body: %v", readErr)
			}
			_ = r.Body.Close()
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("streaming upload got status %d (%s), want 200", rec.Code, rec.Body.String())
		}
		if !bytes.Equal(gotBody, streamPayload) {
			t.Fatalf("streamed body mismatch: got %d bytes, want %d", len(gotBody), len(streamPayload))
		}
		if !tracker.closed {
			t.Fatalf("expected restored r.Body.Close() to close original body")
		}
	})

	// 3. DisableBodyDigestCheck leaves r.Body completely untouched when Content-Digest is absent.
	t.Run("disable_body_digest_leaves_body_untouched", func(t *testing.T) {
		vNoDigest := plat5http.NewVerifier(plat5http.VerifierConfig{
			CustomerKeys:           keys,
			ExpectedAuthorities:    []string{"api:3000"},
			DisableBodyDigestCheck: true,
			Now:                    func() time.Time { return now },
		})
		payload := []byte("small streaming body")
		tracker := &trackingReadCloser{r: bytes.NewReader(payload)}
		req := httptest.NewRequest(http.MethodPost, "http://api:3000/raw", nil)
		req.Host = "api:3000"
		req.Body = tracker
		sig := signer.Sign(now.Unix(), "api:3000", "POST", "/raw", "", "", nil)
		req.Header.Set(plat5http.HeaderSignature, sig)

		rec := httptest.NewRecorder()
		plat5http.Middleware(vNoDigest, plat5http.MiddlewareConfig{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tracker.bytesRead != 0 {
				t.Errorf("expected 0 bytes read before handler when DisableBodyDigestCheck=true, got %d", tracker.bytesRead)
			}
			got, _ := io.ReadAll(r.Body)
			if !bytes.Equal(got, payload) {
				t.Errorf("got %q, want %q", got, payload)
			}
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("got %d, want 200", rec.Code)
		}
	})

	// 4. *http.MaxBytesError maps to 413 PAYLOAD_TOO_LARGE with max_size_bytes.
	t.Run("max_bytes_error_returns_413", func(t *testing.T) {
		body := bytes.Repeat([]byte{'a'}, 100)
		req := httptest.NewRequest(http.MethodPost, "http://api:3000/limited", bytes.NewReader(body))
		req.Host = "api:3000"
		if err := signer.SignRequest(req, body, now.Unix()); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		req.Body = http.MaxBytesReader(rec, req.Body, 50)
		plat5http.Middleware(v, plat5http.MiddlewareConfig{MaxBodyBytes: 1024})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("oversized request must not reach handler")
		})).ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("got status %d, want 413", rec.Code)
		}
		var env struct {
			Error struct {
				Code    string         `json:"code"`
				Details map[string]any `json:"details"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		if env.Error.Code != "PAYLOAD_TOO_LARGE" || env.Error.Details["max_size_bytes"] != float64(50) {
			t.Fatalf("unexpected 413 body: %s", rec.Body.String())
		}
	})

	// 5. Generic body read error maps to 400 BAD_REQUEST with `"details":null` (NOT 401).
	t.Run("generic_body_read_error_returns_400_with_null_details", func(t *testing.T) {
		body := []byte(`{"ok":true}`)
		req := httptest.NewRequest(http.MethodPost, "http://api:3000/broken", nil)
		req.Host = "api:3000"
		req.Header.Set(plat5http.HeaderRequestID, "req-broken")
		if err := signer.SignRequest(req, body, now.Unix()); err != nil {
			t.Fatal(err)
		}
		req.Body = &trackingReadCloser{readErr: io.ErrUnexpectedEOF}

		rec := httptest.NewRecorder()
		plat5http.Middleware(v, plat5http.MiddlewareConfig{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("broken body request must not reach handler")
		})).ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("got status %d, want 400", rec.Code)
		}
		raw := rec.Body.String()
		if !strings.Contains(raw, `"code":"BAD_REQUEST"`) || !strings.Contains(raw, `"details":null`) || !strings.Contains(raw, `"request_id":"req-broken"`) {
			t.Fatalf("unexpected 400 envelope: %s", raw)
		}
	})
}

func TestSignRequestGuardsAndCaseInsensitiveHeaders(t *testing.T) {
	seed := testSeedB64(43)
	signer, err := plat5http.NewSignerFromSeed(plat5http.PlaneCustomer, seed, "k1")
	if err != nil {
		t.Fatal(err)
	}
	_, pub, _ := plat5http.PublicKeyFromSeed(seed)
	keys, _ := plat5http.ParsePublicKeys("k1=" + pub)
	now := time.Unix(1700000000, 0).UTC()
	v := plat5http.NewVerifier(plat5http.VerifierConfig{
		CustomerKeys: keys,
		Now:          func() time.Time { return now },
	})

	// Nil URL returns error instead of panicking.
	if err := signer.SignRequest(&http.Request{Method: http.MethodGet}, nil, now.Unix()); err == nil {
		t.Fatalf("expected error for nil r.URL")
	}
	if err := signer.SignRequest(nil, nil, now.Unix()); err == nil {
		t.Fatalf("expected error for nil *http.Request")
	}

	// Nil r.Header is initialized and empty body emits Content-Digest.
	req := httptest.NewRequest(http.MethodGet, "http://api:3000/ping", nil)
	req.Host = "api:3000"
	req.Header = nil
	if err := signer.SignRequest(req, nil, now.Unix()); err != nil {
		t.Fatalf("SignRequest nil header: %v", err)
	}
	if got := req.Header.Get(plat5http.HeaderContentDigest); got != plat5http.ContentDigest(nil) {
		t.Fatalf("empty body Content-Digest = %q, want %q", got, plat5http.ContentDigest(nil))
	}
	if _, err := v.VerifyHTTP(req, nil); err != nil {
		t.Fatalf("VerifyHTTP after SignRequest(nil header): %v", err)
	}

	// Non-canonical x-request-id is picked up case-insensitively.
	req2 := httptest.NewRequest(http.MethodGet, "http://api:3000/ping", nil)
	req2.Host = "api:3000"
	req2.Header = http.Header{"x-request-id": {"req-noncanonical"}}
	if err := signer.SignRequest(req2, nil, now.Unix()); err != nil {
		t.Fatalf("SignRequest non-canonical x-request-id: %v", err)
	}
	if _, err := v.VerifyHTTP(req2, nil); err != nil {
		t.Fatalf("VerifyHTTP with non-canonical x-request-id failed: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLifecycleFollowerHardeningInMemory(t *testing.T) {
	t.Run("decodes_creator_member_id_and_request_id", func(t *testing.T) {
		client := plat5http.NewLifecycleClient("http://identity.internal:3001", &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body := `{"events":[{"id":"tl1:1:1","type":"node.created","kind":"project","node_id":"01PRJ","creator_member_id":"01CREATOR","request_id":"req-99","occurred_at":"2026-10-27T09:14:03Z"}],"has_more":false}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		})
		page, err := client.FetchPage(context.Background(), plat5http.FetchEventsOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Events) != 1 || page.Events[0].CreatorMemberID != "01CREATOR" || page.Events[0].RequestID != "req-99" {
			t.Fatalf("unexpected decoded event: %+v", page.Events)
		}
	})

	t.Run("proxy_html_409_does_not_reset_cursor", func(t *testing.T) {
		var calls atomic.Int32
		var seenAfter []string
		var resetCalls atomic.Int32
		var errCalls atomic.Int32

		client := plat5http.NewLifecycleClient("http://identity.internal:3001", &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				seenAfter = append(seenAfter, r.URL.Query().Get("after"))
				switch calls.Add(1) {
				case 1:
					return &http.Response{
						StatusCode: http.StatusConflict,
						Header:     http.Header{"Content-Type": {"text/html"}},
						Body:       io.NopCloser(strings.NewReader("<html><body>409 Conflict</body></html>")),
					}, nil
				case 2:
					return &http.Response{
						StatusCode: http.StatusConflict,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"error":{"code":"OTHER_CONFLICT","message":"not cursor"}}`)),
					}, nil
				default:
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"events":[{"id":"tl1:2:1","type":"user.deleted","occurred_at":"2026-10-27T09:14:03Z"}],"has_more":false}`)),
					}, nil
				}
			}),
		})

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := client.FollowEvents(ctx, plat5http.FollowEventsOptions{
			After:      "tl1:1:1",
			RetryDelay: 5 * time.Millisecond,
			OnReset: func(ctx context.Context, info plat5http.CursorResetInfo) error {
				resetCalls.Add(1)
				return nil
			},
			OnError: func(ctx context.Context, err error) error {
				var httpErr *plat5http.LifecycleHTTPError
				if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusConflict {
					t.Errorf("expected LifecycleHTTPError 409, got %T %v", err, err)
				}
				if errors.Is(err, plat5http.ErrCursorAhead) {
					t.Errorf("non-CURSOR_AHEAD 409 must NOT wrap ErrCursorAhead")
				}
				errCalls.Add(1)
				return nil
			},
		}, func(ctx context.Context, events []plat5http.LifecycleEvent) error {
			cancel()
			return nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("FollowEvents err = %v, want context.Canceled", err)
		}
		if resetCalls.Load() != 0 {
			t.Fatalf("OnReset called %d times, want 0", resetCalls.Load())
		}
		if errCalls.Load() != 2 {
			t.Fatalf("OnError called %d times, want 2", errCalls.Load())
		}
		for i, a := range seenAfter {
			if a != "tl1:1:1" {
				t.Fatalf("call %d wiped cursor: after=%q, want tl1:1:1", i, a)
			}
		}
	})

	t.Run("rejects_empty_event_id_and_oversized_response", func(t *testing.T) {
		emptyIDClient := plat5http.NewLifecycleClient("http://identity.internal:3001", &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"events":[{"id":"","type":"user.deleted","occurred_at":"2026-10-27T09:14:03Z"}],"has_more":false}`)),
				}, nil
			}),
		})
		if _, err := emptyIDClient.FetchPage(context.Background(), plat5http.FetchEventsOptions{}); err == nil {
			t.Fatalf("expected error for event with empty id")
		}

		oversizedClient := plat5http.NewLifecycleClient("http://identity.internal:3001", &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				big := `{"events":[{"id":"1","type":"` + strings.Repeat("a", 4<<20) + `"}],"has_more":false}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(big)),
				}, nil
			}),
		})
		if _, err := oversizedClient.FetchPage(context.Background(), plat5http.FetchEventsOptions{}); err == nil {
			t.Fatalf("expected error for >4 MiB lifecycle response")
		}
	})

	t.Run("spin_loop_backoff_on_empty_cursor_409_and_fast_204", func(t *testing.T) {
		// 1. Empty-cursor 409 CURSOR_AHEAD backs off by RetryDelay.
		var resetCount atomic.Int32
		client409 := plat5http.NewLifecycleClient("http://identity.internal:3001", &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusConflict,
					Body:       io.NopCloser(strings.NewReader(`{"error":{"code":"CURSOR_AHEAD","details":{"reason":"ahead"}}}`)),
				}, nil
			}),
		})
		ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel1()
		start := time.Now()
		_ = client409.FollowEvents(ctx1, plat5http.FollowEventsOptions{
			RetryDelay: 40 * time.Millisecond,
			OnReset: func(ctx context.Context, info plat5http.CursorResetInfo) error {
				if resetCount.Add(1) >= 2 {
					cancel1()
				}
				return nil
			},
		}, func(ctx context.Context, events []plat5http.LifecycleEvent) error { return nil })
		if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
			t.Fatalf("empty-cursor 409 spun without backoff: elapsed=%v", elapsed)
		}

		// 2. Fast 204 backs off by min(250ms, RetryDelay).
		var pollCount atomic.Int32
		client204 := plat5http.NewLifecycleClient("http://identity.internal:3001", &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if pollCount.Add(1) >= 3 {
					return nil, context.Canceled
				}
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Body:       http.NoBody,
				}, nil
			}),
		})
		ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel2()
		start2 := time.Now()
		_ = client204.FollowEvents(ctx2, plat5http.FollowEventsOptions{
			RetryDelay: 30 * time.Millisecond,
			OnError: func(ctx context.Context, err error) error {
				cancel2()
				return err
			},
		}, func(ctx context.Context, events []plat5http.LifecycleEvent) error { return nil })
		if elapsed := time.Since(start2); elapsed < 50*time.Millisecond {
			t.Fatalf("fast 204 spun without backoff: elapsed=%v", elapsed)
		}
	})
}

func TestCrossLanguageGoldenVector(t *testing.T) {
	signer, err := plat5http.NewSignerFromSeed(plat5http.PlaneCustomer, testSeedB64(7), "k-1")
	if err != nil {
		t.Fatal(err)
	}
	digest := plat5http.ContentDigest([]byte("payload"))
	if digest != "sha-256=:I59Z7VXnN8dxR89VrQwbAwttfudIp0JpUvm4UtWpNeU=:" {
		t.Fatalf("digest = %q", digest)
	}
	sig := signer.Sign(1700000042, "identity:3000", "POST", "/projects/01jbx/items?active=true", "req-123", digest, []plat5http.Header{
		{Name: "X-Plat5-Project-Id", Value: "01jbx"},
		{Name: "X-Plat5-Member-Id", Value: "01jby"},
	})
	const wantSig = "v2,plane=customer,kid=k-1,t=1700000042,sig=gETm5GKgur1JXl_AskQxX_JqRVfA5HaUsxUXIHmNT2xcRjOUiVd7hvTONEbS9sIWLoCdnxt_-YTD48Ml13cNDw"
	if sig != wantSig {
		t.Fatalf("cross-language signature mismatch:\ngot:  %q\nwant: %q", sig, wantSig)
	}
}
