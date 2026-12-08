package signing_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/plat5dev/plat5/internal/svc/signing"
)

func seedB64(b byte) string {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = b
	}
	return base64.RawURLEncoding.EncodeToString(seed)
}

func TestV2SignVerifyPlaneIsolationAuthorityAndBodyDigest(t *testing.T) {
	custSeed := seedB64(7)
	opSeed := seedB64(9)

	custSigner, err := signing.NewSignerFromSeed(signing.PlaneCustomer, custSeed, "cust-1")
	if err != nil {
		t.Fatal(err)
	}
	opSigner, err := signing.NewSignerFromSeed(signing.PlaneOperator, opSeed, "op-1")
	if err != nil {
		t.Fatal(err)
	}

	_, custPubB64, err := signing.PublicKeyFromSeed(custSeed)
	if err != nil {
		t.Fatal(err)
	}
	_, opPubB64, err := signing.PublicKeyFromSeed(opSeed)
	if err != nil {
		t.Fatal(err)
	}

	custKeys, err := signing.ParsePublicKeys("cust-1=" + custPubB64)
	if err != nil {
		t.Fatal(err)
	}
	opKeys, err := signing.ParsePublicKeys("op-1=" + opPubB64)
	if err != nil {
		t.Fatal(err)
	}

	fixedNow := time.Unix(1700000000, 0).UTC()
	v := signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys:        custKeys,
		OperatorKeys:        opKeys,
		ExpectedAuthorities: []string{"identity:3000"},
		RequireBodyDigest:   true,
		Now:                 func() time.Time { return fixedNow },
	})

	body := []byte(`{"name":"Acme"}`)
	digest := signing.ContentDigest(body)
	headers := []signing.Header{
		{Name: "X-Plat5-Organization-Id", Value: "01ORG"},
		{Name: "X-Plat5-Member-Id", Value: "01MEM"},
		{Name: "X-Ignored", Value: "nope"},
	}

	sig := custSigner.Sign(fixedNow.Unix(), "identity:3000", "POST", "/nodes/01ORG?x=1", "req-1", digest, headers)
	res, err := v.Verify(signing.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes/01ORG?x=1",
		Authority:       "IDENTITY:3000", // case-insensitive authority canonicalization
		RequestID:       "req-1",
		SignatureHeader: sig,
		ContentDigest:   digest,
		Body:            body,
		Headers:         headers,
	})
	if err != nil {
		t.Fatalf("expected valid customer signature, got %v", err)
	}
	if res.Plane != signing.PlaneCustomer || res.KID != "cust-1" {
		t.Fatalf("unexpected verified metadata: %+v", res)
	}

	// Operator plane signs with operator key and empty-body Content-Digest and verifies cleanly.
	emptyDigest := signing.ContentDigest(nil)
	opSig := opSigner.Sign(fixedNow.Unix(), "identity:3000", "GET", "/nodes/01ORG", "req-2", emptyDigest, []signing.Header{
		{Name: "X-Plat5-Operator-Id", Value: "op-usr-1"},
	})
	res2, err := v.Verify(signing.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-2",
		SignatureHeader: opSig,
		ContentDigest:   emptyDigest,
		Headers:         []signing.Header{{Name: "X-Plat5-Operator-Id", Value: "op-usr-1"}},
	})
	if err != nil || res2.Plane != signing.PlaneOperator || res2.KID != "op-1" {
		t.Fatalf("expected valid operator signature, got res=%+v err=%v", res2, err)
	}

	// Empty-body request without Content-Digest MUST fail with ErrMissingDigest when RequireBodyDigest is enabled.
	opSigNoDigest := opSigner.Sign(fixedNow.Unix(), "identity:3000", "GET", "/nodes/01ORG", "req-2-nodig", "", nil)
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-2-nodig",
		SignatureHeader: opSigNoDigest,
	}); !errors.Is(err, signing.ErrMissingDigest) {
		t.Fatalf("expected ErrMissingDigest for empty body without Content-Digest, got %v", err)
	}

	// Injecting a >64 KiB body onto a request signed with an empty-body digest MUST fail with ErrDigestMismatch.
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-2",
		SignatureHeader: opSig,
		ContentDigest:   emptyDigest,
		Body:            bytes.Repeat([]byte{'x'}, signing.MaxDigestBodySize+1),
		Headers:         []signing.Header{{Name: "X-Plat5-Operator-Id", Value: "op-usr-1"}},
	}); !errors.Is(err, signing.ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch when >64 KiB body injected onto empty-body digest, got %v", err)
	}

	// Cross-plane forgery: signing as plane=operator with customer key MUST fail even if same kid exists in customer ring!
	evilOpSigner, err := signing.NewSignerFromSeed(signing.PlaneOperator, custSeed, "cust-1")
	if err != nil {
		t.Fatal(err)
	}
	evilSig := evilOpSigner.Sign(fixedNow.Unix(), "identity:3000", "GET", "/nodes/01ORG", "req-3", "", nil)
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-3",
		SignatureHeader: evilSig,
	}); !errors.Is(err, signing.ErrUnknownKey) {
		t.Fatalf("expected ErrUnknownKey on cross-plane key use, got %v", err)
	}

	// Authority replay to another service MUST fail.
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes/01ORG?x=1",
		Authority:       "audit:3002",
		RequestID:       "req-1",
		SignatureHeader: sig,
		ContentDigest:   digest,
		Body:            body,
		Headers:         headers,
	}); !errors.Is(err, signing.ErrAuthorityMismatch) {
		t.Fatalf("expected ErrAuthorityMismatch, got %v", err)
	}

	// Body tampering MUST fail Content-Digest check.
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes/01ORG?x=1",
		Authority:       "identity:3000",
		RequestID:       "req-1",
		SignatureHeader: sig,
		ContentDigest:   digest,
		Body:            []byte(`{"name":"Evil"}`),
		Headers:         headers,
	}); !errors.Is(err, signing.ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}

	// Stripping Content-Digest breaks signature / fails RequireBodyDigest.
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes/01ORG?x=1",
		Authority:       "identity:3000",
		RequestID:       "req-1",
		SignatureHeader: sig,
		Body:            body,
		Headers:         headers,
	}); !errors.Is(err, signing.ErrMissingDigest) {
		t.Fatalf("expected ErrMissingDigest, got %v", err)
	}

	// Clock skew outside ±60s MUST fail.
	oldSig := custSigner.Sign(fixedNow.Unix()-120, "identity:3000", "GET", "/nodes/01ORG", "req-4", emptyDigest, nil)
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-4",
		SignatureHeader: oldSig,
		ContentDigest:   emptyDigest,
	}); !errors.Is(err, signing.ErrExpiredSignature) {
		t.Fatalf("expected ErrExpiredSignature, got %v", err)
	}

	// Strict signature header parsing: reject leading '+', leading '0', non-canonical base64 padding bits, and CR/LF in sig.
	sigParts := bytes.Split([]byte(opSig), []byte(","))
	sigVal := string(bytes.TrimPrefix(sigParts[4], []byte("sig=")))
	for name, badHdr := range map[string]string{
		"leading_plus_ts": "v2,plane=operator,kid=op-1,t=+1700000000,sig=" + sigVal,
		"leading_zero_ts": "v2,plane=operator,kid=op-1,t=01700000000,sig=" + sigVal,
		"sig_with_lf":     "v2,plane=operator,kid=op-1,t=1700000000,sig=" + sigVal[:20] + "\n" + sigVal[20:],
		"sig_with_cr":     "v2,plane=operator,kid=op-1,t=1700000000,sig=" + sigVal[:20] + "\r" + sigVal[20:],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(signing.VerifyInput{
				Method:          "GET",
				PathAndQuery:    "/nodes/01ORG",
				Authority:       "identity:3000",
				RequestID:       "req-2",
				SignatureHeader: badHdr,
				ContentDigest:   emptyDigest,
				Headers:         []signing.Header{{Name: "X-Plat5-Operator-Id", Value: "op-usr-1"}},
			}); !errors.Is(err, signing.ErrInvalidSignature) {
				t.Fatalf("%s: got %v, want ErrInvalidSignature", name, err)
			}
		})
	}

	// v1 downgrade MUST fail.
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-5",
		SignatureHeader: "v1,kid=cust-1,t=1700000000,sig=AAAA",
	}); !errors.Is(err, signing.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on v1 downgrade, got %v", err)
	}
}

func TestMaxDigestBodySizeBoundaryAndLargeBodyDigest(t *testing.T) {
	if signing.MaxDigestBodySize != 65536 {
		t.Fatalf("MaxDigestBodySize = %d, want 65536", signing.MaxDigestBodySize)
	}
	seed := seedB64(11)
	signer, err := signing.NewSignerFromSeed(signing.PlaneCustomer, seed, "k1")
	if err != nil {
		t.Fatal(err)
	}
	_, pubB64, err := signing.PublicKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := signing.ParsePublicKeys("k1=" + pubB64)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	v := signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys:      keys,
		RequireBodyDigest: true,
		Now:               func() time.Time { return now },
	})

	// Exactly 64 KiB without Content-Digest MUST be rejected with ErrMissingDigest.
	exact64K := bytes.Repeat([]byte{'a'}, signing.MaxDigestBodySize)
	sigNoDigest := signer.Sign(now.Unix(), "identity:3000", "POST", "/nodes", "req-64k", "", nil)
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes",
		Authority:       "identity:3000",
		RequestID:       "req-64k",
		SignatureHeader: sigNoDigest,
		Body:            exact64K,
	}); !errors.Is(err, signing.ErrMissingDigest) {
		t.Fatalf("exact 64 KiB without digest: got %v, want ErrMissingDigest", err)
	}

	// 64 KiB + 1 byte without Content-Digest (streamed past gateway buffer) succeeds when signed with empty digest.
	over64K := bytes.Repeat([]byte{'b'}, signing.MaxDigestBodySize+1)
	sigOverNoDigest := signer.Sign(now.Unix(), "identity:3000", "POST", "/nodes", "req-over", "", nil)
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes",
		Authority:       "identity:3000",
		RequestID:       "req-over",
		SignatureHeader: sigOverNoDigest,
		Body:            over64K,
	}); err != nil {
		t.Fatalf("64 KiB + 1 without digest: unexpected error %v", err)
	}

	// 64 KiB + 1 byte WITH Content-Digest MUST still verify SHA-256 against the full body.
	overDigest := signing.ContentDigest(over64K)
	sigOverWithDigest := signer.Sign(now.Unix(), "identity:3000", "POST", "/nodes", "req-over-d", overDigest, nil)
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes",
		Authority:       "identity:3000",
		RequestID:       "req-over-d",
		SignatureHeader: sigOverWithDigest,
		ContentDigest:   overDigest,
		Body:            over64K,
	}); err != nil {
		t.Fatalf("64 KiB + 1 with matching digest: unexpected error %v", err)
	}

	tampered := append([]byte(nil), over64K...)
	tampered[len(tampered)-1] = 'c'
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes",
		Authority:       "identity:3000",
		RequestID:       "req-over-d",
		SignatureHeader: sigOverWithDigest,
		ContentDigest:   overDigest,
		Body:            tampered,
	}); !errors.Is(err, signing.ErrDigestMismatch) {
		t.Fatalf("64 KiB + 1 with tampered last byte: got %v, want ErrDigestMismatch", err)
	}

	// Stripping Content-Digest on a >64 KiB request that was signed WITH a digest MUST still fail signature check.
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "POST",
		PathAndQuery:    "/nodes",
		Authority:       "identity:3000",
		RequestID:       "req-over-d",
		SignatureHeader: sigOverWithDigest,
		Body:            over64K,
	}); !errors.Is(err, signing.ErrInvalidSignature) {
		t.Fatalf("64 KiB + 1 stripped digest: got %v, want ErrInvalidSignature", err)
	}
}

func TestVerifyHTTPRejectsDuplicateHeaders(t *testing.T) {
	seed := seedB64(13)
	signer, err := signing.NewSignerFromSeed(signing.PlaneCustomer, seed, "k1")
	if err != nil {
		t.Fatal(err)
	}
	_, pubB64, err := signing.PublicKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := signing.ParsePublicKeys("k1=" + pubB64)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	v := signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys:      keys,
		RequireBodyDigest: true,
		Now:               func() time.Time { return now },
	})

	body := []byte(`{"ok":true}`)
	digest := signing.ContentDigest(body)
	sig := signer.Sign(now.Unix(), "identity:3000", "POST", "/nodes", "req-1", digest, nil)

	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://identity:3000/nodes", bytes.NewReader(body))
		req.Host = "identity:3000"
		req.Header.Set("X-Request-ID", "req-1")
		req.Header.Set(signing.ContentDigestHeader, digest)
		req.Header.Set(signing.HeaderName, sig)
		return req
	}

	if _, err := v.VerifyHTTP(makeReq(), body); err != nil {
		t.Fatalf("baseline VerifyHTTP failed: %v", err)
	}

	for _, hdr := range []string{signing.HeaderName, signing.ContentDigestHeader, "X-Request-ID"} {
		t.Run("dup_"+hdr, func(t *testing.T) {
			req := makeReq()
			req.Header.Add(hdr, "second-value")
			if _, err := v.VerifyHTTP(req, body); !errors.Is(err, signing.ErrDuplicateHeader) {
				t.Fatalf("duplicate %s: got %v, want ErrDuplicateHeader", hdr, err)
			}
		})
	}
}

func TestParseAuthorities(t *testing.T) {
	got, err := signing.ParseAuthorities(" Identity:3000, identity.internal:3000 , identity:3000, [::1]:3000 ")
	if err != nil {
		t.Fatalf("ParseAuthorities valid: %v", err)
	}
	want := []string{"identity:3000", "identity.internal:3000", "[::1]:3000"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if empty, err := signing.ParseAuthorities("  "); err != nil || len(empty) != 0 {
		t.Fatalf("empty authorities: got %v err %v", empty, err)
	}
	for _, bad := range []string{"http://identity:3000", "identity:3000/path", "identity:3000?x=1", "user@identity:3000", "id entity:3000"} {
		if _, err := signing.ParseAuthorities(bad); err == nil {
			t.Errorf("expected error for invalid authority %q", bad)
		}
	}
}
