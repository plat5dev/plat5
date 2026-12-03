package signing_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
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

	// Operator plane signs with operator key and verifies cleanly.
	opSig := opSigner.Sign(fixedNow.Unix(), "identity:3000", "GET", "/nodes/01ORG", "req-2", "", []signing.Header{
		{Name: "X-Plat5-Operator-Id", Value: "op-usr-1"},
	})
	res2, err := v.Verify(signing.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-2",
		SignatureHeader: opSig,
		Headers:         []signing.Header{{Name: "X-Plat5-Operator-Id", Value: "op-usr-1"}},
	})
	if err != nil || res2.Plane != signing.PlaneOperator || res2.KID != "op-1" {
		t.Fatalf("expected valid operator signature, got res=%+v err=%v", res2, err)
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
	oldSig := custSigner.Sign(fixedNow.Unix()-120, "identity:3000", "GET", "/nodes/01ORG", "req-4", "", nil)
	if _, err := v.Verify(signing.VerifyInput{
		Method:          "GET",
		PathAndQuery:    "/nodes/01ORG",
		Authority:       "identity:3000",
		RequestID:       "req-4",
		SignatureHeader: oldSig,
	}); !errors.Is(err, signing.ErrExpiredSignature) {
		t.Fatalf("expected ErrExpiredSignature, got %v", err)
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
