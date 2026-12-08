package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type conformanceKeySpec struct {
	Plane           string `json:"plane"`
	SeedB64URL      string `json:"seed_b64url"`
	PublicKeyB64URL string `json:"public_key_b64url"`
	KID             string `json:"kid"`
	DefaultKID      string `json:"default_kid"`
}

type conformanceBodyRepeat struct {
	Byte  string `json:"byte"`
	Count int    `json:"count"`
}

func resolveConformanceBody(utf8 string, rep *conformanceBodyRepeat) []byte {
	if rep != nil {
		return bytes.Repeat([]byte(rep.Byte), rep.Count)
	}
	return []byte(utf8)
}

type conformanceHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type conformanceSigningFixture struct {
	Keys           map[string]conformanceKeySpec `json:"keys"`
	ContentDigests []struct {
		Name       string                 `json:"name"`
		BodyUTF8   string                 `json:"body_utf8"`
		BodyRepeat *conformanceBodyRepeat `json:"body_repeat"`
		Expected   string                 `json:"expected"`
	} `json:"content_digests"`
	ValidCases []struct {
		Name                     string                 `json:"name"`
		Key                      string                 `json:"key"`
		UseDefaultKID            bool                   `json:"use_default_kid"`
		Plane                    string                 `json:"plane"`
		Timestamp                int64                  `json:"timestamp"`
		Now                      int64                  `json:"now"`
		MaxSkewSeconds           int64                  `json:"max_skew_seconds"`
		ExpectedAuthorities      []string               `json:"expected_authorities"`
		RequireBodyDigest        bool                   `json:"require_body_digest"`
		Authority                string                 `json:"authority"`
		Method                   string                 `json:"method"`
		PathAndQuery             string                 `json:"path_and_query"`
		RequestID                string                 `json:"request_id"`
		BodyUTF8                 string                 `json:"body_utf8"`
		BodyRepeat               *conformanceBodyRepeat `json:"body_repeat"`
		IncludeContentDigest     bool                   `json:"include_content_digest"`
		Headers                  []conformanceHeader    `json:"headers"`
		IgnoredCanonicalHeaders  []conformanceHeader    `json:"ignored_canonical_headers"`
		ExpectedContentDigest    string                 `json:"expected_content_digest"`
		ExpectedCanonicalPayload string                 `json:"expected_canonical_payload"`
		ExpectedSignature        string                 `json:"expected_signature"`
	} `json:"valid_cases"`
	InvalidCases []struct {
		Name                 string                 `json:"name"`
		ExpectedError        string                 `json:"expected_error"`
		CustomerKeys         []string               `json:"customer_keys"`
		OperatorKeys         []string               `json:"operator_keys"`
		ExpectedAuthorities  []string               `json:"expected_authorities"`
		MaxSkewSeconds       int64                  `json:"max_skew_seconds"`
		RequireBodyDigest    bool                   `json:"require_body_digest"`
		Now                  int64                  `json:"now"`
		Authority            string                 `json:"authority"`
		Method               string                 `json:"method"`
		PathAndQuery         string                 `json:"path_and_query"`
		RequestID            string                 `json:"request_id"`
		BodyUTF8             string                 `json:"body_utf8"`
		BodyRepeat           *conformanceBodyRepeat `json:"body_repeat"`
		SignatureHeaders     []string               `json:"signature_headers"`
		ContentDigestHeaders []string               `json:"content_digest_headers"`
		RequestIDHeaders     []string               `json:"request_id_headers"`
		Headers              []conformanceHeader    `json:"headers"`
	} `json:"invalid_cases"`
}

func loadSigningConformanceFixture(t *testing.T) conformanceSigningFixture {
	t.Helper()
	path := filepath.Join("..", "..", "..", "testdata", "conformance", "signing_v2.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var fx conformanceSigningFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return fx
}

func decodePubKey(t *testing.T, b64 string) ed25519.PublicKey {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode pubkey %q: %v", b64, err)
	}
	return ed25519.PublicKey(raw)
}

func expectedSigningError(t *testing.T, code string) error {
	t.Helper()
	switch code {
	case "MISSING_SIGNATURE":
		return ErrMissingSignature
	case "INVALID_SIGNATURE":
		return ErrInvalidSignature
	case "UNKNOWN_KEY":
		return ErrUnknownKey
	case "EXPIRED_SIGNATURE":
		return ErrExpiredSignature
	case "AUTHORITY_MISMATCH":
		return ErrAuthorityMismatch
	case "DIGEST_MISMATCH":
		return ErrDigestMismatch
	case "MISSING_DIGEST":
		return ErrMissingDigest
	case "DUPLICATE_HEADER":
		return ErrDuplicateHeader
	default:
		t.Fatalf("unknown expected_error code %q", code)
		return nil
	}
}

func TestConformanceSigningV2(t *testing.T) {
	fx := loadSigningConformanceFixture(t)

	t.Run("keys_and_default_kid", func(t *testing.T) {
		for name, ks := range fx.Keys {
			t.Run(name, func(t *testing.T) {
				defKID, pubB64, err := PublicKeyFromSeed(ks.SeedB64URL)
				if err != nil {
					t.Fatalf("PublicKeyFromSeed: %v", err)
				}
				if defKID != ks.DefaultKID {
					t.Fatalf("default kid = %q, want %q", defKID, ks.DefaultKID)
				}
				if pubB64 != ks.PublicKeyB64URL {
					t.Fatalf("public key = %q, want %q", pubB64, ks.PublicKeyB64URL)
				}
				parsed, err := ParsePublicKeys(ks.KID + "=" + ks.PublicKeyB64URL)
				if err != nil {
					t.Fatalf("ParsePublicKeys: %v", err)
				}
				if !bytes.Equal(parsed[ks.KID], decodePubKey(t, ks.PublicKeyB64URL)) {
					t.Fatalf("parsed public key mismatch for %q", ks.KID)
				}
			})
		}
	})

	t.Run("content_digests", func(t *testing.T) {
		for _, tc := range fx.ContentDigests {
			t.Run(tc.Name, func(t *testing.T) {
				body := resolveConformanceBody(tc.BodyUTF8, tc.BodyRepeat)
				if got := ContentDigest(body); got != tc.Expected {
					t.Fatalf("ContentDigest = %q, want %q", got, tc.Expected)
				}
			})
		}
	})

	t.Run("valid_cases", func(t *testing.T) {
		for _, tc := range fx.ValidCases {
			t.Run(tc.Name, func(t *testing.T) {
				ks := fx.Keys[tc.Key]
				kidArg := ks.KID
				if tc.UseDefaultKID {
					kidArg = ""
				}
				signer, err := NewSignerFromSeed(tc.Plane, ks.SeedB64URL, kidArg)
				if err != nil {
					t.Fatalf("NewSignerFromSeed: %v", err)
				}
				if signer.KID() != ks.KID {
					t.Fatalf("signer.KID() = %q, want %q", signer.KID(), ks.KID)
				}

				body := resolveConformanceBody(tc.BodyUTF8, tc.BodyRepeat)
				var digest string
				if tc.IncludeContentDigest {
					digest = ContentDigest(body)
				}
				if digest != tc.ExpectedContentDigest {
					t.Fatalf("digest = %q, want %q", digest, tc.ExpectedContentDigest)
				}

				allHeaders := make([]Header, 0, len(tc.Headers)+len(tc.IgnoredCanonicalHeaders))
				for _, h := range tc.Headers {
					allHeaders = append(allHeaders, Header(h))
				}
				for _, h := range tc.IgnoredCanonicalHeaders {
					allHeaders = append(allHeaders, Header(h))
				}

				gotPayload := CanonicalPayload(
					tc.Plane, signer.KID(), tc.Timestamp,
					tc.Authority, tc.Method, tc.PathAndQuery, tc.RequestID, digest, allHeaders,
				)
				if gotPayload != tc.ExpectedCanonicalPayload {
					t.Fatalf("CanonicalPayload mismatch:\ngot:  %q\nwant: %q", gotPayload, tc.ExpectedCanonicalPayload)
				}

				gotSig := signer.Sign(
					tc.Timestamp, tc.Authority, tc.Method, tc.PathAndQuery, tc.RequestID, digest, allHeaders,
				)
				if gotSig != tc.ExpectedSignature {
					t.Fatalf("Sign mismatch:\ngot:  %q\nwant: %q", gotSig, tc.ExpectedSignature)
				}

				cfg := VerifierConfig{
					ExpectedAuthorities: tc.ExpectedAuthorities,
					MaxSkew:             time.Duration(tc.MaxSkewSeconds) * time.Second,
					RequireBodyDigest:   tc.RequireBodyDigest,
					Now:                 func() time.Time { return time.Unix(tc.Now, 0).UTC() },
				}
				if tc.Plane == PlaneCustomer {
					cfg.CustomerKeys = map[string]ed25519.PublicKey{ks.KID: decodePubKey(t, ks.PublicKeyB64URL)}
				} else {
					cfg.OperatorKeys = map[string]ed25519.PublicKey{ks.KID: decodePubKey(t, ks.PublicKeyB64URL)}
				}
				v := NewVerifier(cfg)

				verified, err := v.Verify(VerifyInput{
					Method:          tc.Method,
					PathAndQuery:    tc.PathAndQuery,
					Authority:       tc.Authority,
					RequestID:       tc.RequestID,
					SignatureHeader: tc.ExpectedSignature,
					ContentDigest:   digest,
					Body:            body,
					Headers:         allHeaders,
				})
				if err != nil {
					t.Fatalf("Verify failed: %v", err)
				}
				if verified.Plane != tc.Plane || verified.KID != ks.KID || verified.Timestamp != tc.Timestamp {
					t.Fatalf("Verify result = %+v, want plane=%s kid=%s ts=%d", verified, tc.Plane, ks.KID, tc.Timestamp)
				}

				req := httptest.NewRequest(tc.Method, "http://"+tc.Authority+tc.PathAndQuery, bytes.NewReader(body))
				req.Host = tc.Authority
				if tc.RequestID != "" {
					req.Header.Add("X-Request-ID", tc.RequestID)
				}
				if digest != "" {
					req.Header.Add(ContentDigestHeader, digest)
				}
				for _, h := range tc.Headers {
					req.Header.Add(h.Name, h.Value)
				}
				req.Header.Add(HeaderName, tc.ExpectedSignature)

				verifiedHTTP, err := v.VerifyHTTP(req, body)
				if err != nil {
					t.Fatalf("VerifyHTTP failed: %v", err)
				}
				if verifiedHTTP.Plane != tc.Plane || verifiedHTTP.KID != ks.KID || verifiedHTTP.Timestamp != tc.Timestamp {
					t.Fatalf("VerifyHTTP result = %+v, want plane=%s kid=%s ts=%d", verifiedHTTP, tc.Plane, ks.KID, tc.Timestamp)
				}
			})
		}
	})

	t.Run("invalid_cases", func(t *testing.T) {
		for _, tc := range fx.InvalidCases {
			t.Run(tc.Name, func(t *testing.T) {
				custRing := make(map[string]ed25519.PublicKey, len(tc.CustomerKeys))
				for _, name := range tc.CustomerKeys {
					ks := fx.Keys[name]
					custRing[ks.KID] = decodePubKey(t, ks.PublicKeyB64URL)
				}
				opRing := make(map[string]ed25519.PublicKey, len(tc.OperatorKeys))
				for _, name := range tc.OperatorKeys {
					ks := fx.Keys[name]
					opRing[ks.KID] = decodePubKey(t, ks.PublicKeyB64URL)
				}
				v := NewVerifier(VerifierConfig{
					CustomerKeys:        custRing,
					OperatorKeys:        opRing,
					ExpectedAuthorities: tc.ExpectedAuthorities,
					MaxSkew:             time.Duration(tc.MaxSkewSeconds) * time.Second,
					RequireBodyDigest:   tc.RequireBodyDigest,
					Now:                 func() time.Time { return time.Unix(tc.Now, 0).UTC() },
				})
				body := resolveConformanceBody(tc.BodyUTF8, tc.BodyRepeat)
				req := httptest.NewRequest(tc.Method, "http://"+tc.Authority+tc.PathAndQuery, bytes.NewReader(body))
				req.Host = tc.Authority
				for _, h := range tc.Headers {
					req.Header.Add(h.Name, h.Value)
				}
				for _, sig := range tc.SignatureHeaders {
					req.Header.Add(HeaderName, sig)
				}
				for _, dig := range tc.ContentDigestHeaders {
					req.Header.Add(ContentDigestHeader, dig)
				}
				for _, rid := range tc.RequestIDHeaders {
					req.Header.Add("X-Request-ID", rid)
				}

				wantErr := expectedSigningError(t, tc.ExpectedError)
				_, err := v.VerifyHTTP(req, body)
				if !errors.Is(err, wantErr) {
					t.Fatalf("VerifyHTTP err = %v, want %v", err, wantErr)
				}

				// When headers are not duplicated, also verify Verifier.Verify directly.
				if tc.ExpectedError != "DUPLICATE_HEADER" {
					var sigHdr, digestHdr string
					if len(tc.SignatureHeaders) == 1 {
						sigHdr = tc.SignatureHeaders[0]
					}
					if len(tc.ContentDigestHeaders) == 1 {
						digestHdr = tc.ContentDigestHeaders[0]
					}
					hdrs := make([]Header, 0, len(tc.Headers))
					for _, h := range tc.Headers {
						hdrs = append(hdrs, Header(h))
					}
					_, err := v.Verify(VerifyInput{
						Method:          tc.Method,
						PathAndQuery:    tc.PathAndQuery,
						Authority:       tc.Authority,
						RequestID:       tc.RequestID,
						SignatureHeader: sigHdr,
						ContentDigest:   digestHdr,
						Body:            body,
						Headers:         hdrs,
					})
					if !errors.Is(err, wantErr) {
						t.Fatalf("Verify err = %v, want %v", err, wantErr)
					}
				}
			})
		}
	})
}

var _ = http.MethodPost
