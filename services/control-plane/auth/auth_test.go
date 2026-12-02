package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/plat5dev/plat5/pkg/config"
)

func signES256(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: priv},
		(&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), kid).WithType("JWT"),
	)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestAuthenticatorAdminTokenAndMultiIssuerOIDC(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubJWK := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"}

	authYAML := `
issuers:
  - name: auth0
    issuer: https://acme.us.auth0.com/
    audiences: [plat5-control-plane]
    max_token_lifetime: 1h
    rules:
      - access: apply
        claims:
          https://acme.example/roles: ["platform-admin"]
      - access: read
        claims:
          https://acme.example/roles: ["platform-reader"]
`
	cfg, errs, err := config.ParseControlPlaneAuth([]byte(authYAML))
	if err != nil || len(errs) > 0 {
		t.Fatalf("parse auth config: errs=%v err=%v", errs, err)
	}
	a := NewWithStaticJWKS("secret-admin", cfg, map[string]jose.JSONWebKeySet{
		"https://acme.us.auth0.com/": {Keys: []jose.JSONWebKey{pubJWK}},
	})

	ctx := context.Background()

	// 1. Static ADMIN_TOKEN grants apply.
	actor, fail := a.Authenticate(ctx, "Bearer secret-admin", config.AccessApply)
	if fail != nil || actor.Type != "admin_token" || actor.Access != config.AccessApply {
		t.Fatalf("expected admin_token apply, got actor=%+v fail=%+v", actor, fail)
	}

	// 2. OIDC JWT with Auth0 URI claim grants apply.
	now := time.Now().Unix()
	adminJWT := signES256(t, priv, "k1", map[string]any{
		"iss":                        "https://acme.us.auth0.com/",
		"aud":                        "plat5-control-plane",
		"sub":                        "user-123",
		"iat":                        now - 10,
		"exp":                        now + 300,
		"https://acme.example/roles": []string{"platform-admin"},
	})
	actor, fail = a.Authenticate(ctx, "Bearer "+adminJWT, config.AccessApply)
	if fail != nil || actor.Type != "jwt" || actor.Subject != "user-123" || actor.IssuerName != "auth0" {
		t.Fatalf("expected jwt apply, got actor=%+v fail=%+v", actor, fail)
	}

	// 3. Read-only JWT allowed on read, forbidden on apply.
	readerJWT := signES256(t, priv, "k1", map[string]any{
		"iss":                        "https://acme.us.auth0.com/",
		"aud":                        "plat5-control-plane",
		"sub":                        "reader-1",
		"iat":                        now - 10,
		"exp":                        now + 300,
		"https://acme.example/roles": []string{"platform-reader"},
	})
	if _, fail := a.Authenticate(ctx, "Bearer "+readerJWT, config.AccessRead); fail != nil {
		t.Fatalf("reader should pass read, got %+v", fail)
	}
	if _, fail := a.Authenticate(ctx, "Bearer "+readerJWT, config.AccessApply); fail == nil || fail.Kind != FailureForbidden || fail.Reason != "insufficient_access" {
		t.Fatalf("reader must fail apply with insufficient_access, got %+v", fail)
	}

	// 4. Token exceeding max_token_lifetime rejected.
	longJWT := signES256(t, priv, "k1", map[string]any{
		"iss":                        "https://acme.us.auth0.com/",
		"aud":                        "plat5-control-plane",
		"sub":                        "user-123",
		"iat":                        now - 10,
		"exp":                        now + 7200,
		"https://acme.example/roles": []string{"platform-admin"},
	})
	if _, fail := a.Authenticate(ctx, "Bearer "+longJWT, config.AccessRead); fail == nil || fail.Reason != "token_lifetime_exceeded" {
		t.Fatalf("expected token_lifetime_exceeded, got %+v", fail)
	}

	// 5. Wrong audience rejected.
	badAudJWT := signES256(t, priv, "k1", map[string]any{
		"iss":                        "https://acme.us.auth0.com/",
		"aud":                        "other-service",
		"sub":                        "user-123",
		"iat":                        now - 10,
		"exp":                        now + 300,
		"https://acme.example/roles": []string{"platform-admin"},
	})
	if _, fail := a.Authenticate(ctx, "Bearer "+badAudJWT, config.AccessRead); fail == nil || fail.Reason != "invalid_audience" {
		t.Fatalf("expected invalid_audience, got %+v", fail)
	}

	// 6. Symmetric HS256 rejected.
	hsSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("01234567890123456789012345678901")}, (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "k1"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"iss": "https://acme.us.auth0.com/", "aud": "plat5-control-plane", "sub": "x", "exp": now + 300})
	hsObj, _ := hsSigner.Sign(payload)
	hsTok, _ := hsObj.CompactSerialize()
	if _, fail := a.Authenticate(ctx, "Bearer "+hsTok, config.AccessRead); fail == nil || fail.Reason != "invalid_algorithm" {
		t.Fatalf("expected invalid_algorithm for HS256, got %+v", fail)
	}
}
