package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	cfgauth "github.com/plat5dev/plat5/pkg/config/auth"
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
	cfg, errs, err := cfgauth.ParseControlPlaneAuth([]byte(authYAML))
	if err != nil || len(errs) > 0 {
		t.Fatalf("parse auth config: errs=%v err=%v", errs, err)
	}
	a := NewWithStaticJWKS("secret-admin", cfg, map[string]jose.JSONWebKeySet{
		"https://acme.us.auth0.com/": {Keys: []jose.JSONWebKey{pubJWK}},
	})

	ctx := context.Background()

	// 1. Static ADMIN_TOKEN grants apply.
	actor, fail := a.Authenticate(ctx, "Bearer secret-admin", cfgauth.AccessApply)
	if fail != nil || actor.Type != "admin_token" || actor.Access != cfgauth.AccessApply {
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
	actor, fail = a.Authenticate(ctx, "Bearer "+adminJWT, cfgauth.AccessApply)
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
	if _, fail := a.Authenticate(ctx, "Bearer "+readerJWT, cfgauth.AccessRead); fail != nil {
		t.Fatalf("reader should pass read, got %+v", fail)
	}
	if _, fail := a.Authenticate(ctx, "Bearer "+readerJWT, cfgauth.AccessApply); fail == nil || fail.Kind != FailureForbidden || fail.Reason != "insufficient_access" {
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
	if _, fail := a.Authenticate(ctx, "Bearer "+longJWT, cfgauth.AccessRead); fail == nil || fail.Reason != "token_lifetime_exceeded" {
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
	if _, fail := a.Authenticate(ctx, "Bearer "+badAudJWT, cfgauth.AccessRead); fail == nil || fail.Reason != "invalid_audience" {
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
	if _, fail := a.Authenticate(ctx, "Bearer "+hsTok, cfgauth.AccessRead); fail == nil || fail.Reason != "invalid_algorithm" {
		t.Fatalf("expected invalid_algorithm for HS256, got %+v", fail)
	}
}

func TestOIDCDiscoveryHardeningEmptyJWKSAndSingleflight(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubJWK := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"}
	jwksBytes, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}})

	// 1. Issuer mismatch in discovery document is rejected.
	badIssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   "https://wrong.issuer",
			"jwks_uri": "https://wrong.issuer/jwks",
		})
	}))
	defer badIssSrv.Close()
	j1 := newIssuerJWKS("bad-iss", badIssSrv.URL, "")
	if _, err := j1.discoverJWKSURI(context.Background()); err == nil {
		t.Fatal("expected discovery issuer mismatch error")
	}

	// 2. Redirect on discovery is refused.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.example/jwks", http.StatusFound)
	}))
	defer redirSrv.Close()
	j2 := newIssuerJWKS("redir", redirSrv.URL, "")
	if _, err := j2.discoverJWKSURI(context.Background()); err == nil {
		t.Fatal("expected discovery redirect refusal")
	}

	// 3. Singleflight coalesces concurrent refreshes and empty JWKS does NOT wipe working cache.
	var calls atomic.Int32
	var returnEmpty atomic.Bool
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(25 * time.Millisecond)
		if returnEmpty.Load() {
			_, _ = w.Write([]byte(`{"keys":[]}`))
			return
		}
		_, _ = w.Write(jwksBytes)
	}))
	defer jwksSrv.Close()

	j3 := newIssuerJWKS("sf", jwksSrv.URL, jwksSrv.URL)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := j3.get(context.Background()); err != nil {
				t.Errorf("get failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("expected singleflight to coalesce 6 callers into 1 fetch, got %d", calls.Load())
	}

	// Empty JWKS response fails AND preserves previously cached keys.
	returnEmpty.Store(true)
	if _, err := j3.refreshCoalesced(context.Background()); err == nil {
		t.Fatal("expected empty JWKS to error")
	}
	if !j3.isReady() {
		t.Fatal("empty JWKS must not wipe previously cached keyset")
	}
}

func TestJWKSMaxStaleTTLFailsClosed(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubJWK := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"}
	jwksBytes, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}})
	if err != nil {
		t.Fatal(err)
	}

	var failFetch atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failFetch.Load() {
			http.Error(w, "idp down", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(jwksBytes)
	}))
	defer srv.Close()

	cfg, errs, err := cfgauth.ParseControlPlaneAuth([]byte(`
issuers:
  - name: test-idp
    issuer: ` + srv.URL + `
    jwks_uri: ` + srv.URL + `/jwks
    audiences: [plat5-control-plane]
    rules:
      - access: apply
        claims:
          role: ["admin"]
`))
	if err != nil || len(errs) > 0 {
		t.Fatalf("parse auth config: errs=%v err=%v", errs, err)
	}

	var mu sync.Mutex
	curTime := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		mu.Lock()
		curTime = curTime.Add(d)
		mu.Unlock()
	}

	a := New("", cfg).WithJWKSMaxStaleTTL(24 * time.Hour)
	a.now = getNow
	if !a.RequiresJWKSForReadiness() {
		t.Fatal("OIDC-only authenticator must require JWKS for readiness")
	}
	if a.IsReady() {
		t.Fatal("authenticator must not be ready before initial JWKS fetch")
	}

	signAt := func(now time.Time) string {
		return signES256(t, priv, "k1", map[string]any{
			"iss":  srv.URL,
			"aud":  "plat5-control-plane",
			"sub":  "ops-1",
			"iat":  now.Unix() - 10,
			"exp":  now.Unix() + 300,
			"role": "admin",
		})
	}

	// 1. Initial fetch loads JWKS and authenticates.
	if _, fail := a.Authenticate(context.Background(), "Bearer "+signAt(getNow()), cfgauth.AccessApply); fail != nil {
		t.Fatalf("initial auth failed: %+v", fail)
	}
	if !a.IsReady() {
		t.Fatal("authenticator should be ready after initial JWKS fetch")
	}

	// 2. IdP fails: cached JWKS stays valid while age <= 24h.
	failFetch.Store(true)
	advance(23*time.Hour + 59*time.Minute)
	if !a.IsReady() {
		t.Fatal("authenticator should still be ready within max stale TTL")
	}
	if _, fail := a.Authenticate(context.Background(), "Bearer "+signAt(getNow()), cfgauth.AccessApply); fail != nil {
		t.Fatalf("auth within max stale TTL should succeed: %+v", fail)
	}

	// 3. Past 24h max stale TTL with failing refresh: fails closed with FailureUnavailable and IsReady()=false.
	advance(2 * time.Minute)
	if a.IsReady() {
		t.Fatal("authenticator must report not ready after JWKS exceeds max stale TTL")
	}
	if _, fail := a.Authenticate(context.Background(), "Bearer "+signAt(getNow()), cfgauth.AccessApply); fail == nil || fail.Kind != FailureUnavailable || fail.Reason != "jwks_unavailable" {
		t.Fatalf("expected FailureUnavailable(jwks_unavailable) after max stale TTL, got %+v", fail)
	}

	// 4. IdP recovers: refresh succeeds and readiness/auth recover immediately.
	failFetch.Store(false)
	if _, fail := a.Authenticate(context.Background(), "Bearer "+signAt(getNow()), cfgauth.AccessApply); fail != nil {
		t.Fatalf("auth after IdP recovery failed: %+v", fail)
	}
	if !a.IsReady() {
		t.Fatal("authenticator should be ready again after successful JWKS refresh")
	}
}

func TestParseJWKSMaxStaleTTLAndReadinessFlags(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"":    DefaultJWKSMaxStaleTTL,
		"1h":  time.Hour,
		"30m": 30 * time.Minute,
		"2d":  48 * time.Hour,
	} {
		got, err := ParseJWKSMaxStaleTTL(raw)
		if err != nil || got != want {
			t.Fatalf("ParseJWKSMaxStaleTTL(%q) = (%v, %v), want (%v, nil)", raw, got, err, want)
		}
	}
	for _, bad := range []string{"0", "-1h", "notaduration"} {
		if _, err := ParseJWKSMaxStaleTTL(bad); err == nil {
			t.Fatalf("ParseJWKSMaxStaleTTL(%q) expected error", bad)
		}
	}

	// Env var wiring in New().
	t.Setenv("JWKS_MAX_STALE_TTL", "15m")
	cfg, errs, err := cfgauth.ParseControlPlaneAuth([]byte(`
issuers:
  - name: okta
    issuer: https://okta.example
    audiences: [cp]
    rules:
      - access: read
        claims:
          role: ["reader"]
`))
	if err != nil || len(errs) > 0 {
		t.Fatalf("parse cfg: errs=%v err=%v", errs, err)
	}
	oidcOnly := New("", cfg)
	if !oidcOnly.RequiresJWKSForReadiness() {
		t.Fatal("OIDC-only must require JWKS for readiness")
	}
	if oidcOnly.issuers[0].jwks.maxStaleTTL != 15*time.Minute {
		t.Fatalf("env maxStaleTTL = %v, want 15m", oidcOnly.issuers[0].jwks.maxStaleTTL)
	}
	if New("static-admin", cfg).RequiresJWKSForReadiness() {
		t.Fatal("ADMIN_TOKEN + OIDC must not require JWKS for readiness")
	}
	if New("static-admin", nil).RequiresJWKSForReadiness() {
		t.Fatal("ADMIN_TOKEN-only must not require JWKS for readiness")
	}
}

func TestJWKSRefreshIntervalClampedToMaxStaleTTL(t *testing.T) {
	cases := []struct {
		ttl  time.Duration
		want time.Duration
	}{
		{0, jwksRefreshInterval},
		{24 * time.Hour, jwksRefreshInterval},
		{15 * time.Minute, jwksRefreshInterval},
		{10 * time.Minute, jwksRefreshInterval},
		{4 * time.Minute, 2 * time.Minute},
		{2 * time.Minute, 1 * time.Minute},
		{1 * time.Minute, 30 * time.Second},
		{40 * time.Second, 30 * time.Second},
		{10 * time.Second, 30 * time.Second},
	}
	for _, tc := range cases {
		j := newIssuerJWKS("test", "https://idp.example", "https://idp.example/jwks")
		j.maxStaleTTL = tc.ttl
		if got := j.refreshInterval(); got != tc.want {
			t.Errorf("ttl=%v: refreshInterval() = %v, want %v", tc.ttl, got, tc.want)
		}
	}

	// WithJWKSMaxStaleTTL dynamically updates the issuer's refresh interval.
	cfg, errs, err := cfgauth.ParseControlPlaneAuth([]byte(`
issuers:
  - name: okta
    issuer: https://okta.example
    audiences: [cp]
    rules:
      - access: read
        claims:
          role: ["reader"]
`))
	if err != nil || len(errs) > 0 {
		t.Fatalf("parse cfg: errs=%v err=%v", errs, err)
	}
	a := New("", cfg).WithJWKSMaxStaleTTL(3 * time.Minute)
	if got := a.issuers[0].jwks.refreshInterval(); got != 90*time.Second {
		t.Fatalf("WithJWKSMaxStaleTTL(3m): refreshInterval() = %v, want 90s", got)
	}
}
