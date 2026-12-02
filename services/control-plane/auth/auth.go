package auth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/plat5dev/plat5/pkg/config"
)

const (
	clockSkew             = 60 * time.Second
	maxSubjectLen         = 256
	jwksRefreshInterval   = 5 * time.Minute
	jwksUnknownKidBackoff = 30 * time.Second
	maxJWKSBytes          = 1 << 20
)

var allowedAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384,
	jose.EdDSA,
}

// Actor is the cryptographically verified caller identity attached to authenticated requests.
type Actor struct {
	Type       string             `json:"type"`
	Issuer     string             `json:"issuer,omitempty"`
	IssuerName string             `json:"issuer_name,omitempty"`
	Subject    string             `json:"subject,omitempty"`
	Access     config.AccessLevel `json:"-"`
}

// FailureKind distinguishes 401, 403, and 503 auth outcomes.
type FailureKind int

const (
	FailureUnauthorized FailureKind = iota
	FailureForbidden
	FailureUnavailable
)

// AuthFailure describes why authentication or authorization failed.
type AuthFailure struct {
	Kind     FailureKind
	Reason   string
	Required config.AccessLevel
}

func (f *AuthFailure) Error() string { return f.Reason }

type issuerJWKS struct {
	issuer    string
	jwksURI   string
	client    *http.Client
	staticSet *jose.JSONWebKeySet

	mu                 sync.RWMutex
	discoveredURI      string
	set                *jose.JSONWebKeySet
	lastUnknownRefresh time.Time
	refreshMu          sync.Mutex
}

func newIssuerJWKS(issuer, jwksURI string) *issuerJWKS {
	return &issuerJWKS{
		issuer:  issuer,
		jwksURI: jwksURI,
		client:  &http.Client{Timeout: 10 * time.Second},
	}
}

func newStaticIssuerJWKS(issuer string, set jose.JSONWebKeySet) *issuerJWKS {
	copySet := set
	return &issuerJWKS{
		issuer:    issuer,
		staticSet: &copySet,
		set:       &copySet,
	}
}

func (j *issuerJWKS) isReady() bool {
	if j.staticSet != nil {
		return true
	}
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.set != nil
}

func (j *issuerJWKS) get(ctx context.Context) (*jose.JSONWebKeySet, error) {
	if j.staticSet != nil {
		return j.staticSet, nil
	}
	j.mu.RLock()
	s := j.set
	j.mu.RUnlock()
	if s != nil {
		return s, nil
	}
	return j.refresh(ctx)
}

func (j *issuerJWKS) refreshForUnknownKID(ctx context.Context) (*jose.JSONWebKeySet, error) {
	if j.staticSet != nil {
		return j.staticSet, nil
	}
	j.mu.RLock()
	since := time.Since(j.lastUnknownRefresh)
	j.mu.RUnlock()
	if since < jwksUnknownKidBackoff {
		return nil, nil
	}
	set, err := j.refresh(ctx)
	j.mu.Lock()
	j.lastUnknownRefresh = time.Now()
	j.mu.Unlock()
	return set, err
}

func (j *issuerJWKS) refresh(ctx context.Context) (*jose.JSONWebKeySet, error) {
	j.refreshMu.Lock()
	defer j.refreshMu.Unlock()

	uri := j.jwksURI
	if uri == "" {
		j.mu.RLock()
		uri = j.discoveredURI
		j.mu.RUnlock()
	}
	if uri == "" {
		discovered, err := j.discoverJWKSURI(ctx)
		if err != nil {
			return nil, err
		}
		uri = discovered
		j.mu.Lock()
		j.discoveredURI = uri
		j.mu.Unlock()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	resp, err := j.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks %s: HTTP %d", uri, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return nil, err
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("decode jwks %s: %w", uri, err)
	}
	j.mu.Lock()
	j.set = &set
	j.mu.Unlock()
	return &set, nil
}

func (j *issuerJWKS) discoverJWKSURI(ctx context.Context) (string, error) {
	base := strings.TrimRight(j.issuer, "/")
	candidates := []string{
		base + "/.well-known/openid-configuration",
		base + "/.well-known/oauth-authorization-server",
	}
	var lastErr error
	for _, url := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := j.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("discovery %s: HTTP %d", url, resp.StatusCode)
			continue
		}
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			lastErr = err
			continue
		}
		if doc.JWKSURI != "" {
			return doc.JWKSURI, nil
		}
		lastErr = fmt.Errorf("discovery %s: missing jwks_uri", url)
	}
	if lastErr == nil {
		lastErr = errors.New("discovery failed")
	}
	return "", lastErr
}

type issuerVerifier struct {
	cfg            config.ControlPlaneIssuer
	maxLifetimeSec uint64
	hasMaxLifetime bool
	jwks           *issuerJWKS
}

// Authenticator verifies control-plane admin requests via ADMIN_TOKEN and/or multi-issuer OIDC JWTs.
type Authenticator struct {
	adminToken string
	issuers    []*issuerVerifier
	byIssuer   map[string]*issuerVerifier
	now        func() time.Time
}

// New creates an Authenticator from an optional static ADMIN_TOKEN and optional AUTH_CONFIG_FILE.
func New(adminToken string, cfg *config.ControlPlaneAuthConfig) *Authenticator {
	a := &Authenticator{
		adminToken: adminToken,
		byIssuer:   map[string]*issuerVerifier{},
		now:        time.Now,
	}
	if cfg != nil {
		for _, iss := range cfg.Issuers {
			v := &issuerVerifier{
				cfg:  iss,
				jwks: newIssuerJWKS(iss.Issuer, iss.JWKSURI),
			}
			if iss.MaxTokenLifetime != "" {
				if secs, ok := config.ParseDurationSecs(iss.MaxTokenLifetime); ok {
					v.maxLifetimeSec = secs
					v.hasMaxLifetime = true
				}
			}
			a.issuers = append(a.issuers, v)
			a.byIssuer[iss.Issuer] = v
		}
	}
	return a
}

// NewWithStaticJWKS constructs an Authenticator with preloaded JWKS sets (for tests).
func NewWithStaticJWKS(adminToken string, cfg *config.ControlPlaneAuthConfig, sets map[string]jose.JSONWebKeySet) *Authenticator {
	a := New(adminToken, cfg)
	for _, v := range a.issuers {
		if set, ok := sets[v.cfg.Issuer]; ok {
			v.jwks = newStaticIssuerJWKS(v.cfg.Issuer, set)
		}
	}
	return a
}

// StartRefresh starts background JWKS discovery and refresh loops for every configured issuer.
func (a *Authenticator) StartRefresh(ctx context.Context, logger *slog.Logger) {
	for _, v := range a.issuers {
		if v.jwks.staticSet != nil {
			continue
		}
		v := v
		go func() {
			backoff := time.Second
			for {
				fetchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_, err := v.jwks.refresh(fetchCtx)
				cancel()
				if err == nil {
					backoff = time.Second
					select {
					case <-ctx.Done():
						return
					case <-time.After(jwksRefreshInterval):
					}
					continue
				}
				if ctx.Err() != nil {
					return
				}
				if logger != nil {
					logger.Warn("control-plane JWKS refresh failed", "issuer", v.cfg.Name, "error", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff < 30*time.Second {
					backoff *= 2
				}
			}
		}()
	}
}

// IsReady reports true if no OIDC issuers are configured, or all configured issuers have fetched JWKS.
func (a *Authenticator) IsReady() bool {
	for _, v := range a.issuers {
		if !v.jwks.isReady() {
			return false
		}
	}
	return true
}

// AuthInfo returns non-secret metadata for `GET /auth/info`.
func (a *Authenticator) AuthInfo() map[string]any {
	methods := []string{}
	if a.adminToken != "" {
		methods = append(methods, "admin_token")
	}
	if len(a.issuers) > 0 {
		methods = append(methods, "oidc")
	}
	issuers := make([]map[string]any, 0, len(a.issuers))
	for _, v := range a.issuers {
		entry := map[string]any{
			"name":      v.cfg.Name,
			"issuer":    v.cfg.Issuer,
			"audiences": v.cfg.Audiences,
		}
		if v.cfg.CLI != nil {
			cli := map[string]any{
				"client_id":    v.cfg.CLI.ClientID,
				"scopes":       v.cfg.CLI.EffectiveScopes(),
				"token_source": v.cfg.CLI.EffectiveTokenSource(),
			}
			if v.cfg.CLI.Audience != "" {
				cli["audience"] = v.cfg.CLI.Audience
			}
			if v.cfg.CLI.AuthorizationEndpoint != "" {
				cli["authorization_endpoint"] = v.cfg.CLI.AuthorizationEndpoint
			}
			if v.cfg.CLI.TokenEndpoint != "" {
				cli["token_endpoint"] = v.cfg.CLI.TokenEndpoint
			}
			if v.cfg.CLI.DeviceAuthorizationEndpoint != "" {
				cli["device_authorization_endpoint"] = v.cfg.CLI.DeviceAuthorizationEndpoint
			}
			entry["cli"] = cli
		}
		issuers = append(issuers, entry)
	}
	return map[string]any{
		"methods": methods,
		"issuers": issuers,
	}
}

func accessRank(a config.AccessLevel) int {
	if a == config.AccessApply {
		return 2
	}
	return 1
}

// Authenticate validates the Authorization header and verifies required access.
func (a *Authenticator) Authenticate(ctx context.Context, authHeader string, required config.AccessLevel) (*Actor, *AuthFailure) {
	token, ok := strings.CutPrefix(authHeader, "Bearer ")
	if !ok || token == "" {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_or_missing_credential"}
	}
	if a.adminToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.adminToken)) == 1 {
		return &Actor{Type: "admin_token", Access: config.AccessApply}, nil
	}
	if len(a.issuers) == 0 {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_or_missing_admin_token"}
	}
	return a.verifyJWT(ctx, token, required)
}

func (a *Authenticator) verifyJWT(ctx context.Context, token string, required config.AccessLevel) (*Actor, *AuthFailure) {
	unverifiedIss, ok := peekIssuer(token)
	if !ok {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "malformed_jwt"}
	}
	verifier, exists := a.byIssuer[unverifiedIss]
	if !exists {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "unknown_issuer"}
	}

	jwsObj, err := jose.ParseSigned(token, allowedAlgs)
	if err != nil {
		// Distinguish disallowed algorithm vs malformed token.
		if isMalformedJWT(token) {
			return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "malformed_jwt"}
		}
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_algorithm"}
	}
	if len(jwsObj.Signatures) != 1 {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "malformed_jwt"}
	}
	hdr := jwsObj.Signatures[0].Header
	if hdr.KeyID == "" {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "missing_kid"}
	}

	set, err := verifier.jwks.get(ctx)
	if err != nil {
		return nil, &AuthFailure{Kind: FailureUnavailable, Reason: "jwks_unavailable"}
	}
	keys := set.Key(hdr.KeyID)
	if len(keys) == 0 {
		if refreshed, err := verifier.jwks.refreshForUnknownKID(ctx); err == nil && refreshed != nil {
			keys = refreshed.Key(hdr.KeyID)
		}
	}
	if len(keys) == 0 {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "unknown_kid"}
	}

	var payload []byte
	var verified bool
	var sawBadAlg bool
	for _, k := range keys {
		if k.Use == "enc" || !k.IsPublic() {
			sawBadAlg = true
			continue
		}
		if _, isOct := k.Key.([]byte); isOct {
			sawBadAlg = true
			continue
		}
		if k.Algorithm != "" && k.Algorithm != hdr.Algorithm {
			sawBadAlg = true
			continue
		}
		p, err := jwsObj.Verify(k.Key)
		if err == nil {
			payload = p
			verified = true
			break
		}
	}
	if !verified {
		if sawBadAlg {
			return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_algorithm"}
		}
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_signature"}
	}

	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "malformed_jwt"}
	}

	// Standard claims validation: iss, aud, exp, nbf.
	issClaim, _ := claims["iss"].(string)
	if issClaim != verifier.cfg.Issuer {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_issuer"}
	}
	if !audienceMatches(claims["aud"], verifier.cfg.Audiences) {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_audience"}
	}
	now := a.now()
	exp, ok := claimUnix(claims["exp"])
	if !ok {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_jwt"}
	}
	if now.After(time.Unix(exp, 0).Add(clockSkew)) {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "token_expired"}
	}
	if rawNbf, hasNbf := claims["nbf"]; hasNbf {
		nbf, ok := claimUnix(rawNbf)
		if !ok {
			return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_jwt"}
		}
		if now.Add(clockSkew).Before(time.Unix(nbf, 0)) {
			return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "token_not_yet_valid"}
		}
	}

	if verifier.hasMaxLifetime {
		iat, ok := claimUnix(claims["iat"])
		if !ok || exp <= iat || uint64(exp-iat) > verifier.maxLifetimeSec {
			return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "token_lifetime_exceeded"}
		}
	}

	subRaw, ok := config.ClaimAt(claims, verifier.cfg.EffectiveSubjectClaim())
	subStr, _ := subRaw.(string)
	subStr = strings.TrimSpace(subStr)
	if !ok || subStr == "" || len(subStr) > maxSubjectLen {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "missing_subject"}
	}

	var granted config.AccessLevel
	matched := false
	for _, rule := range verifier.cfg.Rules {
		if rule.Matches(claims) {
			if !matched || accessRank(rule.Access) > accessRank(granted) {
				granted = rule.Access
				matched = true
			}
		}
	}
	if !matched {
		return nil, &AuthFailure{Kind: FailureForbidden, Reason: "claims_not_matched", Required: required}
	}
	if accessRank(granted) < accessRank(required) {
		return nil, &AuthFailure{Kind: FailureForbidden, Reason: "insufficient_access", Required: required}
	}

	return &Actor{
		Type:       "jwt",
		Issuer:     verifier.cfg.Issuer,
		IssuerName: verifier.cfg.Name,
		Subject:    subStr,
		Access:     granted,
	}, nil
}

func peekIssuer(token string) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var payload struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || payload.Iss == "" {
		return "", false
	}
	return payload.Iss, true
}

func isMalformedJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return true
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return true
	}
	var hdr map[string]any
	return json.Unmarshal(hdrRaw, &hdr) != nil
}

func audienceMatches(audClaim any, allowed []string) bool {
	contains := func(s string) bool {
		for _, a := range allowed {
			if a == s {
				return true
			}
		}
		return false
	}
	switch v := audClaim.(type) {
	case string:
		return contains(v)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && contains(s) {
				return true
			}
		}
	}
	return false
}

func claimUnix(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil && i >= 0
	default:
		return 0, false
	}
}
