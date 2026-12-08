package auth

import (
	"bytes"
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
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"

	"github.com/plat5dev/plat5/control-plane/telemetry"
	"github.com/plat5dev/plat5/pkg/config"
	cfgauth "github.com/plat5dev/plat5/pkg/config/auth"
)

const (
	clockSkew              = 60 * time.Second
	maxSubjectLen          = 256
	jwksRefreshInterval    = 5 * time.Minute
	jwksMinRefreshInterval = 30 * time.Second
	jwksUnknownKidBackoff  = 30 * time.Second
	jwksFetchTimeout       = 10 * time.Second
	DefaultJWKSMaxStaleTTL = 24 * time.Hour
	maxJWKSBytes           = 1 << 20
)

// ParseJWKSMaxStaleTTL parses JWKS_MAX_STALE_TTL (Go duration like "24h" or
// Plat5 duration like "1d"). Empty raw returns DefaultJWKSMaxStaleTTL.
func ParseJWKSMaxStaleTTL(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultJWKSMaxStaleTTL, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return 0, fmt.Errorf("JWKS_MAX_STALE_TTL=%q must be positive", raw)
		}
		return d, nil
	}
	if secs, ok := config.ParseDurationSecs(s); ok && secs > 0 {
		return time.Duration(secs) * time.Second, nil
	}
	return 0, fmt.Errorf("JWKS_MAX_STALE_TTL=%q: invalid duration", raw)
}

var allowedAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384,
	jose.EdDSA,
}

// Actor is the cryptographically verified caller identity attached to authenticated requests.
type Actor struct {
	Type       string              `json:"type"`
	Issuer     string              `json:"issuer,omitempty"`
	IssuerName string              `json:"issuer_name,omitempty"`
	Subject    string              `json:"subject,omitempty"`
	Access     cfgauth.AccessLevel `json:"-"`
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
	Required cfgauth.AccessLevel
}

func (f *AuthFailure) Error() string { return f.Reason }

type issuerJWKS struct {
	name        string
	issuer      string
	jwksURI     string
	client      *http.Client
	staticSet   *jose.JSONWebKeySet
	now         func() time.Time
	maxStaleTTL time.Duration

	mu                 sync.RWMutex
	discoveredURI      string
	set                *jose.JSONWebKeySet
	lastRefreshed      time.Time
	lastUnknownRefresh time.Time
	sf                 singleflight.Group
}

func newIssuerJWKS(name, issuer, jwksURI string) *issuerJWKS {
	return &issuerJWKS{
		name:        name,
		issuer:      issuer,
		jwksURI:     jwksURI,
		now:         time.Now,
		maxStaleTTL: DefaultJWKSMaxStaleTTL,
		client: &http.Client{
			Timeout: jwksFetchTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (j *issuerJWKS) clock() time.Time {
	if j.now != nil {
		return j.now()
	}
	return time.Now()
}

func (j *issuerJWKS) isStaleLocked(now time.Time) bool {
	if j.lastRefreshed.IsZero() {
		return true
	}
	ttl := j.maxStaleTTL
	if ttl <= 0 {
		ttl = DefaultJWKSMaxStaleTTL
	}
	return now.Sub(j.lastRefreshed) > ttl
}

// refreshInterval returns the healthy background refresh sleep for this issuer,
// clamped so a short JWKS_MAX_STALE_TTL refreshes before the cache goes stale
// without hammering the IdP faster than jwksMinRefreshInterval.
func (j *issuerJWKS) refreshInterval() time.Duration {
	j.mu.RLock()
	ttl := j.maxStaleTTL
	j.mu.RUnlock()
	if ttl <= 0 {
		ttl = DefaultJWKSMaxStaleTTL
	}
	return min(jwksRefreshInterval, max(ttl/2, jwksMinRefreshInterval))
}

func newStaticIssuerJWKS(name, issuer string, set jose.JSONWebKeySet) *issuerJWKS {
	copySet := set
	return &issuerJWKS{
		name:      name,
		issuer:    issuer,
		staticSet: &copySet,
		set:       &copySet,
	}
}

func (j *issuerJWKS) isReady() bool {
	if j.staticSet != nil {
		return true
	}
	now := j.clock()
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.set != nil && len(j.set.Keys) > 0 && !j.isStaleLocked(now)
}

func (j *issuerJWKS) get(ctx context.Context) (*jose.JSONWebKeySet, error) {
	if j.staticSet != nil {
		return j.staticSet, nil
	}
	now := j.clock()
	j.mu.RLock()
	s := j.set
	fresh := s != nil && !j.isStaleLocked(now)
	j.mu.RUnlock()
	if fresh {
		return s, nil
	}
	return j.refreshCoalesced(ctx)
}

func (j *issuerJWKS) refreshForUnknownKID(ctx context.Context) (*jose.JSONWebKeySet, error) {
	if j.staticSet != nil {
		return j.staticSet, nil
	}
	now := j.clock()
	j.mu.Lock()
	if !j.lastUnknownRefresh.IsZero() && now.Sub(j.lastUnknownRefresh) < jwksUnknownKidBackoff {
		j.mu.Unlock()
		return nil, nil
	}
	// Reserve the cooldown slot before starting singleflight so concurrent
	// unknown-kid probes cannot stampede.
	j.lastUnknownRefresh = now
	j.mu.Unlock()
	return j.refreshCoalesced(ctx)
}

// refreshCoalesced runs a singleflight JWKS fetch with a detached timeout so
// cancelling one caller request cannot abort an in-flight refresh shared by others.
func (j *issuerJWKS) refreshCoalesced(ctx context.Context) (*jose.JSONWebKeySet, error) {
	ch := j.sf.DoChan("refresh", func() (any, error) {
		fetchCtx, cancel := context.WithTimeout(context.Background(), jwksFetchTimeout)
		defer cancel()
		return j.fetchAndStore(fetchCtx)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*jose.JSONWebKeySet), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (j *issuerJWKS) refreshBackground(ctx context.Context) (*jose.JSONWebKeySet, error) {
	ch := j.sf.DoChan("refresh", func() (any, error) {
		fetchCtx, cancel := context.WithTimeout(ctx, jwksFetchTimeout)
		defer cancel()
		return j.fetchAndStore(fetchCtx)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*jose.JSONWebKeySet), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (j *issuerJWKS) fetchAndStore(ctx context.Context) (*jose.JSONWebKeySet, error) {
	uri := j.jwksURI
	if uri == "" {
		j.mu.RLock()
		uri = j.discoveredURI
		j.mu.RUnlock()
	}
	if uri == "" {
		discovered, err := j.discoverJWKSURI(ctx)
		if err != nil {
			telemetry.RecordJWKSRefresh(j.name, "error")
			return nil, err
		}
		uri = discovered
		j.mu.Lock()
		j.discoveredURI = uri
		j.mu.Unlock()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		telemetry.RecordJWKSRefresh(j.name, "error")
		return nil, err
	}
	resp, err := j.client.Do(req)
	if err != nil {
		telemetry.RecordJWKSRefresh(j.name, "error")
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		telemetry.RecordJWKSRefresh(j.name, "error")
		return nil, fmt.Errorf("jwks %s: HTTP %d", uri, resp.StatusCode)
	}
	body, err := readBoundedBody(resp.Body, maxJWKSBytes)
	if err != nil {
		telemetry.RecordJWKSRefresh(j.name, "error")
		return nil, fmt.Errorf("read jwks %s: %w", uri, err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		telemetry.RecordJWKSRefresh(j.name, "error")
		return nil, fmt.Errorf("decode jwks %s: %w", uri, err)
	}
	if len(set.Keys) == 0 {
		telemetry.RecordJWKSRefresh(j.name, "empty")
		return nil, fmt.Errorf("jwks %s returned 0 keys", uri)
	}
	refreshedAt := j.clock()
	j.mu.Lock()
	j.set = &set
	j.lastRefreshed = refreshedAt
	j.mu.Unlock()
	telemetry.RecordJWKSRefresh(j.name, "ok")
	return &set, nil
}

func readBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("response body exceeds %d bytes", maxBytes)
	}
	return body, nil
}

func (j *issuerJWKS) discoverJWKSURI(ctx context.Context) (string, error) {
	base := strings.TrimRight(j.issuer, "/")
	candidates := []string{
		base + "/.well-known/openid-configuration",
		base + "/.well-known/oauth-authorization-server",
	}
	issuerIsHTTPS := strings.HasPrefix(strings.ToLower(j.issuer), "https://")
	var lastErr error
	for _, endpoint := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := j.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := readBoundedBody(resp.Body, maxJWKSBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("discovery %s: HTTP %d", endpoint, resp.StatusCode)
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
		if doc.Issuer != j.issuer {
			lastErr = fmt.Errorf("discovery %s: issuer mismatch (got %q, want %q)", endpoint, doc.Issuer, j.issuer)
			continue
		}
		if doc.JWKSURI == "" {
			lastErr = fmt.Errorf("discovery %s: missing jwks_uri", endpoint)
			continue
		}
		u, err := url.Parse(doc.JWKSURI)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			lastErr = fmt.Errorf("discovery %s: invalid jwks_uri %q", endpoint, doc.JWKSURI)
			continue
		}
		if issuerIsHTTPS && u.Scheme != "https" {
			lastErr = fmt.Errorf("discovery %s: refusing https->http downgrade for jwks_uri %q", endpoint, doc.JWKSURI)
			continue
		}
		return doc.JWKSURI, nil
	}
	if lastErr == nil {
		lastErr = errors.New("discovery failed")
	}
	return "", lastErr
}

type issuerVerifier struct {
	cfg            cfgauth.ControlPlaneIssuer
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
func New(adminToken string, cfg *cfgauth.ControlPlaneAuthConfig) *Authenticator {
	a := &Authenticator{
		adminToken: adminToken,
		byIssuer:   map[string]*issuerVerifier{},
		now:        time.Now,
	}
	maxStaleTTL := DefaultJWKSMaxStaleTTL
	if parsed, err := ParseJWKSMaxStaleTTL(os.Getenv("JWKS_MAX_STALE_TTL")); err == nil {
		maxStaleTTL = parsed
	}
	if cfg != nil {
		for _, iss := range cfg.Issuers {
			j := newIssuerJWKS(iss.Name, iss.Issuer, iss.JWKSURI)
			j.maxStaleTTL = maxStaleTTL
			j.now = func() time.Time { return a.now() }
			v := &issuerVerifier{
				cfg:  iss,
				jwks: j,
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

// WithJWKSMaxStaleTTL overrides the maximum duration cached JWKS remain usable
// when background refresh keeps failing. Returns a for fluent wiring.
func (a *Authenticator) WithJWKSMaxStaleTTL(ttl time.Duration) *Authenticator {
	if ttl <= 0 {
		return a
	}
	for _, v := range a.issuers {
		v.jwks.mu.Lock()
		v.jwks.maxStaleTTL = ttl
		v.jwks.mu.Unlock()
	}
	return a
}

// NewWithStaticJWKS constructs an Authenticator with preloaded JWKS sets (for tests).
func NewWithStaticJWKS(adminToken string, cfg *cfgauth.ControlPlaneAuthConfig, sets map[string]jose.JSONWebKeySet) *Authenticator {
	a := New(adminToken, cfg)
	for _, v := range a.issuers {
		if set, ok := sets[v.cfg.Issuer]; ok {
			v.jwks = newStaticIssuerJWKS(v.cfg.Name, v.cfg.Issuer, set)
		}
	}
	return a
}

// StartRefresh starts tracked background JWKS discovery and refresh loops for every configured issuer.
func (a *Authenticator) StartRefresh(ctx context.Context, wg *sync.WaitGroup, logger *slog.Logger) {
	for _, v := range a.issuers {
		if v.jwks.staticSet != nil {
			continue
		}
		v := v
		if wg != nil {
			wg.Add(1)
		}
		go func() {
			if wg != nil {
				defer wg.Done()
			}
			backoff := time.Second
			for {
				_, err := v.jwks.refreshBackground(ctx)
				if err == nil {
					backoff = time.Second
					select {
					case <-ctx.Done():
						return
					case <-time.After(v.jwks.refreshInterval()):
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

// IsReady reports true if no OIDC issuers are configured, or all configured
// issuers have fetched non-stale JWKS within JWKS_MAX_STALE_TTL.
func (a *Authenticator) IsReady() bool {
	for _, v := range a.issuers {
		if !v.jwks.isReady() {
			return false
		}
	}
	return true
}

// RequiresJWKSForReadiness reports true when OIDC issuers are configured and
// no static ADMIN_TOKEN fallback is set, so /health/ready must gate on JWKS.
func (a *Authenticator) RequiresJWKSForReadiness() bool {
	return a.adminToken == "" && len(a.issuers) > 0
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

func accessRank(a cfgauth.AccessLevel) int {
	if a == cfgauth.AccessApply {
		return 2
	}
	return 1
}

// Authenticate validates the Authorization header and verifies required access.
func (a *Authenticator) Authenticate(ctx context.Context, authHeader string, required cfgauth.AccessLevel) (*Actor, *AuthFailure) {
	token, ok := strings.CutPrefix(authHeader, "Bearer ")
	if !ok || token == "" {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_or_missing_credential"}
	}
	if a.adminToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.adminToken)) == 1 {
		return &Actor{Type: "admin_token", Access: cfgauth.AccessApply}, nil
	}
	if len(a.issuers) == 0 {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "invalid_or_missing_admin_token"}
	}
	return a.verifyJWT(ctx, token, required)
}

func (a *Authenticator) verifyJWT(ctx context.Context, token string, required cfgauth.AccessLevel) (*Actor, *AuthFailure) {
	unverifiedIss, ok := peekIssuer(token)
	if !ok {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "malformed_jwt"}
	}
	verifier, exists := a.byIssuer[unverifiedIss]
	if !exists {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "unknown_issuer"}
	}

	jwsObj, err := jose.ParseSignedCompact(token, allowedAlgs)
	if err != nil {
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
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		return nil, &AuthFailure{Kind: FailureUnauthorized, Reason: "malformed_jwt"}
	}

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

	var granted cfgauth.AccessLevel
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

const maxSafeUnix = int64(253402300799) // 9999-12-31T23:59:59Z

func claimUnix(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, i >= 0 && i <= maxSafeUnix
		}
		f, err := n.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > float64(maxSafeUnix) {
			return 0, false
		}
		return int64(f), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > float64(maxSafeUnix) {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}
