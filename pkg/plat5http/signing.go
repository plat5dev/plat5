// Package plat5http provides optional, zero-dependency wire-protocol helpers
// and net/http middleware for services behind Plat5 front doors:
//   - X-Plat5-Signature v2 Ed25519 verification with plane isolation, authority
//     binding, and RFC 9530 SHA-256 Content-Digest body binding
//   - X-Plat5-* request context extraction
//   - X-Plat5-Audit-* response header encoding and validation
//   - Identity internal lifecycle event log follower (GET /internal/events)
package plat5http

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// HeaderSignature is the Ed25519 v2 upstream request signature header.
	HeaderSignature = "X-Plat5-Signature"
	// HeaderContentDigest is the RFC 9530 SHA-256 request body digest header.
	HeaderContentDigest = "Content-Digest"
	// HeaderRequestID is the gateway-generated request correlation header.
	HeaderRequestID = "X-Request-ID"

	// SignatureVersion is the only accepted X-Plat5-Signature protocol version.
	SignatureVersion = "v2"

	// PlaneCustomer identifies requests signed by the Plat5 customer gateway.
	PlaneCustomer = "customer"
	// PlaneOperator identifies requests signed by Plat5 Operator.
	PlaneOperator = "operator"

	// DefaultMaxSkew is the default allowed clock skew (±60s) for signature timestamps.
	DefaultMaxSkew = 60 * time.Second

	// MaxDigestBodySize is the maximum body size (64 KiB) for which the gateway
	// buffers and computes RFC 9530 Content-Digest by default. When body-digest
	// verification is enabled (default), bodies <= MaxDigestBodySize (including
	// 0-byte empty bodies) MUST carry a valid Content-Digest; whenever
	// Content-Digest is present it is ALWAYS verified against the full body
	// regardless of size.
	MaxDigestBodySize = 64 << 10

	// DefaultMaxBodyBytes is the default request body buffering cap (1 MiB) for
	// Middleware when MiddlewareConfig.MaxBodyBytes is unset and Content-Digest
	// is present on the request.
	DefaultMaxBodyBytes int64 = 1 << 20
)

var (
	ErrMissingSignature  = errors.New("missing X-Plat5-Signature header")
	ErrInvalidSignature  = errors.New("invalid X-Plat5-Signature")
	ErrUnknownKey        = errors.New("unknown signing key or wrong plane")
	ErrExpiredSignature  = errors.New("signature timestamp outside allowed skew")
	ErrAuthorityMismatch = errors.New("request authority not allowed")
	ErrDigestMismatch    = errors.New("Content-Digest mismatch")
	ErrMissingDigest     = errors.New("missing Content-Digest for body <= 64 KiB")
	ErrDuplicateHeader   = errors.New("duplicate signature-bound header")
	ErrBodyTooLarge      = errors.New("request body exceeds configured max body bytes")
)

func decodeStrictRawBase64URL(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("base64url value must not contain CR or LF")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// ContentDigest computes the RFC 9530 SHA-256 Content-Digest header value for body.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// DefaultKID derives the deterministic 16-char lowercase hex kid from an Ed25519 public key.
func DefaultKID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// ValidateKID checks that kid is 1..64 ASCII chars of [A-Za-z0-9._-].
func ValidateKID(kid string) error {
	if len(kid) == 0 || len(kid) > 64 {
		return errors.New("kid must be 1 to 64 characters")
	}
	for i := 0; i < len(kid); i++ {
		b := kid[i]
		ok := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-'
		if !ok {
			return errors.New("kid may contain only ASCII letters, digits, '.', '_' and '-'")
		}
	}
	return nil
}

// ValidatePlane reports whether plane is "customer" or "operator".
func ValidatePlane(plane string) error {
	if plane != PlaneCustomer && plane != PlaneOperator {
		return fmt.Errorf("plane must be %q or %q, got %q", PlaneCustomer, PlaneOperator, plane)
	}
	return nil
}

// PublicKeyFromSeed derives (defaultKID, base64urlNoPadPublicKey) from a base64url-no-pad 32-byte seed.
func PublicKeyFromSeed(seedB64 string) (string, string, error) {
	raw, err := decodeStrictRawBase64URL(strings.TrimSpace(seedB64))
	if err != nil {
		return "", "", fmt.Errorf("seed must be base64url without padding: %w", err)
	}
	if len(raw) != ed25519.SeedSize {
		return "", "", fmt.Errorf("seed must decode to %d bytes, got %d", ed25519.SeedSize, len(raw))
	}
	priv := ed25519.NewKeyFromSeed(raw)
	pub := priv.Public().(ed25519.PublicKey)
	return DefaultKID(pub), base64.RawURLEncoding.EncodeToString(pub), nil
}

// ParsePublicKeys parses a comma-separated list of `<kid>=<base64url_pubkey>`
// or bare `<base64url_pubkey>` (deriving DefaultKID) into a key map.
func ParsePublicKeys(raw string) (map[string]ed25519.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := map[string]ed25519.PublicKey{}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		var kid, b64 string
		if k, v, hasEq := strings.Cut(item, "="); hasEq {
			kid = strings.TrimSpace(k)
			b64 = strings.TrimSpace(v)
			if err := ValidateKID(kid); err != nil {
				return nil, fmt.Errorf("key %q: %w", kid, err)
			}
		} else {
			b64 = item
		}
		decoded, err := decodeStrictRawBase64URL(b64)
		if err != nil {
			return nil, fmt.Errorf("decode public key: %w", err)
		}
		if len(decoded) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("public key must decode to %d bytes, got %d", ed25519.PublicKeySize, len(decoded))
		}
		pub := ed25519.PublicKey(decoded)
		if kid == "" {
			kid = DefaultKID(pub)
		}
		if _, dup := out[kid]; dup {
			return nil, fmt.Errorf("duplicate signing key id %q", kid)
		}
		out[kid] = pub
	}
	return out, nil
}

// ParseAuthorities parses a comma-separated list of lowercase host[:port]
// authorities (e.g. "identity:3000,identity.internal:3000") for
// VerifierConfig.ExpectedAuthorities.
func ParseAuthorities(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		a := strings.ToLower(strings.TrimSpace(item))
		if a == "" {
			continue
		}
		for i := 0; i < len(a); i++ {
			b := a[i]
			if b <= 0x20 || b >= 0x7f || b == '/' || b == '?' || b == '#' || b == '@' {
				return nil, fmt.Errorf("invalid authority %q: want host[:port] without scheme, path, or whitespace", item)
			}
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, nil
}

// Header is a single (name, value) pair for canonical payload construction.
type Header struct {
	Name  string
	Value string
}

// CanonicalPayload builds the exact UTF-8 byte sequence signed by X-Plat5-Signature v2:
//
//	v2\n
//	<plane>\n
//	<kid>\n
//	<t>\n
//	<lowercase_authority>\n
//	<UPPERCASE_METHOD>\n
//	<path_and_query>\n
//	<request_id>\n
//	<content_digest>\n
//	<sorted x-plat5-* headers as lowercase-name:value\n>
func CanonicalPayload(
	plane, kid string,
	timestamp int64,
	authority, method, pathAndQuery, requestID, contentDigest string,
	headers []Header,
) string {
	filtered := make([]Header, 0, len(headers))
	for _, h := range headers {
		low := strings.ToLower(h.Name)
		if strings.HasPrefix(low, "x-plat5-") && low != "x-plat5-signature" {
			filtered = append(filtered, Header{Name: low, Value: h.Value})
		}
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Name != filtered[j].Name {
			return filtered[i].Name < filtered[j].Name
		}
		return filtered[i].Value < filtered[j].Value
	})

	var b strings.Builder
	b.Grow(160 + len(filtered)*48)
	b.WriteString(SignatureVersion)
	b.WriteByte('\n')
	b.WriteString(plane)
	b.WriteByte('\n')
	b.WriteString(kid)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(timestamp, 10))
	b.WriteByte('\n')
	b.WriteString(strings.ToLower(strings.TrimSpace(authority)))
	b.WriteByte('\n')
	b.WriteString(strings.ToUpper(method))
	b.WriteByte('\n')
	b.WriteString(pathAndQuery)
	b.WriteByte('\n')
	b.WriteString(requestID)
	b.WriteByte('\n')
	b.WriteString(contentDigest)
	b.WriteByte('\n')
	for _, h := range filtered {
		b.WriteString(h.Name)
		b.WriteByte(':')
		b.WriteString(h.Value)
		b.WriteByte('\n')
	}
	return b.String()
}

// Signer produces X-Plat5-Signature v2 headers for a fixed plane and Ed25519 key.
type Signer struct {
	plane string
	kid   string
	priv  ed25519.PrivateKey
}

// NewSignerFromSeed builds a v2 Signer from a base64url-no-pad 32-byte Ed25519 seed.
func NewSignerFromSeed(plane, seedB64, kid string) (*Signer, error) {
	if err := ValidatePlane(plane); err != nil {
		return nil, err
	}
	raw, err := decodeStrictRawBase64URL(strings.TrimSpace(seedB64))
	if err != nil {
		return nil, fmt.Errorf("seed must be base64url without padding: %w", err)
	}
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed must decode to %d bytes, got %d", ed25519.SeedSize, len(raw))
	}
	priv := ed25519.NewKeyFromSeed(raw)
	pub := priv.Public().(ed25519.PublicKey)
	kid = strings.TrimSpace(kid)
	if kid == "" {
		kid = DefaultKID(pub)
	} else if err := ValidateKID(kid); err != nil {
		return nil, err
	}
	return &Signer{plane: plane, kid: kid, priv: priv}, nil
}

// KID returns the signer's key identifier.
func (s *Signer) KID() string { return s.kid }

// Plane returns the signer's originating plane ("customer" or "operator").
func (s *Signer) Plane() string { return s.plane }

// PublicKey returns the signer's Ed25519 public key.
func (s *Signer) PublicKey() ed25519.PublicKey { return s.priv.Public().(ed25519.PublicKey) }

// Sign produces the X-Plat5-Signature v2 header value for the given timestamp.
func (s *Signer) Sign(
	timestamp int64,
	authority, method, pathAndQuery, requestID, contentDigest string,
	headers []Header,
) string {
	payload := CanonicalPayload(s.plane, s.kid, timestamp, authority, method, pathAndQuery, requestID, contentDigest, headers)
	sig := ed25519.Sign(s.priv, []byte(payload))
	return fmt.Sprintf("%s,plane=%s,kid=%s,t=%d,sig=%s",
		SignatureVersion, s.plane, s.kid, timestamp, base64.RawURLEncoding.EncodeToString(sig))
}

func firstHeaderValueCaseInsensitive(h http.Header, lowerTarget string) string {
	if len(h) == 0 {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		if strings.ToLower(k) == lowerTarget {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if vals := h[k]; len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func deleteHeaderCaseInsensitive(h http.Header, lowerTarget string) {
	for k := range h {
		if strings.ToLower(k) == lowerTarget {
			delete(h, k)
		}
	}
}

// SignRequest attaches Content-Digest (for bodies <= MaxDigestBodySize,
// including 0-byte empty bodies, unless already set on r) and X-Plat5-Signature
// to r. When timestamp <= 0, the current UTC Unix timestamp is used.
func (s *Signer) SignRequest(r *http.Request, body []byte, timestamp int64) error {
	if s == nil {
		return errors.New("plat5http: nil signer")
	}
	if r == nil {
		return errors.New("plat5http: nil request")
	}
	if r.URL == nil {
		return errors.New("plat5http: request URL is nil")
	}
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	if timestamp <= 0 {
		timestamp = time.Now().UTC().Unix()
	}
	digest := strings.TrimSpace(firstHeaderValueCaseInsensitive(r.Header, "content-digest"))
	if digest == "" && len(body) <= MaxDigestBodySize {
		digest = ContentDigest(body)
		deleteHeaderCaseInsensitive(r.Header, "content-digest")
		r.Header.Set(HeaderContentDigest, digest)
	}
	headers := make([]Header, 0, len(r.Header))
	for name, vals := range r.Header {
		for _, val := range vals {
			headers = append(headers, Header{Name: name, Value: val})
		}
	}
	authority := r.Host
	if authority == "" {
		authority = r.URL.Host
	}
	reqID := firstHeaderValueCaseInsensitive(r.Header, "x-request-id")
	sig := s.Sign(
		timestamp,
		authority,
		r.Method,
		r.URL.RequestURI(),
		reqID,
		digest,
		headers,
	)
	deleteHeaderCaseInsensitive(r.Header, "x-plat5-signature")
	r.Header.Set(HeaderSignature, sig)
	return nil
}

// VerifierConfig configures a Verifier with separate customer and operator key
// rings. Zero-value booleans fail closed by default: signatures are required
// and Content-Digest is required for bodies <= MaxDigestBodySize (including
// empty bodies).
type VerifierConfig struct {
	CustomerKeys           map[string]ed25519.PublicKey
	OperatorKeys           map[string]ed25519.PublicKey
	ExpectedAuthorities    []string // optional lowercase host[:port] allowlist
	MaxSkew                time.Duration
	DisableBodyDigestCheck bool // opt out of requiring Content-Digest for bodies <= MaxDigestBodySize
	AllowUnsigned          bool // opt out of failing closed on unsigned requests in Middleware (staged rollout)
	Now                    func() time.Time
}

// Verifier verifies X-Plat5-Signature v2 headers with strict plane isolation.
type Verifier struct {
	customerKeys  map[string]ed25519.PublicKey
	operatorKeys  map[string]ed25519.PublicKey
	authorities   map[string]bool
	maxSkew       time.Duration
	requireBody   bool
	allowUnsigned bool
	now           func() time.Time
}

// NewVerifier creates a Verifier from cfg.
func NewVerifier(cfg VerifierConfig) *Verifier {
	maxSkew := cfg.MaxSkew
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSkew
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	auths := make(map[string]bool, len(cfg.ExpectedAuthorities))
	for _, a := range cfg.ExpectedAuthorities {
		if norm := strings.ToLower(strings.TrimSpace(a)); norm != "" {
			auths[norm] = true
		}
	}
	copyRing := func(src map[string]ed25519.PublicKey) map[string]ed25519.PublicKey {
		if len(src) == 0 {
			return nil
		}
		dst := make(map[string]ed25519.PublicKey, len(src))
		for k, v := range src {
			cp := make(ed25519.PublicKey, len(v))
			copy(cp, v)
			dst[k] = cp
		}
		return dst
	}
	return &Verifier{
		customerKeys:  copyRing(cfg.CustomerKeys),
		operatorKeys:  copyRing(cfg.OperatorKeys),
		authorities:   auths,
		maxSkew:       maxSkew,
		requireBody:   !cfg.DisableBodyDigestCheck,
		allowUnsigned: cfg.AllowUnsigned,
		now:           nowFn,
	}
}

// NewVerifierFromEnv constructs a Verifier from standard Plat5 environment variables:
//   - UPSTREAM_SIGNING_PUBLIC_KEYS (customer plane key ring)
//   - OPERATOR_SIGNING_PUBLIC_KEYS (operator plane key ring)
//   - UPSTREAM_SIGNING_AUTHORITIES (optional comma-separated host[:port] allowlist)
//   - REQUIRE_UPSTREAM_SIGNATURE ("true"/"1" or "false"/"0", default false)
//
// Body-digest verification is enabled by default so bodies <= MaxDigestBodySize
// (including 0-byte empty bodies) must carry a valid RFC 9530 SHA-256 Content-Digest.
func NewVerifierFromEnv() (*Verifier, error) {
	return NewVerifierFromLookup(os.Getenv)
}

// NewVerifierFromLookup builds a Verifier using the provided getenv lookup function.
func NewVerifierFromLookup(getenv func(string) string) (*Verifier, error) {
	cust, err := ParsePublicKeys(getenv("UPSTREAM_SIGNING_PUBLIC_KEYS"))
	if err != nil {
		return nil, fmt.Errorf("UPSTREAM_SIGNING_PUBLIC_KEYS: %w", err)
	}
	oper, err := ParsePublicKeys(getenv("OPERATOR_SIGNING_PUBLIC_KEYS"))
	if err != nil {
		return nil, fmt.Errorf("OPERATOR_SIGNING_PUBLIC_KEYS: %w", err)
	}
	authorities, err := ParseAuthorities(getenv("UPSTREAM_SIGNING_AUTHORITIES"))
	if err != nil {
		return nil, fmt.Errorf("UPSTREAM_SIGNING_AUTHORITIES: %w", err)
	}
	requireSig := false
	if raw := strings.ToLower(strings.TrimSpace(getenv("REQUIRE_UPSTREAM_SIGNATURE"))); raw != "" {
		switch raw {
		case "true", "1":
			requireSig = true
		case "false", "0":
			requireSig = false
		default:
			return nil, fmt.Errorf("REQUIRE_UPSTREAM_SIGNATURE=%q: want true or false", raw)
		}
	}
	if requireSig && len(cust) == 0 && len(oper) == 0 {
		return nil, errors.New("REQUIRE_UPSTREAM_SIGNATURE=true requires UPSTREAM_SIGNING_PUBLIC_KEYS or OPERATOR_SIGNING_PUBLIC_KEYS")
	}
	return NewVerifier(VerifierConfig{
		CustomerKeys:        cust,
		OperatorKeys:        oper,
		ExpectedAuthorities: authorities,
		AllowUnsigned:       !requireSig,
	}), nil
}

// Enabled reports whether at least one customer or operator public key is configured.
func (v *Verifier) Enabled() bool {
	return v != nil && (len(v.customerKeys) > 0 || len(v.operatorKeys) > 0)
}

// RequireSignature reports whether unsigned requests are rejected by default.
func (v *Verifier) RequireSignature() bool {
	return v != nil && !v.allowUnsigned
}

// VerifyInput carries request fields verified against X-Plat5-Signature v2.
type VerifyInput struct {
	Method          string
	PathAndQuery    string
	Authority       string
	RequestID       string
	SignatureHeader string
	ContentDigest   string
	Body            []byte
	Headers         []Header
}

// Verified describes an accepted X-Plat5-Signature v2 header.
type Verified struct {
	Plane     string
	KID       string
	Timestamp int64
}

func (v *Verifier) verifyHeaders(in VerifyInput) (*Verified, string, error) {
	if v == nil {
		return nil, "", ErrUnknownKey
	}
	if strings.TrimSpace(in.SignatureHeader) == "" {
		return nil, "", ErrMissingSignature
	}
	plane, kid, ts, sigBytes, err := parseSignatureHeader(in.SignatureHeader)
	if err != nil {
		return nil, "", err
	}
	var pub ed25519.PublicKey
	switch plane {
	case PlaneCustomer:
		pub = v.customerKeys[kid]
	case PlaneOperator:
		pub = v.operatorKeys[kid]
	default:
		return nil, "", ErrInvalidSignature
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, "", ErrUnknownKey
	}

	nowSec := v.now().UTC().Unix()
	skewSec := int64(v.maxSkew / time.Second)
	diff := nowSec - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > skewSec {
		return nil, "", ErrExpiredSignature
	}

	auth := strings.ToLower(strings.TrimSpace(in.Authority))
	if auth == "" {
		return nil, "", ErrAuthorityMismatch
	}
	if len(v.authorities) > 0 && !v.authorities[auth] {
		return nil, "", ErrAuthorityMismatch
	}

	digest := strings.TrimSpace(in.ContentDigest)
	payload := CanonicalPayload(plane, kid, ts, auth, in.Method, in.PathAndQuery, in.RequestID, digest, in.Headers)
	if !ed25519.Verify(pub, []byte(payload), sigBytes) {
		return nil, "", ErrInvalidSignature
	}
	return &Verified{Plane: plane, KID: kid, Timestamp: ts}, digest, nil
}

func (v *Verifier) verifyBodyDigest(digest string, body []byte) error {
	if digest != "" {
		expected := ContentDigest(body)
		if subtle.ConstantTimeCompare([]byte(digest), []byte(expected)) != 1 {
			return ErrDigestMismatch
		}
		return nil
	}
	if v.requireBody && len(body) <= MaxDigestBodySize {
		return ErrMissingDigest
	}
	return nil
}

// Verify checks the X-Plat5-Signature v2 header, plane key ring, timestamp skew,
// authority binding, Ed25519 signature, and Content-Digest body binding.
func (v *Verifier) Verify(in VerifyInput) (*Verified, error) {
	verified, digest, err := v.verifyHeaders(in)
	if err != nil {
		return nil, err
	}
	if err := v.verifyBodyDigest(digest, in.Body); err != nil {
		return nil, err
	}
	return verified, nil
}

// VerifyHTTP verifies an incoming *http.Request with its already-read body bytes.
// Rejects duplicate X-Plat5-Signature, Content-Digest, or X-Request-ID headers.
func (v *Verifier) VerifyHTTP(r *http.Request, body []byte) (*Verified, error) {
	if r == nil || r.URL == nil {
		return nil, ErrInvalidSignature
	}
	sigCount, digestCount, reqIDCount, sigHdr, digestHdr, reqIDHdr, headers := scanSignatureHeaders(r.Header)
	if sigCount > 1 || digestCount > 1 || reqIDCount > 1 {
		return nil, ErrDuplicateHeader
	}
	return v.Verify(VerifyInput{
		Method:          r.Method,
		PathAndQuery:    r.URL.RequestURI(),
		Authority:       r.Host,
		RequestID:       reqIDHdr,
		SignatureHeader: sigHdr,
		ContentDigest:   digestHdr,
		Body:            body,
		Headers:         headers,
	})
}

func scanSignatureHeaders(h http.Header) (sigCount, digestCount, reqIDCount int, sigHdr, digestHdr, reqIDHdr string, headers []Header) {
	headers = make([]Header, 0, len(h))
	for name, vals := range h {
		low := strings.ToLower(name)
		for _, val := range vals {
			headers = append(headers, Header{Name: name, Value: val})
			switch low {
			case "x-plat5-signature":
				sigCount++
				sigHdr = val
			case "content-digest":
				digestCount++
				digestHdr = val
			case "x-request-id":
				reqIDCount++
				reqIDHdr = val
			}
		}
	}
	return sigCount, digestCount, reqIDCount, sigHdr, digestHdr, reqIDHdr, headers
}

func isCanonicalPositiveInt(s string) bool {
	if len(s) == 0 || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSignatureHeader(raw string) (plane, kid string, ts int64, sig []byte, err error) {
	parts := strings.Split(strings.TrimSpace(raw), ",")
	if len(parts) != 5 || parts[0] != SignatureVersion {
		return "", "", 0, nil, ErrInvalidSignature
	}
	seen := map[string]bool{}
	for _, part := range parts[1:] {
		k, val, ok := strings.Cut(part, "=")
		if !ok || seen[k] {
			return "", "", 0, nil, ErrInvalidSignature
		}
		seen[k] = true
		switch k {
		case "plane":
			if ValidatePlane(val) != nil {
				return "", "", 0, nil, ErrInvalidSignature
			}
			plane = val
		case "kid":
			if ValidateKID(val) != nil {
				return "", "", 0, nil, ErrInvalidSignature
			}
			kid = val
		case "t":
			if !isCanonicalPositiveInt(val) {
				return "", "", 0, nil, ErrInvalidSignature
			}
			parsed, perr := strconv.ParseInt(val, 10, 64)
			if perr != nil || parsed <= 0 {
				return "", "", 0, nil, ErrInvalidSignature
			}
			ts = parsed
		case "sig":
			dec, derr := decodeStrictRawBase64URL(val)
			if derr != nil || len(dec) != ed25519.SignatureSize {
				return "", "", 0, nil, ErrInvalidSignature
			}
			sig = dec
		default:
			return "", "", 0, nil, ErrInvalidSignature
		}
	}
	if !seen["plane"] || !seen["kid"] || !seen["t"] || !seen["sig"] {
		return "", "", 0, nil, ErrInvalidSignature
	}
	return plane, kid, ts, sig, nil
}

type verifiedContextKey struct{}

// WithVerified returns a child context carrying v.
func WithVerified(ctx context.Context, v *Verified) context.Context {
	if v == nil {
		return ctx
	}
	return context.WithValue(ctx, verifiedContextKey{}, v)
}

// VerifiedFromContext returns the verified signature metadata stored by
// Middleware on ctx, or nil if the request was not verified.
func VerifiedFromContext(ctx context.Context) *Verified {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(verifiedContextKey{}).(*Verified)
	return v
}

// MiddlewareConfig configures Middleware.
type MiddlewareConfig struct {
	// RequireSignature optionally overrides whether non-skipped requests must
	// carry a valid X-Plat5-Signature v2 header. When nil (default), Middleware
	// inherits verifier.RequireSignature() (or fails closed when verifier is nil).
	// When explicitly set to true or false, it overrides the verifier's default
	// for this middleware instance / sub-router.
	RequireSignature *bool

	// MaxBodyBytes caps how many request body bytes Middleware buffers to verify
	// Content-Digest before restoring r.Body for downstream handlers.
	// Defaults to DefaultMaxBodyBytes (1 MiB) when <= 0.
	// Streaming bodies > MaxDigestBodySize without Content-Digest are peeked up
	// to MaxDigestBodySize+1 bytes and streamed through without applying MaxBodyBytes.
	MaxBodyBytes int64

	// Skip bypasses signature verification when it returns true (e.g. /health/*).
	Skip func(r *http.Request) bool

	// OnError optionally handles verification, body-limit, or body-read errors.
	// When nil, Middleware writes Plat5's standard JSON error envelope
	// (401 UNAUTHORIZED, 413 PAYLOAD_TOO_LARGE, or 400 BAD_REQUEST).
	OnError func(w http.ResponseWriter, r *http.Request, err error)
}

type restoredReadCloser struct {
	io.Reader
	io.Closer
}

// Middleware returns a net/http middleware that verifies X-Plat5-Signature v2
// and RFC 9530 Content-Digest headers before reading the request body,
// preventing unauthenticated body-buffering DoS. When Content-Digest is present,
// Middleware buffers up to cfg.MaxBodyBytes (default 1 MiB) and restores r.Body
// for downstream handlers; when Content-Digest is absent and body-digest checks
// are enabled, Middleware peeks at most MaxDigestBodySize+1 bytes so streaming
// uploads > 64 KiB pass through intact. On successful verification, *Verified
// is stored in r.Context() (retrievable via VerifiedFromContext).
func Middleware(verifier *Verifier, cfg MiddlewareConfig) func(http.Handler) http.Handler {
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	onErr := cfg.OnError
	if onErr == nil {
		onErr = func(w http.ResponseWriter, r *http.Request, err error) {
			defaultMiddlewareError(w, r, err, maxBody)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg.Skip != nil && cfg.Skip(r) {
				next.ServeHTTP(w, r)
				return
			}
			var requireSig bool
			if cfg.RequireSignature != nil {
				requireSig = *cfg.RequireSignature
			} else if verifier != nil {
				requireSig = verifier.RequireSignature()
			} else {
				requireSig = true
			}
			if verifier == nil || !verifier.Enabled() {
				if requireSig {
					onErr(w, r, ErrUnknownKey)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			sigCount, digestCount, reqIDCount, sigHdr, digestHdr, reqIDHdr, headers := scanSignatureHeaders(r.Header)
			if !requireSig && sigCount == 0 {
				next.ServeHTTP(w, r)
				return
			}
			if sigCount == 0 {
				onErr(w, r, ErrMissingSignature)
				return
			}
			if sigCount > 1 || digestCount > 1 || reqIDCount > 1 {
				onErr(w, r, ErrDuplicateHeader)
				return
			}
			if r.URL == nil {
				onErr(w, r, ErrInvalidSignature)
				return
			}

			// Verify signature header, plane/key, timestamp skew, authority allowlist,
			// and Ed25519 signature BEFORE reading any request body bytes.
			verified, digest, err := verifier.verifyHeaders(VerifyInput{
				Method:          r.Method,
				PathAndQuery:    r.URL.RequestURI(),
				Authority:       r.Host,
				RequestID:       reqIDHdr,
				SignatureHeader: sigHdr,
				ContentDigest:   digestHdr,
				Headers:         headers,
			})
			if err != nil {
				onErr(w, r, err)
				return
			}

			if digest != "" {
				var body []byte
				if r.Body != nil && r.Body != http.NoBody {
					origBody := r.Body
					var readErr error
					body, readErr = io.ReadAll(io.LimitReader(origBody, maxBody+1))
					_ = origBody.Close()
					if readErr != nil {
						onErr(w, r, readErr)
						return
					}
					if int64(len(body)) > maxBody {
						onErr(w, r, ErrBodyTooLarge)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
				}
				if err := verifier.verifyBodyDigest(digest, body); err != nil {
					onErr(w, r, err)
					return
				}
			} else if verifier.requireBody {
				if r.Body == nil || r.Body == http.NoBody {
					onErr(w, r, ErrMissingDigest)
					return
				}
				origBody := r.Body
				peeked, readErr := io.ReadAll(io.LimitReader(origBody, MaxDigestBodySize+1))
				if readErr != nil {
					_ = origBody.Close()
					onErr(w, r, readErr)
					return
				}
				if len(peeked) <= MaxDigestBodySize {
					_ = origBody.Close()
					onErr(w, r, ErrMissingDigest)
					return
				}
				r.Body = restoredReadCloser{
					Reader: io.MultiReader(bytes.NewReader(peeked), origBody),
					Closer: origBody,
				}
			}

			next.ServeHTTP(w, r.WithContext(WithVerified(r.Context(), verified)))
		})
	}
}

// RequirePlane returns a net/http middleware that enforces the request was
// verified on the given signing plane ("customer" or "operator"). Requests with
// a missing verified signature or a mismatched plane fail closed with 403
// FORBIDDEN.
func RequirePlane(plane string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			v := VerifiedFromContext(r.Context())
			if v == nil || v.Plane != plane {
				writeErrorEnvelope(
					w,
					r,
					http.StatusForbidden,
					"invalid_request_error",
					"FORBIDDEN",
					"You do not have permission to perform this action.",
					map[string]any{"required_plane": plane},
				)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isSignatureVerificationError(err error) bool {
	return errors.Is(err, ErrMissingSignature) ||
		errors.Is(err, ErrInvalidSignature) ||
		errors.Is(err, ErrUnknownKey) ||
		errors.Is(err, ErrExpiredSignature) ||
		errors.Is(err, ErrAuthorityMismatch) ||
		errors.Is(err, ErrDigestMismatch) ||
		errors.Is(err, ErrMissingDigest) ||
		errors.Is(err, ErrDuplicateHeader)
}

func defaultMiddlewareError(w http.ResponseWriter, r *http.Request, err error, maxBody int64) {
	if errors.Is(err, ErrBodyTooLarge) {
		writeErrorEnvelope(
			w,
			r,
			http.StatusRequestEntityTooLarge,
			"invalid_request_error",
			"PAYLOAD_TOO_LARGE",
			"Request body is too large.",
			map[string]any{"max_size_bytes": maxBody},
		)
		return
	}
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		limit := maxBytesErr.Limit
		if limit <= 0 {
			limit = maxBody
		}
		writeErrorEnvelope(
			w,
			r,
			http.StatusRequestEntityTooLarge,
			"invalid_request_error",
			"PAYLOAD_TOO_LARGE",
			"Request body is too large.",
			map[string]any{"max_size_bytes": limit},
		)
		return
	}
	if isSignatureVerificationError(err) {
		writeErrorEnvelope(
			w,
			r,
			http.StatusUnauthorized,
			"invalid_request_error",
			"UNAUTHORIZED",
			"Authentication required.",
			map[string]any{"reason": "invalid_upstream_signature"},
		)
		return
	}
	writeErrorEnvelope(
		w,
		r,
		http.StatusBadRequest,
		"invalid_request_error",
		"BAD_REQUEST",
		"Failed to read request body.",
		nil,
	)
}

func writeErrorEnvelope(w http.ResponseWriter, r *http.Request, status int, errType, code, message string, details any) {
	type errBody struct {
		Type      string  `json:"type"`
		Code      string  `json:"code"`
		Message   string  `json:"message"`
		RequestID *string `json:"request_id"`
		Details   any     `json:"details"`
	}
	var reqID *string
	if r != nil {
		if id := strings.TrimSpace(firstHeaderValueCaseInsensitive(r.Header, "x-request-id")); id != "" {
			reqID = &id
		}
	}
	payload := struct {
		Error errBody `json:"error"`
	}{
		Error: errBody{
			Type:      errType,
			Code:      code,
			Message:   message,
			RequestID: reqID,
			Details:   details,
		},
	}
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="plat5"`)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
