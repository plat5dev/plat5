// Package signing implements Plat5's X-Plat5-Signature v2 Ed25519 request
// signing and verification protocol with plane separation (customer vs operator),
// authority binding, and RFC 9530 SHA-256 Content-Digest body binding (S-2).
package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderName          = "X-Plat5-Signature"
	ContentDigestHeader = "Content-Digest"
	Version             = "v2"

	PlaneCustomer = "customer"
	PlaneOperator = "operator"

	DefaultMaxSkew = 60 * time.Second

	// MaxDigestBodySize is the maximum body size (64 KiB) for which the gateway
	// buffers and computes RFC 9530 Content-Digest by default. When
	// RequireBodyDigest is enabled, bodies with len(Body) <= MaxDigestBodySize
	// (including empty bodies) MUST carry a valid Content-Digest; whenever
	// Content-Digest is present it is ALWAYS verified against the full body
	// regardless of size.
	MaxDigestBodySize = 64 << 10
)

var (
	ErrMissingSignature  = errors.New("missing X-Plat5-Signature header")
	ErrInvalidSignature  = errors.New("invalid X-Plat5-Signature")
	ErrUnknownKey        = errors.New("unknown signing key or wrong plane")
	ErrExpiredSignature  = errors.New("signature timestamp outside allowed skew")
	ErrAuthorityMismatch = errors.New("request authority not allowed")
	ErrDigestMismatch    = errors.New("Content-Digest mismatch")
	ErrMissingDigest     = errors.New("missing Content-Digest")
	ErrDuplicateHeader   = errors.New("duplicate signature-bound header")
)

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
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(seedB64))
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
		bytes, err := base64.RawURLEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("decode public key: %w", err)
		}
		if len(bytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("public key must decode to %d bytes, got %d", ed25519.PublicKeySize, len(bytes))
		}
		pub := ed25519.PublicKey(bytes)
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
	b.WriteString(Version)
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
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(seedB64))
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

func (s *Signer) KID() string                  { return s.kid }
func (s *Signer) Plane() string                { return s.plane }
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
		Version, s.plane, s.kid, timestamp, base64.RawURLEncoding.EncodeToString(sig))
}

// VerifierConfig configures a Verifier with separate customer and operator key rings.
type VerifierConfig struct {
	CustomerKeys        map[string]ed25519.PublicKey
	OperatorKeys        map[string]ed25519.PublicKey
	ExpectedAuthorities []string // optional lowercase host[:port] allowlist
	MaxSkew             time.Duration
	RequireBodyDigest   bool // require Content-Digest when len(Body) <= MaxDigestBodySize (including empty bodies)
	Now                 func() time.Time
}

// Verifier verifies X-Plat5-Signature v2 headers with strict plane isolation.
type Verifier struct {
	customerKeys map[string]ed25519.PublicKey
	operatorKeys map[string]ed25519.PublicKey
	authorities  map[string]bool
	maxSkew      time.Duration
	requireBody  bool
	now          func() time.Time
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
		customerKeys: copyRing(cfg.CustomerKeys),
		operatorKeys: copyRing(cfg.OperatorKeys),
		authorities:  auths,
		maxSkew:      maxSkew,
		requireBody:  cfg.RequireBodyDigest,
		now:          nowFn,
	}
}

// Enabled reports whether at least one customer or operator public key is configured.
func (v *Verifier) Enabled() bool {
	return v != nil && (len(v.customerKeys) > 0 || len(v.operatorKeys) > 0)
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

// Verify checks the X-Plat5-Signature v2 header, plane key ring, timestamp skew,
// authority binding, Content-Digest body binding, and Ed25519 signature.
func (v *Verifier) Verify(in VerifyInput) (*Verified, error) {
	if strings.TrimSpace(in.SignatureHeader) == "" {
		return nil, ErrMissingSignature
	}
	plane, kid, ts, sigBytes, err := parseSignatureHeader(in.SignatureHeader)
	if err != nil {
		return nil, err
	}
	var pub ed25519.PublicKey
	switch plane {
	case PlaneCustomer:
		pub = v.customerKeys[kid]
	case PlaneOperator:
		pub = v.operatorKeys[kid]
	default:
		return nil, ErrInvalidSignature
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, ErrUnknownKey
	}

	nowSec := v.now().UTC().Unix()
	skewSec := int64(v.maxSkew / time.Second)
	diff := nowSec - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > skewSec {
		return nil, ErrExpiredSignature
	}

	auth := strings.ToLower(strings.TrimSpace(in.Authority))
	if auth == "" {
		return nil, ErrAuthorityMismatch
	}
	if len(v.authorities) > 0 && !v.authorities[auth] {
		return nil, ErrAuthorityMismatch
	}

	digest := strings.TrimSpace(in.ContentDigest)
	if digest != "" {
		expected := ContentDigest(in.Body)
		if subtle.ConstantTimeCompare([]byte(digest), []byte(expected)) != 1 {
			return nil, ErrDigestMismatch
		}
	} else if v.requireBody && len(in.Body) <= MaxDigestBodySize {
		return nil, ErrMissingDigest
	}

	payload := CanonicalPayload(plane, kid, ts, auth, in.Method, in.PathAndQuery, in.RequestID, digest, in.Headers)
	if !ed25519.Verify(pub, []byte(payload), sigBytes) {
		return nil, ErrInvalidSignature
	}
	return &Verified{Plane: plane, KID: kid, Timestamp: ts}, nil
}

// VerifyHTTP verifies an incoming *http.Request with its already-read body bytes.
// Rejects duplicate X-Plat5-Signature, Content-Digest, or X-Request-ID headers.
func (v *Verifier) VerifyHTTP(r *http.Request, body []byte) (*Verified, error) {
	var sigCount, digestCount, reqIDCount int
	var sigHdr, digestHdr, reqIDHdr string
	headers := make([]Header, 0, len(r.Header))
	for name, vals := range r.Header {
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

func parseSignatureHeader(raw string) (plane, kid string, ts int64, sig []byte, err error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", "", 0, nil, ErrInvalidSignature
	}
	parts := strings.Split(strings.TrimSpace(raw), ",")
	if len(parts) != 5 || parts[0] != Version {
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
			if len(val) == 0 || val[0] < '1' || val[0] > '9' {
				return "", "", 0, nil, ErrInvalidSignature
			}
			for i := 1; i < len(val); i++ {
				if val[i] < '0' || val[i] > '9' {
					return "", "", 0, nil, ErrInvalidSignature
				}
			}
			parsed, perr := strconv.ParseInt(val, 10, 64)
			if perr != nil || parsed <= 0 {
				return "", "", 0, nil, ErrInvalidSignature
			}
			ts = parsed
		case "sig":
			if strings.ContainsAny(val, "\r\n") {
				return "", "", 0, nil, ErrInvalidSignature
			}
			dec, derr := base64.RawURLEncoding.Strict().DecodeString(val)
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
