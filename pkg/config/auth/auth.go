// Package auth parses and validates Plat5 multi-issuer authentication files
// (`IDP_CONFIG_FILE` for gateway/operator and `AUTH_CONFIG_FILE` for control-plane).
package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/plat5dev/plat5/pkg/config"
)

const maxAuthConfigBytes = 1 << 20 // 1 MiB

// IDPConfig is the canonical multi-issuer identity provider configuration
// (`IDP_CONFIG_FILE`) shared by gateway and operator.
type IDPConfig struct {
	Issuers []IDPIssuer `json:"issuers"`
}

// IDPIssuer configures one trusted OIDC/JWT issuer and its claim mappings.
type IDPIssuer struct {
	Name               string            `json:"name"`
	Issuer             string            `json:"issuer"`
	JWKSURI            string            `json:"jwks_uri,omitempty"`
	Audiences          []string          `json:"audiences"`
	SubjectClaim       string            `json:"subject_claim,omitempty"`
	NameClaims         []string          `json:"name_claims,omitempty"`
	EmailClaim         *string           `json:"email_claim,omitempty"`
	EmailVerifiedClaim string            `json:"email_verified_claim,omitempty"`
	TrustEmailClaim    bool              `json:"trust_email_claim,omitempty"`
	ScopeClaim         string            `json:"scope_claim,omitempty"`
	AllowedTyp         []string          `json:"allowed_typ,omitempty"`
	PolicyClaims       map[string]string `json:"policy_claims,omitempty"`
}

// EffectiveSubjectClaim returns SubjectClaim or default "sub".
func (i IDPIssuer) EffectiveSubjectClaim() string {
	if i.SubjectClaim == "" {
		return "sub"
	}
	return i.SubjectClaim
}

// EffectiveNameClaims returns NameClaims or default ["name", "preferred_username"].
// An explicitly empty slice disables name syncing.
func (i IDPIssuer) EffectiveNameClaims() []string {
	if i.NameClaims == nil {
		return []string{"name", "preferred_username"}
	}
	return i.NameClaims
}

// EffectiveEmailClaim returns the configured email claim, defaulting to "email".
// An explicit empty string ("") disables email syncing.
func (i IDPIssuer) EffectiveEmailClaim() string {
	if i.EmailClaim == nil {
		return "email"
	}
	return *i.EmailClaim
}

// EffectiveEmailVerifiedClaim returns EmailVerifiedClaim or default "email_verified".
func (i IDPIssuer) EffectiveEmailVerifiedClaim() string {
	if i.EmailVerifiedClaim == "" {
		return "email_verified"
	}
	return i.EmailVerifiedClaim
}

// ResolvePolicyClaimKey returns the IdP-specific claim key for logicalName,
// falling back to logicalName when not explicitly mapped.
func (i IDPIssuer) ResolvePolicyClaimKey(logicalName string) string {
	if mapped, ok := i.PolicyClaims[logicalName]; ok && mapped != "" {
		return mapped
	}
	return logicalName
}

// ParseIDPConfig parses and validates a YAML or JSON `IDP_CONFIG_FILE` document.
func ParseIDPConfig(raw []byte) (*IDPConfig, []config.FieldError, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, []config.FieldError{{Message: "idp config is empty"}}, nil
	}
	y, err := decodeSingleYAML(raw)
	if err != nil {
		return nil, nil, err
	}
	norm, jsonBytes, err := config.NormalizeJSON(y)
	if err != nil {
		return nil, nil, fmt.Errorf("normalize JSON: %w", err)
	}
	errs, err := config.ValidateIDPAuthSchema(norm)
	if err != nil || len(errs) > 0 {
		return nil, errs, err
	}
	var cfg IDPConfig
	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, []config.FieldError{{Message: err.Error()}}, nil
	}
	if sem := validateIDPIssuers(cfg.Issuers); len(sem) > 0 {
		return nil, sem, nil
	}
	return &cfg, nil, nil
}

// LoadIDPConfigFile reads, parses, and validates an `IDP_CONFIG_FILE`.
func LoadIDPConfigFile(path string) (*IDPConfig, error) {
	raw, err := readBoundedFile(path, maxAuthConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("read idp config %s: %w", path, err)
	}
	cfg, errs, err := ParseIDPConfig(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid idp config %s: %w", path, err)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid idp config %s: %s", path, config.JoinFieldErrors(errs))
	}
	return cfg, nil
}

func isPrintableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func isValidClaimKey(s string) bool {
	return len(s) >= 1 && len(s) <= 256 && isPrintableASCII(s)
}

func validateStrictHTTPURL(raw string, allowQuery bool) error {
	var rest string
	switch {
	case strings.HasPrefix(raw, "https://"):
		rest = raw[len("https://"):]
	case strings.HasPrefix(raw, "http://"):
		rest = raw[len("http://"):]
	default:
		return errors.New("must be an http:// or https:// URL")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("must not contain whitespace or control characters")
		}
	}
	if rest == "" || rest[0] == '/' || rest[0] == '?' || rest[0] == '#' {
		return errors.New("must include a non-empty host")
	}
	if strings.ContainsRune(raw, '\\') {
		return errors.New("must not contain backslashes")
	}
	if strings.ContainsRune(raw, '#') {
		return errors.New("must not contain a fragment")
	}
	if !allowQuery && strings.ContainsRune(raw, '?') {
		return errors.New("must not contain a query string")
	}
	authority := rest
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		authority = rest[:idx]
	}
	if strings.ContainsRune(authority, '@') {
		return errors.New("must not contain userinfo")
	}
	if strings.HasSuffix(authority, ":") {
		return errors.New("must not contain an empty port")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.Hostname() == "" {
		return errors.New("must be an http:// or https:// URL with a non-empty host")
	}
	if u.User != nil {
		return errors.New("must not contain userinfo")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return errors.New("must not contain a fragment")
	}
	if !allowQuery && (u.RawQuery != "" || u.ForceQuery) {
		return errors.New("must not contain a query string")
	}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid port %q", portStr)
		}
	}
	return nil
}

func normalizeTyp(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.TrimPrefix(s, "application/")
}

func validateAudiences(prefix string, raw []string, errs *[]config.FieldError) []string {
	seenAud := make(map[string]bool, len(raw))
	normAuds := make([]string, 0, len(raw))
	for j, rawAud := range raw {
		trimmed := strings.TrimSpace(rawAud)
		if trimmed == "" || len(rawAud) > 256 {
			*errs = append(*errs, config.FieldError{
				Path:    fmt.Sprintf("%s.audiences[%d]", prefix, j),
				Message: "must be 1..256 non-whitespace characters",
			})
			continue
		}
		if trimmed == "*" {
			*errs = append(*errs, config.FieldError{
				Path:    fmt.Sprintf("%s.audiences[%d]", prefix, j),
				Message: `wildcard audience "*" is forbidden`,
			})
			continue
		}
		if seenAud[trimmed] {
			*errs = append(*errs, config.FieldError{
				Path:    fmt.Sprintf("%s.audiences[%d]", prefix, j),
				Message: fmt.Sprintf("duplicate audience %q", trimmed),
			})
			continue
		}
		seenAud[trimmed] = true
		normAuds = append(normAuds, trimmed)
	}
	return normAuds
}

func validateIDPIssuers(issuers []IDPIssuer) []config.FieldError {
	seenName := make(map[string]bool, len(issuers))
	seenIssuer := make(map[string]bool, len(issuers))
	var errs []config.FieldError
	for i := range issuers {
		iss := &issuers[i]
		if seenName[iss.Name] {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].name", i),
				Message: fmt.Sprintf("duplicate issuer name %q", iss.Name),
			})
		}
		seenName[iss.Name] = true
		if err := validateStrictHTTPURL(iss.Issuer, false); err != nil {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].issuer", i),
				Message: err.Error(),
			})
		}
		if seenIssuer[iss.Issuer] {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].issuer", i),
				Message: fmt.Sprintf("duplicate issuer URL %q", iss.Issuer),
			})
		}
		seenIssuer[iss.Issuer] = true
		if iss.JWKSURI != "" {
			if err := validateStrictHTTPURL(iss.JWKSURI, true); err != nil {
				errs = append(errs, config.FieldError{
					Path:    fmt.Sprintf("issuers[%d].jwks_uri", i),
					Message: err.Error(),
				})
			}
		}
		iss.Audiences = validateAudiences(fmt.Sprintf("issuers[%d]", i), iss.Audiences, &errs)

		if iss.SubjectClaim != "" && !isValidClaimKey(iss.SubjectClaim) {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].subject_claim", i),
				Message: fmt.Sprintf("invalid claim key %q", iss.SubjectClaim),
			})
		}
		if iss.EmailClaim != nil && *iss.EmailClaim != "" && !isValidClaimKey(*iss.EmailClaim) {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].email_claim", i),
				Message: fmt.Sprintf("invalid claim key %q", *iss.EmailClaim),
			})
		}
		if iss.EmailVerifiedClaim != "" && !isValidClaimKey(iss.EmailVerifiedClaim) {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].email_verified_claim", i),
				Message: fmt.Sprintf("invalid claim key %q", iss.EmailVerifiedClaim),
			})
		}
		if iss.ScopeClaim != "" && !isValidClaimKey(iss.ScopeClaim) {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].scope_claim", i),
				Message: fmt.Sprintf("invalid claim key %q", iss.ScopeClaim),
			})
		}
		for logical, jwtKey := range iss.PolicyClaims {
			if !isValidClaimKey(logical) || !isValidClaimKey(jwtKey) {
				errs = append(errs, config.FieldError{
					Path:    fmt.Sprintf("issuers[%d].policy_claims", i),
					Message: fmt.Sprintf("invalid claim mapping %q -> %q", logical, jwtKey),
				})
			}
		}

		if len(iss.AllowedTyp) > 0 {
			seenTyp := make(map[string]bool, len(iss.AllowedTyp))
			normTyps := make([]string, 0, len(iss.AllowedTyp))
			for j, typ := range iss.AllowedTyp {
				trimmed := strings.TrimSpace(typ)
				if len(typ) > 64 || trimmed == "" || !isPrintableASCII(trimmed) {
					errs = append(errs, config.FieldError{
						Path:    fmt.Sprintf("issuers[%d].allowed_typ[%d]", i, j),
						Message: "must be 1..64 visible printable ASCII characters",
					})
					continue
				}
				norm := normalizeTyp(trimmed)
				if norm == "" {
					errs = append(errs, config.FieldError{
						Path:    fmt.Sprintf("issuers[%d].allowed_typ[%d]", i, j),
						Message: "must not be empty after stripping application/ prefix",
					})
					continue
				}
				if seenTyp[norm] {
					errs = append(errs, config.FieldError{
						Path:    fmt.Sprintf("issuers[%d].allowed_typ[%d]", i, j),
						Message: fmt.Sprintf("duplicate token type %q", typ),
					})
					continue
				}
				seenTyp[norm] = true
				normTyps = append(normTyps, norm)
			}
			iss.AllowedTyp = normTyps
		}
	}
	return errs
}

// AccessLevel is control-plane admin API authorization level (`read` < `apply`).
type AccessLevel string

const (
	AccessRead  AccessLevel = "read"
	AccessApply AccessLevel = "apply"
)

// ControlPlaneAuthConfig is the control-plane `AUTH_CONFIG_FILE` document.
type ControlPlaneAuthConfig struct {
	Issuers []ControlPlaneIssuer `json:"issuers"`
}

// ControlPlaneIssuer configures one trusted OIDC issuer for control-plane admin auth.
type ControlPlaneIssuer struct {
	Name             string                 `json:"name"`
	Issuer           string                 `json:"issuer"`
	JWKSURI          string                 `json:"jwks_uri,omitempty"`
	Audiences        []string               `json:"audiences"`
	SubjectClaim     string                 `json:"subject_claim,omitempty"`
	MaxTokenLifetime string                 `json:"max_token_lifetime,omitempty"`
	CLI              *ControlPlaneCLIConfig `json:"cli,omitempty"`
	Rules            []ControlPlaneRule     `json:"rules"`
}

// EffectiveSubjectClaim returns SubjectClaim or default "sub".
func (i ControlPlaneIssuer) EffectiveSubjectClaim() string {
	if i.SubjectClaim == "" {
		return "sub"
	}
	return i.SubjectClaim
}

// ControlPlaneCLIConfig holds non-secret public client metadata served at `GET /auth/info`.
type ControlPlaneCLIConfig struct {
	ClientID                    string   `json:"client_id"`
	Audience                    string   `json:"audience,omitempty"`
	Scopes                      []string `json:"scopes,omitempty"`
	TokenSource                 string   `json:"token_source,omitempty"`
	AuthorizationEndpoint       string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint               string   `json:"token_endpoint,omitempty"`
	DeviceAuthorizationEndpoint string   `json:"device_authorization_endpoint,omitempty"`
}

// EffectiveScopes returns Scopes or default ["openid"].
func (c ControlPlaneCLIConfig) EffectiveScopes() []string {
	if len(c.Scopes) == 0 {
		return []string{"openid"}
	}
	return c.Scopes
}

// EffectiveTokenSource returns TokenSource or default "access_token".
func (c ControlPlaneCLIConfig) EffectiveTokenSource() string {
	if c.TokenSource == "" {
		return "access_token"
	}
	return c.TokenSource
}

// ControlPlaneRule maps required JWT claim patterns to `read` or `apply` access.
type ControlPlaneRule struct {
	Access AccessLevel         `json:"access"`
	Claims map[string][]string `json:"claims"`
}

// Matches reports whether claims satisfy every key in the rule.
func (r ControlPlaneRule) Matches(claims map[string]any) bool {
	if len(r.Claims) == 0 {
		return false
	}
	for key, patterns := range r.Claims {
		val, ok := config.ClaimAt(claims, key)
		if !ok || !config.ClaimValueMatches(key, val, patterns) {
			return false
		}
	}
	return true
}

// ParseControlPlaneAuth parses and validates a YAML or JSON `AUTH_CONFIG_FILE` document.
func ParseControlPlaneAuth(raw []byte) (*ControlPlaneAuthConfig, []config.FieldError, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, []config.FieldError{{Message: "auth config is empty"}}, nil
	}
	y, err := decodeSingleYAML(raw)
	if err != nil {
		return nil, nil, err
	}
	norm, jsonBytes, err := config.NormalizeJSON(y)
	if err != nil {
		return nil, nil, fmt.Errorf("normalize JSON: %w", err)
	}
	errs, err := config.ValidateControlPlaneAuthSchema(norm)
	if err != nil || len(errs) > 0 {
		return nil, errs, err
	}
	var cfg ControlPlaneAuthConfig
	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, []config.FieldError{{Message: err.Error()}}, nil
	}
	if sem := validateControlPlaneIssuers(cfg.Issuers); len(sem) > 0 {
		return nil, sem, nil
	}
	return &cfg, nil, nil
}

// LoadControlPlaneAuthFile reads, parses, and validates an `AUTH_CONFIG_FILE`.
func LoadControlPlaneAuthFile(path string) (*ControlPlaneAuthConfig, error) {
	raw, err := readBoundedFile(path, maxAuthConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("read auth config %s: %w", path, err)
	}
	cfg, errs, err := ParseControlPlaneAuth(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid auth config %s: %w", path, err)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid auth config %s: %s", path, config.JoinFieldErrors(errs))
	}
	return cfg, nil
}

func validateControlPlaneIssuers(issuers []ControlPlaneIssuer) []config.FieldError {
	seenName := make(map[string]bool, len(issuers))
	seenIssuer := make(map[string]bool, len(issuers))
	var errs []config.FieldError
	for i := range issuers {
		iss := &issuers[i]
		if seenName[iss.Name] {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].name", i),
				Message: fmt.Sprintf("duplicate issuer name %q", iss.Name),
			})
		}
		seenName[iss.Name] = true
		if err := validateStrictHTTPURL(iss.Issuer, false); err != nil {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].issuer", i),
				Message: err.Error(),
			})
		}
		if seenIssuer[iss.Issuer] {
			errs = append(errs, config.FieldError{
				Path:    fmt.Sprintf("issuers[%d].issuer", i),
				Message: fmt.Sprintf("duplicate issuer URL %q", iss.Issuer),
			})
		}
		seenIssuer[iss.Issuer] = true
		if iss.JWKSURI != "" {
			if err := validateStrictHTTPURL(iss.JWKSURI, true); err != nil {
				errs = append(errs, config.FieldError{
					Path:    fmt.Sprintf("issuers[%d].jwks_uri", i),
					Message: err.Error(),
				})
			}
		}
		iss.Audiences = validateAudiences(fmt.Sprintf("issuers[%d]", i), iss.Audiences, &errs)
		if iss.MaxTokenLifetime != "" {
			if _, ok := config.ParseDurationSecs(iss.MaxTokenLifetime); !ok {
				errs = append(errs, config.FieldError{
					Path:    fmt.Sprintf("issuers[%d].max_token_lifetime", i),
					Message: fmt.Sprintf("%q exceeds the maximum duration (36500d)", iss.MaxTokenLifetime),
				})
			}
		}
	}
	return errs
}

func decodeSingleYAML(raw []byte) (any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("parse YAML/JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != nil {
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse YAML/JSON: %w", err)
		}
	} else {
		return nil, errors.New("parse YAML/JSON: multi-document YAML is not supported")
	}
	return v, nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum size of %d bytes", maxBytes)
	}
	return data, nil
}
