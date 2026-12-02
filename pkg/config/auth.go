package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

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
func ParseIDPConfig(raw []byte) (*IDPConfig, []FieldError, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, []FieldError{{Message: "idp config is empty"}}, nil
	}
	var y any
	if err := yaml.Unmarshal(raw, &y); err != nil {
		return nil, nil, fmt.Errorf("parse YAML/JSON: %w", err)
	}
	norm, jsonBytes, err := NormalizeJSON(y)
	if err != nil {
		return nil, nil, fmt.Errorf("normalize JSON: %w", err)
	}
	errs, err := ValidateIDPAuthSchema(norm)
	if err != nil || len(errs) > 0 {
		return nil, errs, err
	}
	var cfg IDPConfig
	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, []FieldError{{Message: err.Error()}}, nil
	}
	if sem := validateIDPIssuers(cfg.Issuers); len(sem) > 0 {
		return nil, sem, nil
	}
	return &cfg, nil, nil
}

// LoadIDPConfigFile reads, parses, and validates an `IDP_CONFIG_FILE`.
func LoadIDPConfigFile(path string) (*IDPConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read idp config %s: %w", path, err)
	}
	cfg, errs, err := ParseIDPConfig(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid idp config %s: %w", path, err)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid idp config %s: %s", path, joinFieldErrors(errs))
	}
	return cfg, nil
}

func validateIDPIssuers(issuers []IDPIssuer) []FieldError {
	seenName := make(map[string]bool, len(issuers))
	seenIssuer := make(map[string]bool, len(issuers))
	var errs []FieldError
	for i, iss := range issuers {
		if seenName[iss.Name] {
			errs = append(errs, FieldError{
				Path:    fmt.Sprintf("issuers[%d].name", i),
				Message: fmt.Sprintf("duplicate issuer name %q", iss.Name),
			})
		}
		seenName[iss.Name] = true
		if seenIssuer[iss.Issuer] {
			errs = append(errs, FieldError{
				Path:    fmt.Sprintf("issuers[%d].issuer", i),
				Message: fmt.Sprintf("duplicate issuer URL %q", iss.Issuer),
			})
		}
		seenIssuer[iss.Issuer] = true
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
		val, ok := ClaimAt(claims, key)
		if !ok || !ClaimValueMatches(key, val, patterns) {
			return false
		}
	}
	return true
}

// ParseControlPlaneAuth parses and validates a YAML or JSON `AUTH_CONFIG_FILE` document.
func ParseControlPlaneAuth(raw []byte) (*ControlPlaneAuthConfig, []FieldError, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, []FieldError{{Message: "auth config is empty"}}, nil
	}
	var y any
	if err := yaml.Unmarshal(raw, &y); err != nil {
		return nil, nil, fmt.Errorf("parse YAML/JSON: %w", err)
	}
	norm, jsonBytes, err := NormalizeJSON(y)
	if err != nil {
		return nil, nil, fmt.Errorf("normalize JSON: %w", err)
	}
	errs, err := ValidateControlPlaneAuthSchema(norm)
	if err != nil || len(errs) > 0 {
		return nil, errs, err
	}
	var cfg ControlPlaneAuthConfig
	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, []FieldError{{Message: err.Error()}}, nil
	}
	if sem := validateControlPlaneIssuers(cfg.Issuers); len(sem) > 0 {
		return nil, sem, nil
	}
	return &cfg, nil, nil
}

// LoadControlPlaneAuthFile reads, parses, and validates an `AUTH_CONFIG_FILE`.
func LoadControlPlaneAuthFile(path string) (*ControlPlaneAuthConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read auth config %s: %w", path, err)
	}
	cfg, errs, err := ParseControlPlaneAuth(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid auth config %s: %w", path, err)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid auth config %s: %s", path, joinFieldErrors(errs))
	}
	return cfg, nil
}

func validateControlPlaneIssuers(issuers []ControlPlaneIssuer) []FieldError {
	seenName := make(map[string]bool, len(issuers))
	seenIssuer := make(map[string]bool, len(issuers))
	var errs []FieldError
	for i, iss := range issuers {
		if seenName[iss.Name] {
			errs = append(errs, FieldError{
				Path:    fmt.Sprintf("issuers[%d].name", i),
				Message: fmt.Sprintf("duplicate issuer name %q", iss.Name),
			})
		}
		seenName[iss.Name] = true
		if seenIssuer[iss.Issuer] {
			errs = append(errs, FieldError{
				Path:    fmt.Sprintf("issuers[%d].issuer", i),
				Message: fmt.Sprintf("duplicate issuer URL %q", iss.Issuer),
			})
		}
		seenIssuer[iss.Issuer] = true
		if iss.MaxTokenLifetime != "" {
			if _, ok := ParseDurationSecs(iss.MaxTokenLifetime); !ok {
				errs = append(errs, FieldError{
					Path:    fmt.Sprintf("issuers[%d].max_token_lifetime", i),
					Message: fmt.Sprintf("%q exceeds the maximum duration (36500d)", iss.MaxTokenLifetime),
				})
			}
		}
	}
	return errs
}

func joinFieldErrors(errs []FieldError) string {
	parts := make([]string, len(errs))
	for i, e := range errs {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}
