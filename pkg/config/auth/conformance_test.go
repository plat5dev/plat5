package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type idpConformanceFixture struct {
	ValidCases []struct {
		Name     string          `json:"name"`
		Input    json.RawMessage `json:"input"`
		Expected []struct {
			Name                        string            `json:"name"`
			Issuer                      string            `json:"issuer"`
			JWKSURI                     *string           `json:"jwks_uri"`
			Audiences                   []string          `json:"audiences"`
			EffectiveSubjectClaim       string            `json:"effective_subject_claim"`
			EffectiveEmailClaim         string            `json:"effective_email_claim"`
			EffectiveEmailVerifiedClaim string            `json:"effective_email_verified_claim"`
			EffectiveNameClaims         []string          `json:"effective_name_claims"`
			TrustEmailClaim             bool              `json:"trust_email_claim"`
			AllowedTyp                  []string          `json:"allowed_typ"`
			PolicyClaims                map[string]string `json:"policy_claims"`
		} `json:"expected"`
	} `json:"valid_cases"`
	InvalidCases []struct {
		Name   string          `json:"name"`
		Reason string          `json:"reason"`
		Input  json.RawMessage `json:"input"`
	} `json:"invalid_cases"`
}

func TestConformanceIDPConfig(t *testing.T) {
	path := filepath.Join("..", "..", "..", "testdata", "conformance", "idp_config.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var fx idpConformanceFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	t.Run("valid_cases", func(t *testing.T) {
		for _, tc := range fx.ValidCases {
			t.Run(tc.Name, func(t *testing.T) {
				cfg, fieldErrs, err := ParseIDPConfig(tc.Input)
				if err != nil || len(fieldErrs) > 0 {
					t.Fatalf("ParseIDPConfig failed: err=%v fieldErrs=%v", err, fieldErrs)
				}
				if len(cfg.Issuers) != len(tc.Expected) {
					t.Fatalf("got %d issuers, want %d", len(cfg.Issuers), len(tc.Expected))
				}
				for i, want := range tc.Expected {
					got := cfg.Issuers[i]
					if got.Name != want.Name {
						t.Errorf("issuer[%d].Name = %q, want %q", i, got.Name, want.Name)
					}
					if got.Issuer != want.Issuer {
						t.Errorf("issuer[%d].Issuer = %q, want %q", i, got.Issuer, want.Issuer)
					}
					wantJWKS := ""
					if want.JWKSURI != nil {
						wantJWKS = *want.JWKSURI
					}
					if got.JWKSURI != wantJWKS {
						t.Errorf("issuer[%d].JWKSURI = %q, want %q", i, got.JWKSURI, wantJWKS)
					}
					if !reflect.DeepEqual(got.Audiences, want.Audiences) {
						t.Errorf("issuer[%d].Audiences = %#v, want %#v", i, got.Audiences, want.Audiences)
					}
					if got.EffectiveSubjectClaim() != want.EffectiveSubjectClaim {
						t.Errorf("issuer[%d].EffectiveSubjectClaim() = %q, want %q", i, got.EffectiveSubjectClaim(), want.EffectiveSubjectClaim)
					}
					if got.EffectiveEmailClaim() != want.EffectiveEmailClaim {
						t.Errorf("issuer[%d].EffectiveEmailClaim() = %q, want %q", i, got.EffectiveEmailClaim(), want.EffectiveEmailClaim)
					}
					if got.EffectiveEmailVerifiedClaim() != want.EffectiveEmailVerifiedClaim {
						t.Errorf("issuer[%d].EffectiveEmailVerifiedClaim() = %q, want %q", i, got.EffectiveEmailVerifiedClaim(), want.EffectiveEmailVerifiedClaim)
					}
					if !reflect.DeepEqual(got.EffectiveNameClaims(), want.EffectiveNameClaims) {
						t.Errorf("issuer[%d].EffectiveNameClaims() = %#v, want %#v", i, got.EffectiveNameClaims(), want.EffectiveNameClaims)
					}
					if got.TrustEmailClaim != want.TrustEmailClaim {
						t.Errorf("issuer[%d].TrustEmailClaim = %v, want %v", i, got.TrustEmailClaim, want.TrustEmailClaim)
					}
					if !reflect.DeepEqual(got.AllowedTyp, want.AllowedTyp) {
						t.Errorf("issuer[%d].AllowedTyp = %#v, want %#v", i, got.AllowedTyp, want.AllowedTyp)
					}
					gotPC := got.PolicyClaims
					if gotPC == nil {
						gotPC = map[string]string{}
					}
					wantPC := want.PolicyClaims
					if wantPC == nil {
						wantPC = map[string]string{}
					}
					if !reflect.DeepEqual(gotPC, wantPC) {
						t.Errorf("issuer[%d].PolicyClaims = %#v, want %#v", i, gotPC, wantPC)
					}
				}
			})
		}
	})

	t.Run("invalid_cases", func(t *testing.T) {
		for _, tc := range fx.InvalidCases {
			t.Run(tc.Name, func(t *testing.T) {
				cfg, fieldErrs, err := ParseIDPConfig(tc.Input)
				if err == nil && len(fieldErrs) == 0 {
					t.Fatalf("expected ParseIDPConfig to reject (%s), got valid config: %+v", tc.Reason, cfg)
				}
			})
		}
	})
}
