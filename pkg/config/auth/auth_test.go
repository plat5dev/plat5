package auth_test

import (
	"strings"
	"testing"

	cfgauth "github.com/plat5dev/plat5/pkg/config/auth"
)

func TestMultiIssuerIDPAndControlPlaneAuth(t *testing.T) {
	idpYAML := `
issuers:
  - name: auth0
    issuer: https://acme.us.auth0.com/
    audiences: [https://api.acme.example]
    email_claim: https://acme.example/email
    trust_email_claim: true
    allowed_typ: ["at+jwt", "JWT"]
    policy_claims:
      roles: https://acme.example/roles
  - name: legacy
    issuer: https://legacy.acme.example
    audiences: [plat5]
    email_claim: ""
`
	idpCfg, errs, err := cfgauth.ParseIDPConfig([]byte(idpYAML))
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid IDP config, got errs=%v err=%v", errs, err)
	}
	if idpCfg.Issuers[0].ResolvePolicyClaimKey("roles") != "https://acme.example/roles" || idpCfg.Issuers[0].ResolvePolicyClaimKey("amr") != "amr" {
		t.Fatalf("unexpected policy claim resolution: %+v", idpCfg.Issuers[0])
	}
	if idpCfg.Issuers[1].EffectiveEmailClaim() != "" {
		t.Fatalf("explicit empty email_claim must stay empty, got %q", idpCfg.Issuers[1].EffectiveEmailClaim())
	}
	if len(idpCfg.Issuers[0].AllowedTyp) != 2 {
		t.Fatalf("expected allowed_typ parsed, got %v", idpCfg.Issuers[0].AllowedTyp)
	}

	// Case-insensitive duplicate allowed_typ rejected.
	dupTyp := `
issuers:
  - name: auth0
    issuer: https://acme.us.auth0.com/
    audiences: [api]
    allowed_typ: ["at+jwt", "AT+JWT"]
`
	if _, errs, err := cfgauth.ParseIDPConfig([]byte(dupTyp)); err != nil || len(errs) == 0 {
		t.Fatalf("expected duplicate allowed_typ error, got errs=%v err=%v", errs, err)
	}

	// Multi-document YAML rejected.
	multiDoc := "issuers:\n  - name: a\n    issuer: https://a.example\n    audiences: [x]\n---\nissuers: []\n"
	if _, _, err := cfgauth.ParseIDPConfig([]byte(multiDoc)); err == nil || !strings.Contains(err.Error(), "multi-document") {
		t.Fatalf("expected multi-document error, got %v", err)
	}

	// Wildcard audience rejected.
	badIDP := `
issuers:
  - name: bad
    issuer: https://idp.example
    audiences: ["*"]
`
	if _, errs, err := cfgauth.ParseIDPConfig([]byte(badIDP)); err != nil || len(errs) == 0 {
		t.Fatalf("expected wildcard audience refusal, got errs=%v err=%v", errs, err)
	}

	claims := map[string]any{
		"https://app.example/roles": []any{"platform-admin"},
	}
	cpAuthYAML := `
issuers:
  - name: auth0
    issuer: https://acme.us.auth0.com/
    audiences: [plat5-control-plane]
    rules:
      - access: apply
        claims:
          https://app.example/roles: ["platform-*"]
`
	cpCfg, errs, err := cfgauth.ParseControlPlaneAuth([]byte(cpAuthYAML))
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid control-plane auth config with URI claim key, got errs=%v err=%v", errs, err)
	}
	if !cpCfg.Issuers[0].Rules[0].Matches(claims) {
		t.Fatal("expected control-plane auth rule to match Auth0 URI claim")
	}
}

func TestIDPConfigValidationParityEdgeCases(t *testing.T) {
	// Valid normalization: omitted email_claim -> default "email", "" -> disabled,
	// allowed_typ strips single "application/" and lowercases, audiences trimmed,
	// jwks_uri query string allowed, IPv6 URL allowed.
	validYAML := `
issuers:
  - name: okta
    issuer: https://okta.example.com/oauth2/default
    jwks_uri: https://okta.example.com/oauth2/default/v1/keys?v=1
    audiences: ["  api  ", "console"]
    allowed_typ: ["  application/AT+JWT  ", "JWT"]
  - name: local
    issuer: http://[::1]:5556/dex
    audiences: [plat5]
    email_claim: ""
`
	cfg, errs, err := cfgauth.ParseIDPConfig([]byte(validYAML))
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid config, got errs=%v err=%v", errs, err)
	}
	if cfg.Issuers[0].EffectiveEmailClaim() != "email" {
		t.Fatalf("omitted email_claim = %q, want email", cfg.Issuers[0].EffectiveEmailClaim())
	}
	if cfg.Issuers[1].EffectiveEmailClaim() != "" {
		t.Fatalf("empty email_claim = %q, want empty", cfg.Issuers[1].EffectiveEmailClaim())
	}
	if got := strings.Join(cfg.Issuers[0].Audiences, "|"); got != "api|console" {
		t.Fatalf("trimmed audiences = %q, want api|console", got)
	}
	if got := strings.Join(cfg.Issuers[0].AllowedTyp, "|"); got != "at+jwt|jwt" {
		t.Fatalf("normalized allowed_typ = %q, want at+jwt|jwt", got)
	}

	rejectCases := map[string]string{
		"email_claim_null_yaml": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    email_claim: null
`,
		"email_claim_null_json": `{"issuers":[{"name":"a","issuer":"https://idp.example.com","audiences":["api"],"email_claim":null}]}`,
		"jwks_uri_null": `
issuers:
  - name: a
    issuer: https://idp.example.com
    jwks_uri: null
    audiences: [api]
`,
		"allowed_typ_null": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    allowed_typ: null
`,
		"policy_claims_null": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    policy_claims: null
`,
		"allowed_typ_application_dup": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    allowed_typ: [at+jwt, application/AT+JWT]
`,
		"allowed_typ_empty_after_prefix": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    allowed_typ: ["application/"]
`,
		"allowed_typ_space": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    allowed_typ: ["bad typ"]
`,
		"allowed_typ_non_ascii": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    allowed_typ: ["at+jẅt"]
`,
		"allowed_typ_empty_list": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    allowed_typ: []
`,
		"issuer_empty_host_https": `
issuers:
  - name: a
    issuer: "https://"
    audiences: [api]
`,
		"issuer_empty_host_with_jwks": `
issuers:
  - name: a
    issuer: "https://"
    jwks_uri: https://idp.example.com/jwks
    audiences: [api]
`,
		"issuer_triple_slash": `
issuers:
  - name: a
    issuer: "http:///"
    audiences: [api]
`,
		"issuer_missing_host_port_only": `
issuers:
  - name: a
    issuer: "http://:8080"
    audiences: [api]
`,
		"issuer_empty_port": `
issuers:
  - name: a
    issuer: "https://idp.example.com:"
    audiences: [api]
`,
		"issuer_port_zero": `
issuers:
  - name: a
    issuer: "https://idp.example.com:0"
    audiences: [api]
`,
		"issuer_userinfo": `
issuers:
  - name: a
    issuer: "https://user:pass@idp.example.com"
    audiences: [api]
`,
		"issuer_empty_userinfo": `
issuers:
  - name: a
    issuer: "https://@idp.example.com"
    audiences: [api]
`,
		"issuer_fragment": `
issuers:
  - name: a
    issuer: "https://idp.example.com#frag"
    audiences: [api]
`,
		"issuer_trailing_fragment": `
issuers:
  - name: a
    issuer: "https://idp.example.com#"
    audiences: [api]
`,
		"issuer_query": `
issuers:
  - name: a
    issuer: "https://idp.example.com?a=1"
    audiences: [api]
`,
		"issuer_trailing_query": `
issuers:
  - name: a
    issuer: "https://idp.example.com?"
    audiences: [api]
`,
		"jwks_empty_host": `
issuers:
  - name: a
    issuer: https://idp.example.com
    jwks_uri: "https://"
    audiences: [api]
`,
		"jwks_triple_slash": `
issuers:
  - name: a
    issuer: https://idp.example.com
    jwks_uri: "http:///"
    audiences: [api]
`,
		"jwks_userinfo": `
issuers:
  - name: a
    issuer: https://idp.example.com
    jwks_uri: "https://user:pass@idp.example.com/jwks"
    audiences: [api]
`,
		"jwks_fragment": `
issuers:
  - name: a
    issuer: https://idp.example.com
    jwks_uri: "https://idp.example.com/jwks#frag"
    audiences: [api]
`,
		"audience_whitespace_only": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: ["   "]
`,
		"audience_trimmed_wildcard": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [" * "]
`,
		"audience_duplicate_after_trim": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: ["api", " api "]
`,
		"subject_claim_space": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    subject_claim: "bad claim"
`,
		"email_verified_claim_space": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    email_verified_claim: "bad claim"
`,
		"policy_claims_invalid_value": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [api]
    policy_claims:
      roles: "bad claim"
`,
	}

	for name, raw := range rejectCases {
		t.Run(name, func(t *testing.T) {
			if _, errs, err := cfgauth.ParseIDPConfig([]byte(raw)); err == nil && len(errs) == 0 {
				t.Fatalf("%s: expected rejection, got valid config", name)
			}
		})
	}
}

func TestControlPlaneAuthStrictURLAndAudienceValidation(t *testing.T) {
	// Valid config trims audiences and allows query string in jwks_uri and IPv6 issuer.
	validYAML := `
issuers:
  - name: okta
    issuer: https://okta.example.com/oauth2/default
    jwks_uri: https://okta.example.com/oauth2/default/v1/keys?v=1
    audiences: ["  plat5-cp  ", "admin"]
    rules:
      - access: apply
        claims:
          role: ["admin"]
  - name: local
    issuer: http://[::1]:5556/dex
    audiences: [cp]
    rules:
      - access: read
        claims:
          role: ["reader"]
`
	cfg, errs, err := cfgauth.ParseControlPlaneAuth([]byte(validYAML))
	if err != nil || len(errs) > 0 {
		t.Fatalf("expected valid control-plane auth config, got errs=%v err=%v", errs, err)
	}
	if got := strings.Join(cfg.Issuers[0].Audiences, "|"); got != "plat5-cp|admin" {
		t.Fatalf("trimmed audiences = %q, want plat5-cp|admin", got)
	}

	rejectCases := map[string]string{
		"issuer_empty_host": `
issuers:
  - name: a
    issuer: "https://"
    audiences: [cp]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"issuer_userinfo": `
issuers:
  - name: a
    issuer: "https://user:pass@idp.example.com"
    audiences: [cp]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"issuer_query": `
issuers:
  - name: a
    issuer: "https://idp.example.com?a=1"
    audiences: [cp]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"issuer_fragment": `
issuers:
  - name: a
    issuer: "https://idp.example.com#frag"
    audiences: [cp]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"jwks_empty_host": `
issuers:
  - name: a
    issuer: https://idp.example.com
    jwks_uri: "https://"
    audiences: [cp]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"jwks_userinfo": `
issuers:
  - name: a
    issuer: https://idp.example.com
    jwks_uri: "https://user:pass@idp.example.com/jwks"
    audiences: [cp]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"jwks_fragment": `
issuers:
  - name: a
    issuer: https://idp.example.com
    jwks_uri: "https://idp.example.com/jwks#frag"
    audiences: [cp]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"audience_whitespace_only": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: ["   "]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"audience_wildcard": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: ["*"]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"audience_trimmed_wildcard": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: [" * "]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
		"audience_duplicate_after_trim": `
issuers:
  - name: a
    issuer: https://idp.example.com
    audiences: ["cp", " cp "]
    rules:
      - access: read
        claims: { role: ["r"] }
`,
	}

	for name, raw := range rejectCases {
		t.Run(name, func(t *testing.T) {
			if _, errs, err := cfgauth.ParseControlPlaneAuth([]byte(raw)); err == nil && len(errs) == 0 {
				t.Fatalf("%s: expected rejection, got valid control-plane auth config", name)
			}
		})
	}
}
