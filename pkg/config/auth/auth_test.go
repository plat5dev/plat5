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
