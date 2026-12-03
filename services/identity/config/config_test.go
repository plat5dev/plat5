package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseSecretBrand(t *testing.T) {
	ok := []string{"plat5", "acme", "a", "a1", "happ", "sk"}
	for _, in := range ok {
		got, err := parseSecretBrand(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got != in {
			t.Fatalf("%q: got %q", in, got)
		}
	}
	got, err := parseSecretBrand("  acme  ")
	if err != nil || got != "acme" {
		t.Fatalf("trim: %q %v", got, err)
	}

	bad := []string{"", "   ", "Plat5", "acme-app", "1acme", "-x"}
	for _, in := range bad {
		if _, err := parseSecretBrand(in); err == nil {
			t.Fatalf("%q: expected error", in)
		}
	}

	long := make([]byte, maxSecretBrandLen+1)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := parseSecretBrand(string(long)); err == nil {
		t.Fatal("expected length error")
	}

	max := make([]byte, maxSecretBrandLen)
	for i := range max {
		max[i] = 'a'
	}
	if _, err := parseSecretBrand(string(max)); err != nil {
		t.Fatalf("max length: %v", err)
	}
}

func TestParseControlPlaneURL(t *testing.T) {
	u, err := parseControlPlaneURL(" http://control-plane:5003/ ")
	if err != nil || u != "http://control-plane:5003" {
		t.Fatalf("%q %v", u, err)
	}
	if _, err := parseControlPlaneURL(" "); err == nil {
		t.Fatal("a missing CONTROL_PLANE_URL must fail boot")
	}
}

func TestParseDatabaseURL(t *testing.T) {
	u, err := parseDatabaseURL(" postgres://plat5:plat5@localhost:5432/plat5 ")
	if err != nil || u != "postgres://plat5:plat5@localhost:5432/plat5" {
		t.Fatalf("%q %v", u, err)
	}
	if _, err := parseDatabaseURL(" "); err == nil {
		t.Fatal("a missing DATABASE_URL must fail boot")
	}
}

func TestLoadRequiresDatabaseURL(t *testing.T) {
	t.Setenv("CONTROL_PLANE_URL", "http://control-plane:5003")
	t.Setenv("DATABASE_URL", "")
	_, err := Load("serve")
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("want DATABASE_URL error, got %v", err)
	}
}

func TestLoadMigrateDoesNotRequireControlPlaneURL(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://identity_owner:pw@localhost:5432/plat5?sslmode=disable")
	t.Setenv("CONTROL_PLANE_URL", "")
	cfg, err := Load("migrate")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AppRole != "identity_app" {
		t.Fatalf("default APP_ROLE: got %q", cfg.AppRole)
	}
}

func TestLoadIgnoresSMTP(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://plat5:plat5@localhost:5432/plat5?sslmode=disable")
	t.Setenv("CONTROL_PLANE_URL", "http://control-plane:5003")
	t.Setenv("SMTP_HOST", "mail.example.com")
	t.Setenv("SMTP_USER", "u")
	t.Setenv("SMTP_PASS", "p")
	t.Setenv("SMTP_FROM", "noreply@example.com")
	cfg, err := Load("serve")
	if err != nil {
		t.Fatal(err)
	}
	typ := reflect.TypeOf(cfg)
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if strings.Contains(strings.ToLower(name), "smtp") {
			t.Fatalf("identity config must not have SMTP fields: %s", name)
		}
	}
}

func TestParseAuthorizerEnv(t *testing.T) {
	// Unset / blank returns nil.
	if got, err := parseAuthorizerEnv("", false, "", false, "", false); err != nil || got != nil {
		t.Fatalf("unset: got=%+v err=%v", got, err)
	}
	if got, err := parseAuthorizerEnv("   ", true, "  ", true, "  ", true); err != nil || got != nil {
		t.Fatalf("blank: got=%+v err=%v", got, err)
	}

	// Valid URL, token, timeout.
	got, err := parseAuthorizerEnv("  https://pdp.example.com:8443/authzen/  ", true, "  tok-123  ", true, "5s", true)
	if err != nil || got == nil {
		t.Fatalf("valid: got=%+v err=%v", got, err)
	}
	if got.URL != "https://pdp.example.com:8443/authzen" || got.Token != "tok-123" || got.Timeout != 5*time.Second {
		t.Fatalf("unexpected valid authorizer: %+v", got)
	}

	// Defaults when token and timeout are unset.
	got, err = parseAuthorizerEnv("http://topaz:8383/", true, "", false, "", false)
	if err != nil || got == nil {
		t.Fatalf("defaults: got=%+v err=%v", got, err)
	}
	if got.URL != "http://topaz:8383" || got.Token != "" || got.Timeout != defaultAuthorizerTimeout {
		t.Fatalf("unexpected defaults: %+v", got)
	}

	// IPv6 host with valid port.
	got, err = parseAuthorizerEnv("http://[::1]:8383", true, "", false, "", false)
	if err != nil || got == nil || got.URL != "http://[::1]:8383" {
		t.Fatalf("ipv6: got=%+v err=%v", got, err)
	}

	// Token without URL is rejected.
	if _, err := parseAuthorizerEnv("", false, "tok", true, "", false); err == nil || !strings.Contains(err.Error(), "AUTHORIZER_TOKEN") {
		t.Fatalf("expected AUTHORIZER_TOKEN error, got %v", err)
	}

	// Invalid timeout is rejected even when AUTHORIZER_URL is unset.
	for _, badTimeout := range []string{"0s", "-1s", "bogus"} {
		if _, err := parseAuthorizerEnv("", false, "", false, badTimeout, true); err == nil || !strings.Contains(err.Error(), "AUTHORIZER_TIMEOUT") {
			t.Fatalf("timeout %q: expected AUTHORIZER_TIMEOUT error, got %v", badTimeout, err)
		}
	}

	// Malformed URLs are rejected.
	for _, badURL := range []string{
		"ftp://topaz:8383",
		"topaz:8383",
		"http://",
		"http:///path",
		"http:opaque",
		"http://topaz:",
		"http://topaz:0",
		"http://topaz:65536",
		"http://topaz:notaport",
		"http://user:pass@topaz:8383",
		"http://user@topaz:8383",
		"http://@topaz:8383",
		"http://topaz:8383?a=1",
		"http://topaz:8383?",
		"http://topaz:8383#frag",
		"http://topaz:8383#",
		"http://topaz:8383/with space",
		"http://topaz:8383/\r\nfoo",
		"http://topaz:8383\n",
		"http://topaz:8383/\x00",
		"http://topaz:8383/\x7f",
	} {
		if _, err := parseAuthorizerEnv(badURL, true, "", false, "", false); err == nil {
			t.Errorf("expected AUTHORIZER_URL error for %q", badURL)
		}
	}

	// Control characters and non-ASCII bytes in AUTHORIZER_TOKEN are rejected.
	for _, badTok := range []string{
		"tok\r\nX-Injected: 1",
		"tok\n",
		"tok\r",
		"tok\tval",
		"tok\x00",
		"tok\x1f",
		"tok\x7f",
		"tok-non-ascii-\u00e9",
		"tok-\u00a0",
	} {
		if _, err := parseAuthorizerEnv("http://topaz:8383", true, badTok, true, "", false); err == nil {
			t.Errorf("expected AUTHORIZER_TOKEN error for %q", badTok)
		}
	}
}

func TestLoadFromHardeningChecks(t *testing.T) {
	lookup := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	// healthcheck only needs INTERNAL_PORT.
	cfg, err := LoadFrom("healthcheck", lookup(map[string]string{"INTERNAL_PORT": "4001"}))
	if err != nil || cfg.InternalPort != "4001" {
		t.Fatalf("healthcheck: cfg=%+v err=%v", cfg, err)
	}

	// PORT == INTERNAL_PORT must fail boot.
	_, err = LoadFrom("serve", lookup(map[string]string{
		"DATABASE_URL":      "postgres://u:p@localhost:5432/db",
		"CONTROL_PLANE_URL": "http://cp:3004",
		"PORT":              "3000",
		"INTERNAL_PORT":     "3000",
	}))
	if err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("same port: got %v, want must differ error", err)
	}

	// REQUIRE_UPSTREAM_SIGNATURE=true without keys fails boot.
	_, err = LoadFrom("serve", lookup(map[string]string{
		"DATABASE_URL":               "postgres://u:p@localhost:5432/db",
		"CONTROL_PLANE_URL":          "http://cp:3004",
		"REQUIRE_UPSTREAM_SIGNATURE": "true",
	}))
	if err == nil || !strings.Contains(err.Error(), "REQUIRE_UPSTREAM_SIGNATURE") {
		t.Fatalf("require sig without keys: got %v", err)
	}
}
