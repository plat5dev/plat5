package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func testPubKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(pub)
}

func TestLoadRequiresDatabaseURL(t *testing.T) {
	for _, cmd := range []string{"serve", "migrate", "prune"} {
		if _, err := LoadFrom(cmd, envMap(map[string]string{"WRITER_ROLE": "audit_writer"})); err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
			t.Fatalf("%s: want DATABASE_URL error when empty, got %v", cmd, err)
		}
		if _, err := LoadFrom(cmd, envMap(map[string]string{"DATABASE_URL": "   ", "WRITER_ROLE": "audit_writer"})); err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
			t.Fatalf("%s: want DATABASE_URL error when whitespace, got %v", cmd, err)
		}
	}
}

func TestLoadServeDefaultsAndOverrides(t *testing.T) {
	cfg, err := LoadFrom("serve", envMap(map[string]string{
		"DATABASE_URL": "postgres://audit_writer:pw@localhost:5432/plat5?sslmode=disable",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != defaultPort || cfg.InternalPort != defaultInternalPort || cfg.PendingTimeout != defaultPendingTimeout {
		t.Fatalf("defaults: %+v", cfg)
	}

	gwKey := testPubKey(t)
	opKey := testPubKey(t)
	cfg, err = LoadFrom("serve", envMap(map[string]string{
		"DATABASE_URL":                 "postgres://audit_writer:pw@localhost:5432/plat5?sslmode=disable",
		"PORT":                         "4002",
		"INTERNAL_PORT":                "4003",
		"AUDIT_PENDING_TIMEOUT":        "5m",
		"UPSTREAM_SIGNING_PUBLIC_KEYS": "gw1=" + gwKey,
		"OPERATOR_SIGNING_PUBLIC_KEYS": "op1=" + opKey,
		"UPSTREAM_SIGNING_AUTHORITIES": "Audit:3002, audit.internal:3002",
		"REQUIRE_UPSTREAM_SIGNATURE":   "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != "4002" || cfg.InternalPort != "4003" || cfg.PendingTimeout != 5*time.Minute ||
		!cfg.RequireUpstreamSignature || len(cfg.GatewaySigningKeys) != 1 || len(cfg.OperatorSigningKeys) != 1 ||
		len(cfg.UpstreamSigningAuthorities) != 2 || cfg.UpstreamSigningAuthorities[0] != "audit:3002" {
		t.Fatalf("overrides: %+v", cfg)
	}

	if _, err := LoadFrom("serve", envMap(map[string]string{
		"DATABASE_URL":                 "postgres://audit_writer:pw@localhost:5432/plat5?sslmode=disable",
		"UPSTREAM_SIGNING_AUTHORITIES": "http://audit:3002",
	})); err == nil || !strings.Contains(err.Error(), "UPSTREAM_SIGNING_AUTHORITIES") {
		t.Fatalf("bad authorities: %v", err)
	}

	if _, err := LoadFrom("serve", envMap(map[string]string{
		"DATABASE_URL":  "postgres://audit_writer:pw@localhost:5432/plat5?sslmode=disable",
		"INTERNAL_PORT": "not-a-port",
	})); err == nil || !strings.Contains(err.Error(), "INTERNAL_PORT") {
		t.Fatalf("bad internal port: %v", err)
	}

	if _, err := LoadFrom("serve", envMap(map[string]string{
		"DATABASE_URL":  "postgres://audit_writer:pw@localhost:5432/plat5?sslmode=disable",
		"PORT":          "3002",
		"INTERNAL_PORT": "3002",
	})); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("same port: %v", err)
	}

	if _, err := LoadFrom("serve", envMap(map[string]string{
		"DATABASE_URL":          "postgres://audit_writer:pw@localhost:5432/plat5?sslmode=disable",
		"AUDIT_PENDING_TIMEOUT": "100ms",
	})); err == nil || !strings.Contains(err.Error(), "AUDIT_PENDING_TIMEOUT") {
		t.Fatalf("too-short pending timeout: %v", err)
	}

	if _, err := LoadFrom("serve", envMap(map[string]string{
		"DATABASE_URL":               "postgres://audit_writer:pw@localhost:5432/plat5?sslmode=disable",
		"REQUIRE_UPSTREAM_SIGNATURE": "true",
	})); err == nil || !strings.Contains(err.Error(), "REQUIRE_UPSTREAM_SIGNATURE") {
		t.Fatalf("require signature without keys: %v", err)
	}
}

func TestLoadMigratePruneHealthcheckAndUsage(t *testing.T) {
	if _, err := LoadFrom("migrate", envMap(map[string]string{
		"DATABASE_URL": "postgres://audit_owner:pw@localhost:5432/plat5?sslmode=disable",
	})); err == nil || !strings.Contains(err.Error(), "WRITER_ROLE") {
		t.Fatalf("migrate without WRITER_ROLE: %v", err)
	}
	cfg, err := LoadFrom("migrate", envMap(map[string]string{
		"DATABASE_URL": "postgres://audit_owner:pw@localhost:5432/plat5?sslmode=disable",
		"WRITER_ROLE":  "audit_writer",
	}))
	if err != nil || cfg.WriterRole != "audit_writer" {
		t.Fatalf("migrate: %+v %v", cfg, err)
	}
	if _, err := LoadFrom("prune", envMap(map[string]string{
		"DATABASE_URL": "postgres://audit_owner:pw@localhost:5432/plat5?sslmode=disable",
	})); err != nil {
		t.Fatalf("prune: %v", err)
	}
	cfg, err = LoadFrom("healthcheck", envMap(map[string]string{"INTERNAL_PORT": "4100"}))
	if err != nil || cfg.InternalPort != "4100" {
		t.Fatalf("healthcheck: %+v %v", cfg, err)
	}
	for _, bad := range []string{"", "unknown"} {
		if _, err := LoadFrom(bad, envMap(map[string]string{"DATABASE_URL": "postgres://x"})); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Fatalf("cmd %q: want usage error, got %v", bad, err)
		}
	}
}
