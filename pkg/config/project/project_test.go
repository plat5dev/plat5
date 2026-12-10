package project_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plat5dev/plat5/pkg/config/project"
)

func TestLoadManyOverlaysEmptyOverlayAndSourceAttribution(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("plat5.yml", `
tenancy:
  kinds:
    organization:
      path: /orgs/{organization}
      list_permission: organization:read
  roles:
    admin:
      bindable_at: [organization]
      permissions: ["*"]
  creator_role: admin
identity: true
services:
  - services/api.yml
`)
	mustWrite("services/api.yml", `
api:
  url: http://api:3000
  scopes:
    organization:
      upstream_prefix: /orgs/{organization.id}
      routes:
        - path: /items
          methods:
            GET: { permissions: organization:read }
`)
	mustWrite("plat5.empty.yml", "# comment-only overlay\n")
	mustWrite("plat5.prod.yml", `
services:
  api:
    url: https://api.prod.internal
`)

	lc, err := project.LoadMany(
		filepath.Join(dir, "plat5.yml"),
		filepath.Join(dir, "plat5.empty.yml"),
		filepath.Join(dir, "plat5.prod.yml"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, msgs, err := lc.Validate(); err != nil || len(msgs) > 0 {
		t.Fatalf("expected valid overlaid config, got msgs=%v err=%v", msgs, err)
	}
	if got := lc.FileOf("services.api.url"); got != "plat5.prod.yml" {
		t.Fatalf("expected overlay attribution plat5.prod.yml, got %q", got)
	}
	if got := lc.FileOf("services.api.scopes.organization.routes[0].path"); got != "services/api.yml" {
		t.Fatalf("expected service file attribution services/api.yml, got %q", got)
	}
}

func TestServiceFileContainmentAndMultiDocRejection(t *testing.T) {
	parent := t.TempDir()
	projDir := filepath.Join(parent, "proj")
	if err := os.MkdirAll(filepath.Join(projDir, "services"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "secret.yml")
	if err := os.WriteFile(outside, []byte("evil:\n  url: http://evil:3000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Relative .. escape rejected.
	if err := os.WriteFile(filepath.Join(projDir, "plat5.yml"), []byte("kinds:\n  org: {path: \"/orgs/{org}\", list_permission: \"org:read\"}\nservices:\n  - ../secret.yml\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := project.Load(filepath.Join(projDir, "plat5.yml")); err == nil || !strings.Contains(err.Error(), "stay inside") {
		t.Fatalf("expected path traversal refusal, got %v", err)
	}

	// Absolute path rejected.
	if err := os.WriteFile(filepath.Join(projDir, "plat5.yml"), []byte("kinds:\n  org: {path: \"/orgs/{org}\", list_permission: \"org:read\"}\nservices:\n  - "+outside+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := project.Load(filepath.Join(projDir, "plat5.yml")); err == nil || !strings.Contains(err.Error(), "relative") {
		t.Fatalf("expected absolute path refusal, got %v", err)
	}

	// Symlink escape rejected.
	link := filepath.Join(projDir, "services", "link.yml")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "plat5.yml"), []byte("kinds:\n  org: {path: \"/orgs/{org}\", list_permission: \"org:read\"}\nservices:\n  - services/link.yml\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := project.Load(filepath.Join(projDir, "plat5.yml")); err == nil || !strings.Contains(err.Error(), "symlink escapes") {
		t.Fatalf("expected symlink escape refusal, got %v", err)
	}

	// Multi-document YAML rejected.
	if err := os.WriteFile(filepath.Join(projDir, "plat5.yml"), []byte("kinds:\n  org: {path: \"/orgs/{org}\", list_permission: \"org:read\"}\n---\nextra: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := project.Load(filepath.Join(projDir, "plat5.yml")); err == nil || !strings.Contains(err.Error(), "multi-document") {
		t.Fatalf("expected multi-document refusal, got %v", err)
	}
}

func TestWriteProjectValidationAndNumberFormatting(t *testing.T) {
	dir := t.TempDir()
	// Malicious service name rejected before any files written.
	_, err := project.WriteProject(dir, map[string]any{
		"kinds":    map[string]any{},
		"services": map[string]any{"../pwned": map[string]any{"url": "http://a:1"}},
	})
	if err == nil || !strings.Contains(err.Error(), "invalid service name") {
		t.Fatalf("expected invalid service name refusal, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "plat5.yml")); !os.IsNotExist(statErr) {
		t.Fatal("WriteProject must not write plat5.yml when a service name is invalid")
	}

	// json.Number and whole-number float64 encode as plain YAML integers (no quotes or scientific notation).
	written, err := project.WriteProject(dir, map[string]any{
		"defaults": map[string]any{
			"max_body_bytes": json.Number("10485760"),
		},
		"rate_limits": map[string]any{
			"std": map[string]any{
				"requests": float64(1000000),
				"window":   "60s",
			},
		},
		"services": map[string]any{
			"api": map[string]any{"url": "http://api:3000"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 2 {
		t.Fatalf("expected 2 written files, got %v", written)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "plat5.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "max_body_bytes: 10485760") {
		t.Fatalf("expected integer max_body_bytes, got:\n%s", text)
	}
	if !strings.Contains(text, "requests: 1000000") {
		t.Fatalf("expected integer requests (not 1e+06), got:\n%s", text)
	}
}
