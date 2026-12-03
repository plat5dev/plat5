package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/plat5dev/plat5/pkg/config"
	"github.com/plat5dev/plat5/pkg/config/project"
)

func TestCatalogFixtures(t *testing.T) {
	dir := filepath.Join("fixtures", "catalog")
	lc, err := project.Load(filepath.Join(dir, "plat5.yml"))
	if err != nil {
		t.Fatalf("load catalog plat5.yml: %v", err)
	}
	checked, msgs, err := lc.Validate()
	if err != nil || len(msgs) > 0 {
		t.Fatalf("catalog config invalid: msgs=%v err=%v", msgs, err)
	}
	served, err := config.ServedOf(checked)
	if err != nil {
		t.Fatalf("build served bodies: %v", err)
	}

	cases := []struct {
		file string
		body map[string]any
	}{
		{"gateway-feed.json", config.FeedBody(1, served.Gateway)},
		{"identity-feed.json", config.FeedBody(1, served.Identity)},
		{"services-feed.json", config.FeedBody(1, served.Services)},
	}
	update := os.Getenv("UPDATE_FIXTURES") == "1"
	for _, tc := range cases {
		p := filepath.Join(dir, tc.file)
		gotBytes, err := json.MarshalIndent(tc.body, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		gotBytes = append(gotBytes, '\n')
		if update {
			if err := os.WriteFile(p, gotBytes, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		wantBytes, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s (run UPDATE_FIXTURES=1 go test ./...): %v", p, err)
		}
		if string(gotBytes) != string(wantBytes) {
			t.Fatalf("%s out of date; run UPDATE_FIXTURES=1 go test ./...", p)
		}
	}
}
