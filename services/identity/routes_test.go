package main

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
)

func TestInternalRoutesManifest(t *testing.T) {
	app := fiber.New()
	app.Get("/internal/routes", serveRouteManifest)

	resp, err := app.Test(httptest.NewRequest("GET", "/internal/routes", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var m RouteManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Service != "identity" {
		t.Fatalf("service = %q, want identity", m.Service)
	}
	have := map[string]RouteManifestEntry{}
	for _, rt := range m.Routes {
		have[rt.Path] = rt
	}
	for _, required := range []string{
		"/nodes/{root_id}/members/lookup",
		"/users/{user_id}/idp-links",
		"/users/{user_id}/idp-links/{link_id}",
		"/nodes/{node_id}/memberships/{member_id}",
	} {
		if _, ok := have[required]; !ok {
			t.Errorf("manifest missing required route %q", required)
		}
	}
	if have["/nodes/{root_id}/members/lookup"].NodeParam != "root_id" {
		t.Errorf("lookup node_param = %q, want root_id", have["/nodes/{root_id}/members/lookup"].NodeParam)
	}
}
