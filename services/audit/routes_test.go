package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
)

func TestInternalRoutesManifest(t *testing.T) {
	app := fiber.New()
	app.Get("/internal/routes", routesManifestHandler)

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/internal/routes", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	var manifest routeManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Service != "audit" || len(manifest.Routes) != 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if manifest.Routes[0].Path != "/nodes/{node_id}/audit-events" || manifest.Routes[0].NodeParam != "node_id" {
		t.Fatalf("first route: %+v", manifest.Routes[0])
	}
	if manifest.Routes[1].Path != "/users/{user_id}/audit-events" || manifest.Routes[1].NodeParam != "" {
		t.Fatalf("second route: %+v", manifest.Routes[1])
	}
}
