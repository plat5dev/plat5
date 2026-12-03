package fibererr_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/internal/svc/apierr"
	"github.com/plat5dev/plat5/internal/svc/apierr/fibererr"
)

func TestFromErrorUnwrapsWrappedErrorsAndPropagatesMaxBodyBytes(t *testing.T) {
	wrappedAPI := fmt.Errorf("outer: %w", apierr.NotFound("node", "01ABC"))
	got := fibererr.FromError(wrappedAPI, 1024)
	if got.Code != "NOT_FOUND" || got.Status != http.StatusNotFound {
		t.Fatalf("expected unwrapped NOT_FOUND, got %+v", got)
	}

	wrapped413 := fmt.Errorf("body limit: %w", fiber.ErrRequestEntityTooLarge)
	got413 := fibererr.FromError(wrapped413, 65536)
	if got413.Code != "PAYLOAD_TOO_LARGE" || got413.Details.(map[string]any)["max_size_bytes"] != int64(65536) {
		t.Fatalf("expected 413 with real max_size_bytes=65536, got %+v", got413)
	}

	app := fiber.New(fiber.Config{ErrorHandler: fibererr.Handler(65536)})
	app.Get("/err", func(c fiber.Ctx) error {
		return fmt.Errorf("wrapped: %w", fiber.ErrMethodNotAllowed)
	})
	req := httptest.NewRequest(http.MethodGet, "/err", nil)
	req.Header.Set("X-Request-ID", "req-42")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", resp.StatusCode)
	}
	var env map[string]map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if env["error"]["code"] != "METHOD_NOT_ALLOWED" || env["error"]["request_id"] != "req-42" {
		t.Fatalf("unexpected response: %+v", env)
	}
}
