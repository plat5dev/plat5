package apierr_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/plat5dev/plat5/internal/svc/apierr"
)

func TestAPIErrorEnvelopeAndNoCuteFallback(t *testing.T) {
	e := apierr.Validation("", nil)
	if strings.Contains(e.Message, "doesn't look right") {
		t.Fatalf("unexpected cute fallback: %q", e.Message)
	}

	// Empty request ID serializes as null; non-empty as string.
	rec := httptest.NewRecorder()
	apierr.WriteHTTP(rec, "", apierr.Unauthorized("missing_token"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("expected WWW-Authenticate header on 401")
	}
	var env map[string]map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env["error"]["request_id"] != nil {
		t.Fatalf("expected null request_id, got %v", env["error"]["request_id"])
	}

	// PayloadTooLarge carries real max_size_bytes.
	rec2 := httptest.NewRecorder()
	apierr.WriteHTTP(rec2, "req-1", apierr.PayloadTooLarge(65536))
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d", rec2.Code)
	}
	var env2 map[string]map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &env2); err != nil {
		t.Fatal(err)
	}
	details := env2["error"]["details"].(map[string]any)
	if details["max_size_bytes"] != float64(65536) {
		t.Fatalf("max_size_bytes = %v, want 65536", details["max_size_bytes"])
	}
}
