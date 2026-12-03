package healthcheck_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/plat5dev/plat5/internal/svc/healthcheck"
)

func TestHealthcheckRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health/live":
			w.WriteHeader(http.StatusOK)
		case "/health/ready":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/redirect":
			http.Redirect(w, r, "/health/live", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	if err := healthcheck.Run(port, "/health/live"); err != nil {
		t.Fatalf("expected 200 ok, got %v", err)
	}
	if err := healthcheck.Run(port, "/health/ready"); err == nil {
		t.Fatal("expected 503 failure")
	}
	if err := healthcheck.Run(port, "/redirect"); err == nil {
		t.Fatal("expected redirect refusal")
	}
	if err := healthcheck.Run(0, "/health/live"); err == nil {
		t.Fatal("expected invalid port error")
	}
}
