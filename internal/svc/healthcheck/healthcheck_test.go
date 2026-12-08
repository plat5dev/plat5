package healthcheck_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/plat5dev/plat5/internal/svc/healthcheck"
)

func TestHealthcheckParseArgs(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "/health/ready"},
		{[]string{"--ready"}, "/health/ready"},
		{[]string{"/health/ready"}, "/health/ready"},
		{[]string{"--live"}, "/health/live"},
		{[]string{"/health/live"}, "/health/live"},
	} {
		got, err := healthcheck.ParseArgs(tc.args)
		if err != nil || got != tc.want {
			t.Fatalf("ParseArgs(%v) = (%q, %v), want (%q, nil)", tc.args, got, err, tc.want)
		}
	}
	for _, bad := range [][]string{
		{"--bogus"},
		{"/other"},
		{"--live", "--ready"},
		{"--ready", "extra"},
	} {
		if _, err := healthcheck.ParseArgs(bad); err == nil {
			t.Fatalf("ParseArgs(%v) expected error", bad)
		}
	}
}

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
		t.Fatalf("expected 200 ok on /health/live, got %v", err)
	}
	if err := healthcheck.Run(port, "--live"); err != nil {
		t.Fatalf("expected 200 ok on --live, got %v", err)
	}
	if err := healthcheck.Run(port, "/health/ready"); err == nil {
		t.Fatal("expected 503 failure on /health/ready")
	}
	if err := healthcheck.Run(port, "--ready"); err == nil {
		t.Fatal("expected 503 failure on --ready")
	}
	if err := healthcheck.Run(port, ""); err == nil {
		t.Fatal("expected default empty path to probe /health/ready and fail on 503")
	}
	if err := healthcheck.Run(port, "--unknown"); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if err := healthcheck.Run(port, "/redirect"); err == nil {
		t.Fatal("expected redirect refusal")
	}
	if err := healthcheck.Run(0, "/health/live"); err == nil {
		t.Fatal("expected invalid port error")
	}
}
