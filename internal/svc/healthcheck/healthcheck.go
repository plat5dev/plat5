// Package healthcheck provides a tiny HTTP loopback health probe for built-in
// `<service> healthcheck [--live|--ready]` subcommands in distroless containers (S-5).
package healthcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// LivePath is the process-only liveness endpoint (never checks external DB/config).
	LivePath = "/health/live"
	// ReadyPath is the full readiness endpoint (checks DB, config/JWKS, and draining).
	ReadyPath = "/health/ready"
)

// ParseArgs resolves CLI arguments for `<service> healthcheck [--live|--ready]`.
// Empty args or --ready probe /health/ready; --live probes /health/live.
func ParseArgs(args []string) (string, error) {
	if len(args) == 0 {
		return ReadyPath, nil
	}
	if len(args) > 1 {
		return "", fmt.Errorf("unexpected healthcheck arguments %v (supported: --live, --ready)", args)
	}
	switch args[0] {
	case "--live", LivePath:
		return LivePath, nil
	case "--ready", ReadyPath:
		return ReadyPath, nil
	default:
		return "", fmt.Errorf("unexpected healthcheck argument %q (supported: --live, --ready)", args[0])
	}
}

func resolvePath(path string) (string, error) {
	switch path {
	case "", "--ready", ReadyPath:
		return ReadyPath, nil
	case "--live", LivePath:
		return LivePath, nil
	}
	if strings.HasPrefix(path, "-") {
		return "", fmt.Errorf("unknown healthcheck flag %q (supported: --live, --ready)", path)
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path, nil
}

// Run performs an HTTP GET against http://127.0.0.1:<port><path> with a 3s
// timeout (no redirects) and returns nil iff the server responds with HTTP 200.
// path accepts "--live" (/health/live), "--ready" or "" (/health/ready), or an
// explicit endpoint path.
func Run(port int, path string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid healthcheck port %d", port)
	}
	resolved, err := resolvePath(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", port, resolved)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck %s returned HTTP %d", url, resp.StatusCode)
	}
	return nil
}
