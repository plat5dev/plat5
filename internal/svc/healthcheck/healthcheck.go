// Package healthcheck provides a tiny HTTP loopback health probe for built-in
// `<service> healthcheck` subcommands in distroless containers (S-5).
package healthcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Run performs an HTTP GET against http://127.0.0.1:<port><path> with a 3s
// timeout (no redirects) and returns nil iff the server responds with HTTP 200.
func Run(port int, path string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid healthcheck port %d", port)
	}
	if path == "" {
		path = "/health/live"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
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
