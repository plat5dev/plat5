package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/plat5dev/plat5/identity/feed"
)

const (
	defaultPort              = "3000"
	defaultInternalPort      = "3001"
	defaultSecretBrand       = "plat5"
	maxSecretBrandLen        = 32
	defaultAuthorizerTimeout = 2 * time.Second
)

// Config is process-level identity service configuration.
// OTEL_* stays in the telemetry package (standard env contract).
// There is no SMTP configuration: identity does not send invite (or any) email.
type Config struct {
	Port         string
	InternalPort string
	// DatabaseURL is DATABASE_URL: Postgres connection string. Required.
	DatabaseURL string
	// AppRole is APP_ROLE: the least-privilege runtime role granted by
	// `identity migrate` (default: identity_app).
	AppRole string
	// SecretBrand starts every secret identity mints, API keys and invite
	// tokens (docs/reference/api/identity.md#secrets).
	SecretBrand string
	// ControlPlaneURL is CONTROL_PLANE_URL: the control plane's internal base
	// URL, where identity reads the config. Required for `serve`.
	ControlPlaneURL string
	// Authorizer is optional external AuthZEN 1.0 PDP wiring (AUTHORIZER_*),
	// activated whenever the loaded control-plane snapshot enables authorizer.
	Authorizer *feed.Authorizer
}

// Load reads configuration for the given subcommand (`serve` or `migrate`).
func Load(cmd string) (Config, error) {
	databaseURL, err := parseDatabaseURL(os.Getenv("DATABASE_URL"))
	if err != nil {
		return Config{}, err
	}
	switch cmd {
	case "migrate":
		return Config{
			DatabaseURL: databaseURL,
			AppRole:     envOr("APP_ROLE", "identity_app"),
		}, nil
	case "serve":
		brand, err := secretBrandFromEnv()
		if err != nil {
			return Config{}, err
		}
		controlPlane, err := parseControlPlaneURL(os.Getenv("CONTROL_PLANE_URL"))
		if err != nil {
			return Config{}, err
		}
		authorizer, err := authorizerFromEnv()
		if err != nil {
			return Config{}, err
		}
		return Config{
			Port:            envOr("PORT", defaultPort),
			InternalPort:    envOr("INTERNAL_PORT", defaultInternalPort),
			DatabaseURL:     databaseURL,
			SecretBrand:     brand,
			ControlPlaneURL: controlPlane,
			Authorizer:      authorizer,
		}, nil
	default:
		return Config{}, fmt.Errorf("usage: identity migrate|serve")
	}
}

func authorizerFromEnv() (*feed.Authorizer, error) {
	urlRaw, urlSet := os.LookupEnv("AUTHORIZER_URL")
	tokRaw, tokSet := os.LookupEnv("AUTHORIZER_TOKEN")
	timeoutRaw, timeoutSet := os.LookupEnv("AUTHORIZER_TIMEOUT")
	return parseAuthorizerEnv(urlRaw, urlSet, tokRaw, tokSet, timeoutRaw, timeoutSet)
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasNonPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return true
		}
	}
	return false
}

func parseAuthorizerEnv(urlRaw string, urlSet bool, tokRaw string, tokSet bool, timeoutRaw string, timeoutSet bool) (*feed.Authorizer, error) {
	timeout := defaultAuthorizerTimeout
	if timeoutSet && strings.TrimSpace(timeoutRaw) != "" {
		d, err := feed.ParseDuration(strings.TrimSpace(timeoutRaw))
		if err != nil {
			return nil, fmt.Errorf("AUTHORIZER_TIMEOUT: %w", err)
		}
		timeout = d
	}

	if tokSet && hasControlChar(tokRaw) {
		return nil, fmt.Errorf("AUTHORIZER_TOKEN must not contain control characters")
	}
	if tokSet && hasNonPrintableASCII(tokRaw) {
		return nil, fmt.Errorf("AUTHORIZER_TOKEN must contain only printable ASCII HTTP header characters")
	}
	if urlSet && hasControlChar(urlRaw) {
		return nil, fmt.Errorf("AUTHORIZER_URL %q must not contain control characters", urlRaw)
	}

	trimmedURL := strings.TrimSpace(urlRaw)
	trimmedTok := strings.TrimSpace(tokRaw)
	if !urlSet || trimmedURL == "" {
		if tokSet && trimmedTok != "" {
			return nil, fmt.Errorf("AUTHORIZER_TOKEN cannot be set without AUTHORIZER_URL")
		}
		return nil, nil
	}

	for _, r := range trimmedURL {
		if unicode.IsSpace(r) {
			return nil, fmt.Errorf("AUTHORIZER_URL %q must not contain whitespace", urlRaw)
		}
	}
	parsed, err := url.Parse(trimmedURL)
	if err != nil {
		return nil, fmt.Errorf("AUTHORIZER_URL %q is not a valid URL: %w", urlRaw, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Opaque != "" ||
		parsed.Hostname() == "" ||
		parsed.User != nil ||
		parsed.RawQuery != "" ||
		parsed.ForceQuery ||
		parsed.Fragment != "" ||
		parsed.RawFragment != "" ||
		strings.Contains(trimmedURL, "#") {
		return nil, fmt.Errorf("AUTHORIZER_URL %q must be an http:// or https:// base URL with a host and without credentials, query, or fragment", urlRaw)
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return nil, fmt.Errorf("AUTHORIZER_URL %q has an empty port", urlRaw)
	}
	if portStr := parsed.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("AUTHORIZER_URL %q has an invalid port %q", urlRaw, portStr)
		}
	}

	u := strings.TrimRight(trimmedURL, "/")
	return &feed.Authorizer{
		URL:     u,
		Timeout: timeout,
		Token:   trimmedTok,
	}, nil
}

func parseDatabaseURL(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "", fmt.Errorf("DATABASE_URL is required")
	}
	return u, nil
}

// parseControlPlaneURL: identity doesn't listen until it has the control
// plane's config, so a missing URL fails boot.
func parseControlPlaneURL(raw string) (string, error) {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if u == "" {
		return "", fmt.Errorf("CONTROL_PLANE_URL is required")
	}
	return u, nil
}

func secretBrandFromEnv() (string, error) {
	raw, ok := os.LookupEnv("SECRET_BRAND")
	if !ok {
		return defaultSecretBrand, nil
	}
	return parseSecretBrand(raw)
}

func parseSecretBrand(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("SECRET_BRAND is empty")
	}
	if len(s) > maxSecretBrandLen {
		return "", fmt.Errorf("SECRET_BRAND longer than %d characters", maxSecretBrandLen)
	}
	for i, r := range s {
		letter := r >= 'a' && r <= 'z'
		digit := i > 0 && r >= '0' && r <= '9'
		if !letter && !digit {
			return "", fmt.Errorf("SECRET_BRAND must be [a-z][a-z0-9]*, max %d", maxSecretBrandLen)
		}
	}
	return s, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
