package config

import (
	"fmt"
	"os"
	"strings"
	"time"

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
	// SecretBrand starts every secret identity mints, API keys and invite
	// tokens (docs/reference/api/identity.md#secrets).
	SecretBrand string
	// ControlPlaneURL is CONTROL_PLANE_URL: the control plane's internal base
	// URL, where identity reads the config. Required.
	ControlPlaneURL string
	// Authorizer is optional external AuthZEN 1.0 PDP wiring (AUTHORIZER_*),
	// activated whenever the loaded control-plane snapshot enables authorizer.
	Authorizer *feed.Authorizer
}

func Load() (Config, error) {
	brand, err := secretBrandFromEnv()
	if err != nil {
		return Config{}, err
	}
	databaseURL, err := parseDatabaseURL(os.Getenv("DATABASE_URL"))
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
}

func authorizerFromEnv() (*feed.Authorizer, error) {
	urlRaw, urlSet := os.LookupEnv("AUTHORIZER_URL")
	tokRaw, tokSet := os.LookupEnv("AUTHORIZER_TOKEN")
	timeoutRaw, timeoutSet := os.LookupEnv("AUTHORIZER_TIMEOUT")
	return parseAuthorizerEnv(urlRaw, urlSet, tokRaw, tokSet, timeoutRaw, timeoutSet)
}

func parseAuthorizerEnv(urlRaw string, urlSet bool, tokRaw string, tokSet bool, timeoutRaw string, timeoutSet bool) (*feed.Authorizer, error) {
	trimmedURL := strings.TrimSpace(urlRaw)
	trimmedTok := strings.TrimSpace(tokRaw)
	if !urlSet || trimmedURL == "" {
		if tokSet && trimmedTok != "" {
			return nil, fmt.Errorf("AUTHORIZER_TOKEN cannot be set without AUTHORIZER_URL")
		}
		return nil, nil
	}
	u := strings.TrimRight(trimmedURL, "/")
	if (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) ||
		strings.ContainsAny(u, "?#@ \t\r\n") {
		return nil, fmt.Errorf("AUTHORIZER_URL %q must be an http:// or https:// base URL without credentials or query", urlRaw)
	}
	token := trimmedTok
	timeout := defaultAuthorizerTimeout
	if timeoutSet && strings.TrimSpace(timeoutRaw) != "" {
		d, err := feed.ParseDuration(strings.TrimSpace(timeoutRaw))
		if err != nil {
			return nil, fmt.Errorf("AUTHORIZER_TIMEOUT: %w", err)
		}
		timeout = d
	}
	return &feed.Authorizer{
		URL:     u,
		Timeout: timeout,
		Token:   token,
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
