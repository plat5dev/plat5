package config

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/internal/svc/signing"
)

const (
	defaultPort                 = "3000"
	defaultInternalPort         = "3001"
	defaultSecretBrand          = "plat5"
	maxSecretBrandLen           = 32
	minOrchestrationTokenLen    = 16
	defaultAuthorizerTimeout    = 2 * time.Second
	defaultAuthorizerAuthScheme = "Bearer"
	maxTimeoutDurationMs        = int64(36_500) * 86_400 * 1000 // 36500d, safely inside int64 ns
)

// Config is process-level identity service configuration.
// OTEL_* and LOG_LEVEL stay in the shared telemetry package.
// There is no SMTP configuration: identity does not send invite (or any) email.
type Config struct {
	Port                       string
	InternalPort               string
	DatabaseURL                string
	AppRole                    string
	SecretBrand                string
	ControlPlaneURL            string
	Authorizer                 *feed.Authorizer
	OrchestrationToken         string
	GatewaySigningKeys         map[string]ed25519.PublicKey
	OperatorSigningKeys        map[string]ed25519.PublicKey
	UpstreamSigningAuthorities []string
	RequireUpstreamSignature   bool
}

// Load reads configuration for the given subcommand (`serve`, `migrate`, `healthcheck`).
func Load(cmd string) (Config, error) {
	return LoadFrom(cmd, os.LookupEnv)
}

// LoadFrom reads configuration using lookupEnv, for deterministic unit tests.
func LoadFrom(cmd string, lookupEnv func(string) (string, bool)) (Config, error) {
	getenv := func(k string) string {
		v, _ := lookupEnv(k)
		return v
	}
	envOr := func(key, fallback string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return fallback
	}

	if cmd == "healthcheck" {
		intPort := envOr("INTERNAL_PORT", defaultInternalPort)
		if p, err := strconv.Atoi(intPort); err != nil || p < 1 || p > 65535 {
			return Config{}, fmt.Errorf("INTERNAL_PORT must be a valid port number")
		}
		return Config{InternalPort: intPort}, nil
	}

	databaseURL, err := parseDatabaseURL(getenv("DATABASE_URL"))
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
		port := envOr("PORT", defaultPort)
		intPort := envOr("INTERNAL_PORT", defaultInternalPort)
		pPub, errPub := strconv.Atoi(port)
		if errPub != nil || pPub < 1 || pPub > 65535 {
			return Config{}, fmt.Errorf("PORT must be a valid port number")
		}
		pInt, errInt := strconv.Atoi(intPort)
		if errInt != nil || pInt < 1 || pInt > 65535 {
			return Config{}, fmt.Errorf("INTERNAL_PORT must be a valid port number")
		}
		if pPub == pInt {
			return Config{}, fmt.Errorf("PORT (%d) and INTERNAL_PORT (%d) must differ", pPub, pInt)
		}

		brand := defaultSecretBrand
		if raw, ok := lookupEnv("SECRET_BRAND"); ok {
			brand, err = parseSecretBrand(raw)
			if err != nil {
				return Config{}, err
			}
		}
		controlPlane, err := parseControlPlaneURL(getenv("CONTROL_PLANE_URL"))
		if err != nil {
			return Config{}, err
		}
		urlRaw, urlSet := lookupEnv("AUTHORIZER_URL")
		tokRaw, tokSet := lookupEnv("AUTHORIZER_TOKEN")
		schemeRaw, schemeSet := lookupEnv("AUTHORIZER_AUTH_SCHEME")
		timeoutRaw, timeoutSet := lookupEnv("AUTHORIZER_TIMEOUT")
		authorizer, err := parseAuthorizerEnv(urlRaw, urlSet, tokRaw, tokSet, schemeRaw, schemeSet, timeoutRaw, timeoutSet)
		if err != nil {
			return Config{}, err
		}
		orchRaw, orchSet := lookupEnv("ORCHESTRATION_TOKEN")
		orchToken, err := parseOrchestrationToken(orchRaw, orchSet)
		if err != nil {
			return Config{}, err
		}

		var gwKeys, opKeys map[string]ed25519.PublicKey
		if raw := strings.TrimSpace(getenv("UPSTREAM_SIGNING_PUBLIC_KEYS")); raw != "" {
			gwKeys, err = signing.ParsePublicKeys(raw)
			if err != nil {
				return Config{}, fmt.Errorf("UPSTREAM_SIGNING_PUBLIC_KEYS: %w", err)
			}
		}
		if raw := strings.TrimSpace(getenv("OPERATOR_SIGNING_PUBLIC_KEYS")); raw != "" {
			opKeys, err = signing.ParsePublicKeys(raw)
			if err != nil {
				return Config{}, fmt.Errorf("OPERATOR_SIGNING_PUBLIC_KEYS: %w", err)
			}
		}
		var authorities []string
		if raw := strings.TrimSpace(getenv("UPSTREAM_SIGNING_AUTHORITIES")); raw != "" {
			authorities, err = signing.ParseAuthorities(raw)
			if err != nil {
				return Config{}, fmt.Errorf("UPSTREAM_SIGNING_AUTHORITIES: %w", err)
			}
		}
		requireSig := false
		if raw := strings.ToLower(strings.TrimSpace(getenv("REQUIRE_UPSTREAM_SIGNATURE"))); raw != "" {
			switch raw {
			case "true", "1":
				requireSig = true
			case "false", "0":
				requireSig = false
			default:
				return Config{}, fmt.Errorf("REQUIRE_UPSTREAM_SIGNATURE=%q: want true or false", raw)
			}
		}
		if requireSig && len(gwKeys) == 0 && len(opKeys) == 0 {
			return Config{}, errors.New("REQUIRE_UPSTREAM_SIGNATURE=true requires UPSTREAM_SIGNING_PUBLIC_KEYS or OPERATOR_SIGNING_PUBLIC_KEYS")
		}

		return Config{
			Port:                       port,
			InternalPort:               intPort,
			DatabaseURL:                databaseURL,
			SecretBrand:                brand,
			ControlPlaneURL:            controlPlane,
			Authorizer:                 authorizer,
			OrchestrationToken:         orchToken,
			GatewaySigningKeys:         gwKeys,
			OperatorSigningKeys:        opKeys,
			UpstreamSigningAuthorities: authorities,
			RequireUpstreamSignature:   requireSig,
		}, nil

	default:
		return Config{}, fmt.Errorf("usage: identity migrate|serve|healthcheck")
	}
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

// isHTTPToken reports whether s is a non-empty RFC 7235 / RFC 7230 HTTP token (`1*tchar`).
func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isSym := c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
			c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
			c == '`' || c == '|' || c == '~'
		if !isAlpha && !isDigit && !isSym {
			return false
		}
	}
	return true
}

func parseOrchestrationToken(raw string, set bool) (string, error) {
	if !set {
		return "", nil
	}
	if hasControlChar(raw) || hasNonPrintableASCII(raw) {
		return "", fmt.Errorf("ORCHESTRATION_TOKEN must contain only printable ASCII HTTP header characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) {
			return "", fmt.Errorf("ORCHESTRATION_TOKEN must not contain whitespace")
		}
	}
	if len(trimmed) < minOrchestrationTokenLen {
		return "", fmt.Errorf("ORCHESTRATION_TOKEN must be at least %d characters", minOrchestrationTokenLen)
	}
	return trimmed, nil
}

// parseAuthorizerTimeout parses a positive duration with unit ms, s, m, h, or d
// (e.g. 500ms, 2s, 1m, 1h, 1d), rejecting zero, negative, leading zeros, invalid
// units, and values exceeding 36500d (matching gateway and operator).
func parseAuthorizerTimeout(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%q is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d", raw)
	}
	var numPart string
	var multMs int64
	switch {
	case strings.HasSuffix(s, "ms"):
		numPart = s[:len(s)-2]
		multMs = 1
	case strings.HasSuffix(s, "s"):
		numPart = s[:len(s)-1]
		multMs = 1_000
	case strings.HasSuffix(s, "m"):
		numPart = s[:len(s)-1]
		multMs = 60_000
	case strings.HasSuffix(s, "h"):
		numPart = s[:len(s)-1]
		multMs = 3_600_000
	case strings.HasSuffix(s, "d"):
		numPart = s[:len(s)-1]
		multMs = 86_400_000
	default:
		return 0, fmt.Errorf("%q is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d", raw)
	}
	if len(numPart) == 0 || numPart[0] < '1' || numPart[0] > '9' {
		return 0, fmt.Errorf("%q is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d", raw)
	}
	for i := 1; i < len(numPart); i++ {
		if numPart[i] < '0' || numPart[i] > '9' {
			return 0, fmt.Errorf("%q is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d", raw)
		}
	}
	n, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil || n <= 0 || n > maxTimeoutDurationMs/multMs {
		return 0, fmt.Errorf("%q exceeds maximum duration (36500d)", raw)
	}
	return time.Duration(n*multMs) * time.Millisecond, nil
}

func parseAuthorizerEnv(urlRaw string, urlSet bool, tokRaw string, tokSet bool, schemeRaw string, schemeSet bool, timeoutRaw string, timeoutSet bool) (*feed.Authorizer, error) {
	timeout := defaultAuthorizerTimeout
	if timeoutSet && strings.TrimSpace(timeoutRaw) != "" {
		d, err := parseAuthorizerTimeout(timeoutRaw)
		if err != nil {
			return nil, fmt.Errorf("AUTHORIZER_TIMEOUT: %w", err)
		}
		timeout = d
	}

	authScheme := defaultAuthorizerAuthScheme
	if schemeSet {
		if hasControlChar(schemeRaw) || hasNonPrintableASCII(schemeRaw) {
			return nil, fmt.Errorf("AUTHORIZER_AUTH_SCHEME must be a valid RFC 7235 auth scheme token")
		}
		if trimmed := strings.TrimSpace(schemeRaw); trimmed != "" {
			if !isHTTPToken(trimmed) {
				return nil, fmt.Errorf("AUTHORIZER_AUTH_SCHEME %q must be a valid RFC 7235 auth scheme token", schemeRaw)
			}
			authScheme = trimmed
		}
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
		URL:        u,
		Timeout:    timeout,
		Token:      trimmedTok,
		AuthScheme: authScheme,
	}, nil
}

func parseDatabaseURL(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "", fmt.Errorf("DATABASE_URL is required")
	}
	return u, nil
}

func parseControlPlaneURL(raw string) (string, error) {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if u == "" {
		return "", fmt.Errorf("CONTROL_PLANE_URL is required")
	}
	return u, nil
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
