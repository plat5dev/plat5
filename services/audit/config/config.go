package config

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/plat5dev/plat5/internal/svc/signing"
)

const (
	defaultPort           = "3002"
	defaultInternalPort   = "3003"
	defaultPendingTimeout = 15 * time.Minute
)

// Config is process-level audit service configuration.
// OTEL_* and LOG_LEVEL stay in the shared telemetry package.
type Config struct {
	Port                       string
	InternalPort               string
	DatabaseURL                string
	WriterRole                 string
	PendingTimeout             time.Duration
	GatewaySigningKeys         map[string]ed25519.PublicKey
	OperatorSigningKeys        map[string]ed25519.PublicKey
	UpstreamSigningAuthorities []string
	RequireUpstreamSignature   bool
}

// Load reads what cmd needs: serve needs its ports and optional signing keys,
// migrate needs WRITER_ROLE, prune needs DATABASE_URL, healthcheck needs INTERNAL_PORT.
func Load(cmd string) (Config, error) {
	return LoadFrom(cmd, os.Getenv)
}

func LoadFrom(cmd string, getenv func(string) string) (Config, error) {
	get := func(key, fallback string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return fallback
	}
	cfg := Config{
		Port:           get("PORT", defaultPort),
		InternalPort:   get("INTERNAL_PORT", defaultInternalPort),
		DatabaseURL:    get("DATABASE_URL", ""),
		WriterRole:     get("WRITER_ROLE", ""),
		PendingTimeout: defaultPendingTimeout,
	}
	var errs []error

	if cmd == "healthcheck" {
		if p, err := strconv.Atoi(cfg.InternalPort); err != nil || p < 1 || p > 65535 {
			errs = append(errs, fmt.Errorf("INTERNAL_PORT must be a port number"))
		}
		return cfg, errors.Join(errs...)
	}

	if cfg.DatabaseURL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required"))
	}
	switch cmd {
	case "serve":
		pPub, errPub := strconv.Atoi(cfg.Port)
		if errPub != nil || pPub < 1 || pPub > 65535 {
			errs = append(errs, fmt.Errorf("PORT must be a port number"))
		}
		pInt, errInt := strconv.Atoi(cfg.InternalPort)
		if errInt != nil || pInt < 1 || pInt > 65535 {
			errs = append(errs, fmt.Errorf("INTERNAL_PORT must be a port number"))
		}
		if errPub == nil && errInt == nil && pPub == pInt {
			errs = append(errs, fmt.Errorf("PORT (%d) and INTERNAL_PORT (%d) must differ", pPub, pInt))
		}
		if raw := strings.TrimSpace(getenv("AUDIT_PENDING_TIMEOUT")); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil || d < time.Second {
				errs = append(errs, fmt.Errorf("AUDIT_PENDING_TIMEOUT=%q: want duration >= 1s (e.g. 15m)", raw))
			} else {
				cfg.PendingTimeout = d
			}
		}
		if raw := strings.TrimSpace(getenv("UPSTREAM_SIGNING_PUBLIC_KEYS")); raw != "" {
			keys, err := signing.ParsePublicKeys(raw)
			if err != nil {
				errs = append(errs, fmt.Errorf("UPSTREAM_SIGNING_PUBLIC_KEYS: %w", err))
			} else {
				cfg.GatewaySigningKeys = keys
			}
		}
		if raw := strings.TrimSpace(getenv("OPERATOR_SIGNING_PUBLIC_KEYS")); raw != "" {
			keys, err := signing.ParsePublicKeys(raw)
			if err != nil {
				errs = append(errs, fmt.Errorf("OPERATOR_SIGNING_PUBLIC_KEYS: %w", err))
			} else {
				cfg.OperatorSigningKeys = keys
			}
		}
		if raw := strings.TrimSpace(getenv("UPSTREAM_SIGNING_AUTHORITIES")); raw != "" {
			auths, err := signing.ParseAuthorities(raw)
			if err != nil {
				errs = append(errs, fmt.Errorf("UPSTREAM_SIGNING_AUTHORITIES: %w", err))
			} else {
				cfg.UpstreamSigningAuthorities = auths
			}
		}
		if raw := strings.ToLower(strings.TrimSpace(getenv("REQUIRE_UPSTREAM_SIGNATURE"))); raw != "" {
			switch raw {
			case "true", "1":
				cfg.RequireUpstreamSignature = true
			case "false", "0":
				cfg.RequireUpstreamSignature = false
			default:
				errs = append(errs, fmt.Errorf("REQUIRE_UPSTREAM_SIGNATURE=%q: want true or false", raw))
			}
		}
		if cfg.RequireUpstreamSignature && len(cfg.GatewaySigningKeys) == 0 && len(cfg.OperatorSigningKeys) == 0 {
			errs = append(errs, errors.New("REQUIRE_UPSTREAM_SIGNATURE=true requires UPSTREAM_SIGNING_PUBLIC_KEYS or OPERATOR_SIGNING_PUBLIC_KEYS"))
		}
	case "migrate":
		if cfg.WriterRole == "" {
			errs = append(errs, errors.New("WRITER_ROLE is required: migrate grants it the writer's rights"))
		}
	case "prune":
		// DATABASE_URL only; cutoff flags are parsed by the prune command.
	default:
		errs = append(errs, errors.New("usage: audit migrate|serve|prune|healthcheck"))
	}
	return cfg, errors.Join(errs...)
}
