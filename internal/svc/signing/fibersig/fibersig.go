// Package fibersig adapts signing.Verifier to a gofiber/fiber/v3 middleware.
package fibersig

import (
	"strings"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/internal/svc/apierr"
	"github.com/plat5dev/plat5/internal/svc/signing"
)

// VerifiedKey is the fiber.Ctx local key storing *signing.Verified after verification.
const VerifiedKey = "plat5_signature_verified"

// Config configures fibersig.MiddlewareWithConfig.
type Config struct {
	// RequireSignature enforces that every non-skipped request carries a valid
	// X-Plat5-Signature v2 header when verifier is enabled. When false (staged
	// zero-downtime rollout), requests carrying X-Plat5-Signature are still
	// verified (returning 401 if invalid and populating VerifiedKey if valid),
	// while unsigned requests pass through.
	RequireSignature bool
	// Skip bypasses verification when it returns true (e.g. /health/*, /metrics).
	Skip func(c fiber.Ctx) bool
}

// Middleware verifies X-Plat5-Signature v2 on incoming requests when verifier is
// enabled (RequireSignature: true). When verifier is nil or has no keys configured,
// it is a no-op so dev stacks without signing keys continue to work unless
// enforcement is enabled at boot.
// Paths for which skip returns true (e.g. /health/*, /metrics) bypass verification.
func Middleware(verifier *signing.Verifier, skip func(c fiber.Ctx) bool) fiber.Handler {
	return MiddlewareWithConfig(verifier, Config{
		RequireSignature: true,
		Skip:             skip,
	})
}

// MiddlewareWithConfig verifies X-Plat5-Signature v2 according to cfg.
// Duplicate X-Plat5-Signature, Content-Digest, or X-Request-ID headers are
// rejected with 401 whenever signature verification runs.
func MiddlewareWithConfig(verifier *signing.Verifier, cfg Config) fiber.Handler {
	return func(c fiber.Ctx) error {
		if verifier == nil || !verifier.Enabled() {
			return c.Next()
		}
		if cfg.Skip != nil && cfg.Skip(c) {
			return c.Next()
		}
		var sigCount, digestCount, reqIDCount int
		var sigHdr, digestHdr, reqIDHdr string
		var headers []signing.Header
		for k, vals := range c.GetReqHeaders() {
			low := strings.ToLower(k)
			for _, v := range vals {
				headers = append(headers, signing.Header{Name: k, Value: v})
				switch low {
				case "x-plat5-signature":
					sigCount++
					sigHdr = v
				case "content-digest":
					digestCount++
					digestHdr = v
				case "x-request-id":
					reqIDCount++
					reqIDHdr = v
				}
			}
		}
		if !cfg.RequireSignature && sigCount == 0 {
			return c.Next()
		}
		if sigCount > 1 || digestCount > 1 || reqIDCount > 1 {
			return apierr.Unauthorized("invalid_upstream_signature")
		}
		verified, err := verifier.Verify(signing.VerifyInput{
			Method:          c.Method(),
			PathAndQuery:    string(c.Request().RequestURI()),
			Authority:       c.Host(),
			RequestID:       reqIDHdr,
			SignatureHeader: sigHdr,
			ContentDigest:   digestHdr,
			Body:            c.Body(),
			Headers:         headers,
		})
		if err != nil {
			return apierr.Unauthorized("invalid_upstream_signature")
		}
		c.Locals(VerifiedKey, verified)
		return c.Next()
	}
}

// RequirePlane enforces that requests reaching this route come from plane
// (e.g. signing.PlaneOperator).
//
// Whenever a signature was verified on the request (even if requireSignature is
// false during staged rollout), its plane MUST match plane or 403 FORBIDDEN is
// returned — ensuring a customer-plane gateway signature can NEVER invoke an
// operator-only route. When verifier is enabled and requireSignature is true,
// an unsigned request also receives 403 FORBIDDEN.
func RequirePlane(verifier *signing.Verifier, requireSignature bool, plane string) fiber.Handler {
	return func(c fiber.Ctx) error {
		verified, _ := c.Locals(VerifiedKey).(*signing.Verified)
		if verified != nil {
			if verified.Plane != plane {
				return apierr.Forbidden("plane:"+plane, "route", c.Path())
			}
			return c.Next()
		}
		if verifier != nil && verifier.Enabled() && requireSignature {
			return apierr.Forbidden("plane:"+plane, "route", c.Path())
		}
		return c.Next()
	}
}
