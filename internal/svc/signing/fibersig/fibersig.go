// Package fibersig adapts signing.Verifier to a gofiber/fiber/v3 middleware.
package fibersig

import (
	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/internal/svc/apierr"
	"github.com/plat5dev/plat5/internal/svc/signing"
)

// VerifiedKey is the fiber.Ctx local key storing *signing.Verified after verification.
const VerifiedKey = "plat5_signature_verified"

// Middleware verifies X-Plat5-Signature v2 on incoming requests when verifier is
// enabled. When verifier is nil or has no keys configured, it is a no-op so dev
// stacks without signing keys continue to work unless enforcement is enabled at boot.
// Paths for which skip returns true (e.g. /health/*, /metrics) bypass verification.
func Middleware(verifier *signing.Verifier, skip func(c fiber.Ctx) bool) fiber.Handler {
	return func(c fiber.Ctx) error {
		if verifier == nil || !verifier.Enabled() {
			return c.Next()
		}
		if skip != nil && skip(c) {
			return c.Next()
		}
		var headers []signing.Header
		for k, vals := range c.GetReqHeaders() {
			for _, v := range vals {
				headers = append(headers, signing.Header{Name: k, Value: v})
			}
		}
		verified, err := verifier.Verify(signing.VerifyInput{
			Method:          c.Method(),
			PathAndQuery:    string(c.Request().RequestURI()),
			Authority:       c.Host(),
			RequestID:       c.Get("X-Request-ID"),
			SignatureHeader: c.Get(signing.HeaderName),
			ContentDigest:   c.Get(signing.ContentDigestHeader),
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
