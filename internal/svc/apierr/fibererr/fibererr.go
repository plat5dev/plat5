// Package fibererr adapts apierr to gofiber/fiber/v3 using errors.As and
// propagating real max_size_bytes on 413 responses.
package fibererr

import (
	"errors"
	"fmt"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/internal/svc/apierr"
)

// FromError maps any handler error (including wrapped errors) to an *apierr.APIError.
// maxBodyBytes is attached as details.max_size_bytes on 413 Payload Too Large.
func FromError(err error, maxBodyBytes int64) *apierr.APIError {
	if err == nil {
		return apierr.Internal()
	}
	var ae *apierr.APIError
	if errors.As(err, &ae) {
		return ae
	}
	var be *fiber.BindError
	if errors.As(err, &be) {
		if be.Field == "" {
			return apierr.InvalidRequest("Malformed request body.")
		}
		return apierr.FieldError(be.Field, fmt.Sprintf("invalid value for %s", be.Field))
	}
	var fe *fiber.Error
	if errors.As(err, &fe) {
		switch fe.Code {
		case fiber.StatusBadRequest:
			return apierr.InvalidRequest("Malformed request.")
		case fiber.StatusUnauthorized:
			return apierr.Unauthorized("unauthorized")
		case fiber.StatusForbidden:
			return apierr.Forbidden("", "resource", nil)
		case fiber.StatusNotFound:
			return apierr.NotFound("resource", nil)
		case fiber.StatusMethodNotAllowed:
			return apierr.MethodNotAllowed()
		case fiber.StatusConflict:
			return apierr.Conflict("", "", nil)
		case fiber.StatusRequestEntityTooLarge:
			return apierr.PayloadTooLarge(maxBodyBytes)
		case fiber.StatusServiceUnavailable:
			return apierr.ServiceUnavailable()
		default:
			if fe.Code >= 400 && fe.Code < 500 {
				return apierr.InvalidRequest("Malformed request.")
			}
		}
	}
	return apierr.Internal()
}

// Handler returns a fiber.ErrorHandler formatting every error as a Plat5 envelope.
func Handler(maxBodyBytes int64) fiber.ErrorHandler {
	return func(c fiber.Ctx, err error) error {
		ae := FromError(err, maxBodyBytes)
		requestID := c.Get("X-Request-ID")
		if ae.Status == fiber.StatusUnauthorized && c.GetRespHeader("WWW-Authenticate") == "" {
			c.Set("WWW-Authenticate", `Bearer realm="plat5"`)
		}
		return c.Status(ae.Status).JSON(ae.Response(requestID))
	}
}
