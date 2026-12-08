package middleware

import (
	"log/slog"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/metrics"
	svctelem "github.com/plat5dev/plat5/internal/svc/telemetry"
)

// HTTPSpanName is `{method} {route}` when a template exists, else `{method}`.
func HTTPSpanName(c fiber.Ctx) string {
	method := c.Method()
	if r := c.Route(); r != nil && r.Path != "" {
		return method + " " + r.Path
	}
	return method
}

// SecurityHeaders attaches baseline API security headers and Cache-Control: no-store.
func SecurityHeaders() fiber.Handler {
	return func(c fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("Referrer-Policy", "no-referrer")
		c.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		c.Set("Cache-Control", "no-store")
		if strings.EqualFold(c.Get("X-Forwarded-Proto"), "https") || c.Protocol() == "https" {
			c.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		return c.Next()
	}
}

const maxRequestIDLen = 128

func sanitizeRequestID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxRequestIDLen {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return ""
		}
	}
	return s
}

// RequestID captures a sanitized inbound X-Request-ID header into the request
// context so lifecycle events, logs, and outbound PDP calls correlate reliably
// even when telemetry middleware is omitted.
func RequestID() fiber.Handler {
	return func(c fiber.Ctx) error {
		if reqID := sanitizeRequestID(c.Get("X-Request-ID")); reqID != "" {
			c.SetContext(httpx.WithRequestID(c.Context(), reqID))
		}
		return c.Next()
	}
}

func RequestLogger(telem *svctelem.Telemetry) fiber.Handler {
	return func(c fiber.Ctx) error {
		start := time.Now()
		ctx := c.Context()
		reqLogger := telem.Logger()
		requestID := httpx.RequestID(ctx)
		if requestID == "" {
			requestID = sanitizeRequestID(c.Get("X-Request-ID"))
			if requestID != "" {
				ctx = httpx.WithRequestID(ctx, requestID)
			}
		}
		if requestID != "" {
			reqLogger = reqLogger.With("request_id", requestID)
			trace.SpanFromContext(ctx).SetAttributes(attribute.String("request_id", requestID))
		}
		ctx = httpx.WithLogger(ctx, reqLogger)
		ctx, spanErrRecorded := httpx.WithSpanErrorFlag(ctx)
		c.SetContext(ctx)

		err := c.Next()

		status := c.Response().StatusCode()
		var apiErr *errors.ApiError
		if err != nil {
			apiErr = errors.FromError(err)
			status = apiErr.Status
		}
		duration := time.Since(start)

		routePattern := "unknown"
		if r := c.Route(); r != nil && r.Path != "" {
			routePattern = r.Path
		}

		metrics.ObserveRequest(routePattern, c.Method(), status, duration)

		kind := errors.KindInternal.String()
		if apiErr != nil && apiErr.Kind.String() != "" {
			kind = apiErr.Kind.String()
		}
		if status >= 500 && !*spanErrRecorded {
			span := trace.SpanFromContext(ctx)
			span.SetAttributes(attribute.String("error.type", kind))
			span.SetStatus(codes.Error, "")
		}

		attrs := []any{
			slog.String("route", routePattern),
			slog.String("method", c.Method()),
			slog.Int("status", status),
			slog.Float64("duration_ms", float64(duration.Microseconds())/1000.0),
		}
		if err != nil {
			if status >= 500 {
				attrs = append(attrs,
					slog.Bool("error", true),
					slog.String("error_type", kind),
					slog.String("error_message", err.Error()),
				)
				reqLogger.ErrorContext(ctx, "request completed with error", attrs...)
			} else {
				reqLogger.WarnContext(ctx, "request completed with client error", attrs...)
			}
			return err
		}

		reqLogger.InfoContext(ctx, "request completed", attrs...)
		return nil
	}
}

// FailureLogger is for long-polled reads: no span, no request metric, and a
// log line only for a 5xx.
func FailureLogger(telem *svctelem.Telemetry) fiber.Handler {
	return func(c fiber.Ctx) error {
		ctx := c.Context()
		reqLogger := telem.Logger()
		requestID := httpx.RequestID(ctx)
		if requestID == "" {
			requestID = sanitizeRequestID(c.Get("X-Request-ID"))
			if requestID != "" {
				ctx = httpx.WithRequestID(ctx, requestID)
			}
		}
		if requestID != "" {
			reqLogger = reqLogger.With("request_id", requestID)
		}
		ctx = httpx.WithLogger(ctx, reqLogger)
		c.SetContext(ctx)

		err := c.Next()

		status := c.Response().StatusCode()
		kind := errors.KindInternal.String()
		if err != nil {
			apiErr := errors.FromError(err)
			status = apiErr.Status
			if apiErr.Kind.String() != "" {
				kind = apiErr.Kind.String()
			}
		}
		if status >= 500 {
			routePattern := "unknown"
			if r := c.Route(); r != nil && r.Path != "" {
				routePattern = r.Path
			}
			attrs := []any{
				slog.Bool("error", true),
				slog.String("route", routePattern),
				slog.String("method", c.Method()),
				slog.Int("status", status),
				slog.String("error_type", kind),
			}
			if err != nil {
				attrs = append(attrs, slog.String("error_message", err.Error()))
			}
			reqLogger.ErrorContext(ctx, "request completed with error", attrs...)
		}
		return err
	}
}
