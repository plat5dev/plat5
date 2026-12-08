package httpx

import (
	"context"
	"log/slog"
	"strings"

	"github.com/gofiber/fiber/v3"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/internal/svc/apierr"
)

const (
	DefaultListLimit   = 50
	MaxListLimit       = 100
	PublicMaxBodyBytes = 64 << 10 // 64 KiB, aligned with gateway Content-Digest body buffer
	MaxBodyBytes       = 1 << 20  // 1 MiB (internal write/ingestion surface)
)

type loggerKey struct{}
type spanErrMarkedKey struct{}

// WithLogger attaches a request-scoped *slog.Logger to ctx.
func WithLogger(ctx context.Context, l *slog.Logger) context.Context {
	return context.WithValue(ctx, loggerKey{}, l)
}

// Logger returns the request-scoped logger from ctx, falling back to slog.Default().
func Logger(ctx context.Context) *slog.Logger {
	if l, ok := ctx.Value(loggerKey{}).(*slog.Logger); ok && l != nil {
		return l
	}
	return slog.Default()
}

// MarkSpanErrorRecorded flags a context box so RequestLogger does not overwrite
// a specific error.type already recorded on the active span.
func WithSpanErrorFlag(ctx context.Context) (context.Context, *bool) {
	recorded := false
	return context.WithValue(ctx, spanErrMarkedKey{}, &recorded), &recorded
}

// PathParam copies a route parameter. Fiber's param strings alias the request
// buffer, which is reused on the next request.
func PathParam(c fiber.Ctx, name string) string {
	return strings.Clone(c.Params(name))
}

// LogError records span error state and emits a structured slog error line.
func LogError(ctx context.Context, msg string, err error, kind apierr.ErrorKind) {
	span := trace.SpanFromContext(ctx)
	if span.IsRecording() {
		span.SetStatus(codes.Error, msg)
		span.SetAttributes(
			attribute.String("error.type", kind.String()),
			attribute.String("error.message", err.Error()),
		)
		span.RecordError(err)
		if flag, ok := ctx.Value(spanErrMarkedKey{}).(*bool); ok && flag != nil {
			*flag = true
		}
	}
	Logger(ctx).ErrorContext(ctx, msg,
		"error_type", kind.String(),
		"error_message", err.Error(),
	)
}
