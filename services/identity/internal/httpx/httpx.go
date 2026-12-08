package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
)

const (
	DefaultListLimit   = 50
	MaxListLimit       = 100
	PublicMaxBodyBytes = errors.PublicMaxBodyBytes
	MaxBodyBytes       = errors.DefaultMaxBodyBytes
)

type (
	loggerKey        struct{}
	requestIDKey     struct{}
	spanErrMarkedKey struct{}
)

// IsJSON reports whether the request says its body is JSON: a Content-Type
// of application/json, with or without parameters such as charset.
func IsJSON(c fiber.Ctx) bool {
	mediaType, _, err := mime.ParseMediaType(string(c.Request().Header.ContentType()))
	return err == nil && mediaType == fiber.MIMEApplicationJSON
}

// Body decodes a required JSON body into out, rejecting unknown fields and
// trailing JSON values. A body not sent as application/json, an empty one, or
// malformed JSON is 400 INVALID_REQUEST; field type/unknown-field errors are 422.
func Body(c fiber.Ctx, out any) error {
	return decodeJSONBody(c, out, true)
}

// InternalBody decodes a required JSON body on internal service-to-service
// routes, ignoring unknown fields for forward-compatible rolling upgrades (B-1).
func InternalBody(c fiber.Ctx, out any) error {
	return decodeJSONBody(c, out, false)
}

func decodeJSONBody(c fiber.Ctx, out any, disallowUnknown bool) error {
	raw := c.Body()
	if !IsJSON(c) || len(raw) == 0 {
		return errors.InvalidRequestError()
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(out); err != nil {
		return mapJSONDecodeError(err)
	}
	// Reject trailing garbage after the root JSON value.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.InvalidRequestMessage("Request body must contain a single JSON object.")
	}
	return nil
}

func mapJSONDecodeError(err error) error {
	var typeErr *json.UnmarshalTypeError
	if stderrors.As(err, &typeErr) {
		if typeErr.Field != "" {
			return errors.FieldError(typeErr.Field, fmt.Sprintf("Invalid type for %s.", typeErr.Field))
		}
		return errors.InvalidRequestMessage("Request body must be a JSON object.")
	}
	const unknownPrefix = "json: unknown field "
	if msg := err.Error(); strings.HasPrefix(msg, unknownPrefix) {
		field := strings.Trim(strings.TrimPrefix(msg, unknownPrefix), `"`)
		return errors.FieldError(field, fmt.Sprintf("Unknown field %q.", field))
	}
	return errors.InvalidRequestMessage("Request body must be valid JSON.")
}

// OptionalBody is Body for a route whose body may be left out: an empty body
// leaves out as it is, whatever the Content-Type.
func OptionalBody(c fiber.Ctx, out any) error {
	if len(c.Body()) == 0 {
		return nil
	}
	return Body(c, out)
}

// PatchField captures a JSON field that distinguishes omitted, null, and a value.
// UnmarshalJSON never fails so invalid types are reported as 422 field errors.
type PatchField struct {
	Set bool
	Raw json.RawMessage
}

func (f *PatchField) UnmarshalJSON(data []byte) error {
	f.Set = true
	f.Raw = append(f.Raw[:0], data...)
	return nil
}

// IsNull reports whether the field was explicitly sent as JSON null.
func (f PatchField) IsNull() bool {
	return f.Set && strings.TrimSpace(string(f.Raw)) == "null"
}

// DecodePatch decodes f into *T (nil when JSON null), returning a 422 field error on mismatch.
func DecodePatch[T any](f PatchField, field string) (*T, error) {
	if f.IsNull() {
		return nil, nil
	}
	var v T
	if err := json.Unmarshal(f.Raw, &v); err != nil {
		return nil, errors.FieldError(field, fmt.Sprintf("Invalid value for %s.", field))
	}
	return &v, nil
}

// DecodeRequiredPatch decodes a non-nullable patch field into T, rejecting null or type mismatch with 422.
func DecodeRequiredPatch[T any](f PatchField, field string) (T, error) {
	var zero T
	if f.IsNull() {
		return zero, errors.FieldError(field, fmt.Sprintf("%s cannot be null.", field))
	}
	var v T
	if err := json.Unmarshal(f.Raw, &v); err != nil {
		return zero, errors.FieldError(field, fmt.Sprintf("Invalid value for %s.", field))
	}
	return v, nil
}

// PathParam copies a route parameter. Fiber's param strings alias the request
// buffer, which is reused on the next request.
func PathParam(c fiber.Ctx, name string) string {
	return strings.Clone(c.Params(name))
}

// ParseListParams reads limit and starting_after, which must be an id.
func ParseListParams(c fiber.Ctx) (limit int, startingAfter string, err error) {
	limit, err = ParseLimit(c)
	if err != nil {
		return 0, "", err
	}
	startingAfter = strings.TrimSpace(c.Query("starting_after"))
	if startingAfter != "" && !id.Valid(startingAfter) {
		return 0, "", errors.FieldError("starting_after", "starting_after must be a valid ULID.")
	}
	return limit, startingAfter, nil
}

// ParseLimit reads limit: default DefaultListLimit, over MaxListLimit clamped.
func ParseLimit(c fiber.Ctx) (int, error) {
	limit := DefaultListLimit
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, errors.FieldError("limit", "limit must be a positive integer.")
		}
		limit = n
	}
	if limit > MaxListLimit {
		limit = MaxListLimit
	}
	return limit, nil
}

func FormatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func FormatTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := FormatTime(*t)
	return &s
}

// ParseExpiry reads optional expires_at (RFC 3339 or null) and expires_in
// (duration string like 7d), mutually exclusive. Returns set=true when either
// field was sent.
func ParseExpiry(expiresAt, expiresIn PatchField, now time.Time, parseDuration func(string) (time.Duration, error)) (set bool, val *time.Time, err error) {
	if expiresAt.Set && expiresIn.Set {
		return false, nil, errors.FieldError("expires_in", "Send either expires_at or expires_in, not both.")
	}
	if !expiresAt.Set && !expiresIn.Set {
		return false, nil, nil
	}
	if expiresAt.Set {
		if expiresAt.IsNull() {
			return true, nil, nil
		}
		var raw string
		if err := json.Unmarshal(expiresAt.Raw, &raw); err != nil {
			return false, nil, errors.FieldError("expires_at", "Must be an RFC 3339 timestamp in the future.")
		}
		t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw))
		if err != nil || !t.After(now) {
			return false, nil, errors.FieldError("expires_at", "Must be an RFC 3339 timestamp in the future.")
		}
		utc := t.UTC()
		return true, &utc, nil
	}
	if expiresIn.IsNull() {
		return false, nil, errors.FieldError("expires_in", "Must be a positive duration such as 1h or 7d.")
	}
	var raw string
	if err := json.Unmarshal(expiresIn.Raw, &raw); err != nil || strings.TrimSpace(raw) == "" {
		return false, nil, errors.FieldError("expires_in", "Must be a positive duration such as 1h or 7d.")
	}
	d, err := parseDuration(strings.TrimSpace(raw))
	if err != nil || d < time.Second {
		return false, nil, errors.FieldError("expires_in", "Must be a positive duration such as 1h or 7d.")
	}
	utc := now.UTC().Add(d)
	return true, &utc, nil
}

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

// WithRequestID stores the inbound X-Request-ID in ctx so outbound calls
// (such as AuthZEN PDP requests) can propagate it.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	if requestID == "" {
		return ctx
	}
	return context.WithValue(ctx, requestIDKey{}, requestID)
}

// RequestID retrieves the inbound X-Request-ID from ctx, if present.
func RequestID(ctx context.Context) string {
	if v, ok := ctx.Value(requestIDKey{}).(string); ok {
		return v
	}
	return ""
}

// WithSpanErrorFlag attaches a mutable flag so RequestLogger does not clobber a
// more specific error.type already recorded on the active span.
func WithSpanErrorFlag(ctx context.Context) (context.Context, *bool) {
	recorded := false
	return context.WithValue(ctx, spanErrMarkedKey{}, &recorded), &recorded
}

// LogError records span error state and emits a structured slog error line.
func LogError(ctx context.Context, msg string, err error, kind errors.ErrorKind) {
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

// DBErr maps store sentinel errors to API errors.
type DBErr struct {
	NotFound   error
	Resource   string
	ResourceID any
}

// MapDB maps store sentinels and *errors.ApiError through. Anything else is
// logged: Postgres unavailable is 503 SERVICE_UNAVAILABLE, the rest 500.
func MapDB(ctx context.Context, err error, msg string, m DBErr) error {
	if err == nil {
		return nil
	}
	var apiErr *errors.ApiError
	if stderrors.As(err, &apiErr) {
		return apiErr
	}
	if m.NotFound != nil && stderrors.Is(err, m.NotFound) {
		resource := m.Resource
		if resource == "" {
			resource = "resource"
		}
		return errors.NotFoundError(resource, m.ResourceID)
	}
	LogError(ctx, msg, err, errors.KindDB)
	if dbx.Unavailable(err) {
		return errors.ServiceUnavailableError()
	}
	return errors.InternalError()
}
