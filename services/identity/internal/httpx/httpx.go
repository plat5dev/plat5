package httpx

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"mime"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
)

const (
	DefaultListLimit = 50
	MaxListLimit     = 100
)

// IsJSON reports whether the request says its body is JSON: a Content-Type
// of application/json, with or without parameters such as charset.
func IsJSON(c fiber.Ctx) bool {
	mediaType, _, err := mime.ParseMediaType(string(c.Request().Header.ContentType()))
	return err == nil && mediaType == fiber.MIMEApplicationJSON
}

// Body decodes a required JSON body into out. A body not sent as
// application/json, an empty one, or one that isn't JSON is 400
// INVALID_REQUEST (docs/reference/errors.md).
func Body(c fiber.Ctx, out any) error {
	if !IsJSON(c) || len(c.Body()) == 0 {
		return errors.InvalidRequestError()
	}
	return c.Bind().Body(out)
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
		return nil, errors.FieldError(field, errors.FallbackValidation)
	}
	return &v, nil
}

// DecodeRequiredPatch decodes a non-nullable patch field into T, rejecting null or type mismatch with 422.
func DecodeRequiredPatch[T any](f PatchField, field string) (T, error) {
	var zero T
	if f.IsNull() {
		return zero, errors.FieldError(field, errors.FallbackValidation)
	}
	var v T
	if err := json.Unmarshal(f.Raw, &v); err != nil {
		return zero, errors.FieldError(field, errors.FallbackValidation)
	}
	return v, nil
}

// PathParam copies a route parameter. Fiber's param strings alias the request
// buffer, which is reused on the next request.
func PathParam(c fiber.Ctx, name string) string {
	return strings.Clone(c.Params(name))
}

// ParseListParams reads limit and starting_after, which must be an id
// (docs/reference/lists.md).
func ParseListParams(c fiber.Ctx) (limit int, startingAfter string, err error) {
	limit, err = ParseLimit(c)
	if err != nil {
		return 0, "", err
	}
	startingAfter = strings.TrimSpace(c.Query("starting_after"))
	if startingAfter != "" && !id.Valid(startingAfter) {
		return 0, "", errors.FieldError("starting_after", errors.FallbackValidation)
	}
	return limit, startingAfter, nil
}

// ParseLimit reads limit: default DefaultListLimit, over MaxListLimit clamped.
func ParseLimit(c fiber.Ctx) (int, error) {
	limit := DefaultListLimit
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, errors.FieldError("limit", errors.FallbackValidation)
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

// Logger returns the request-scoped logger from ctx (see middleware.RequestLogger).
func Logger(ctx context.Context) *zerolog.Logger {
	return zerolog.Ctx(ctx)
}

// LogError records span error state and logs.
func LogError(ctx context.Context, msg string, err error, kind errors.ErrorKind) {
	span := trace.SpanFromContext(ctx)
	if span.IsRecording() {
		span.SetStatus(codes.Error, msg)
		span.SetAttributes(
			attribute.String("error.type", kind.String()),
			attribute.String("error.message", err.Error()),
		)
		span.RecordError(err)
	}
	Logger(ctx).Error().
		Str("error_type", kind.String()).
		Str("error_message", err.Error()).
		Msg(msg)
}

// DBErr maps store sentinel errors to API errors.
// NotFound is the package sentinel to match (e.g. nodes.ErrNotFound); when it
// matches, Resource and ResourceID fill the API details.
type DBErr struct {
	NotFound   error
	Resource   string
	ResourceID interface{}
}

// MapDB maps store sentinels and *errors.ApiError through. Anything else is
// logged: Postgres unavailable is 503 SERVICE_UNAVAILABLE, the rest 500.
// NotFound always maps when the sentinel matches (Resource defaults to "resource").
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
