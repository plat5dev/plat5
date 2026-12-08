package errors

import (
	"fmt"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/internal/svc/apierr"
	"github.com/plat5dev/plat5/internal/svc/apierr/fibererr"
)

// ErrorKind represents standard error categories for telemetry.
type ErrorKind = apierr.ErrorKind

// Closed set: auth, network, db, io, internal, validation.
const (
	KindAuth       = apierr.KindAuth
	KindNetwork    = apierr.KindNetwork
	KindDB         = apierr.KindDB
	KindIO         = apierr.KindIO
	KindInternal   = apierr.KindInternal
	KindValidation = apierr.KindValidation
)

// ApiError is a Plat5-standardized API error (aliased to shared apierr.APIError).
type ApiError = apierr.APIError

// Field is one validation field violation in details.fields.
type Field = apierr.Field

// FallbackValidation is used only when a caller supplies an empty validation message.
const FallbackValidation = apierr.FallbackValidation

// DefaultMaxBodyBytes is used on internal routes and as the fallback for FromError/FiberErrorHandler.
// PublicMaxBodyBytes aligns the public API Fiber BodyLimit with gateway's 64 KiB Content-Digest buffer.
const (
	PublicMaxBodyBytes  = 64 << 10
	DefaultMaxBodyBytes = 1 << 20
)

func ValidationError(message string, details any) *ApiError {
	return apierr.Validation(message, details)
}

func InvalidRequestError() *ApiError {
	return apierr.InvalidRequest("Malformed request.")
}

// InvalidRequestMessage is INVALID_REQUEST with a message saying what's wrong.
func InvalidRequestMessage(message string) *ApiError {
	return apierr.InvalidRequest(message)
}

func FieldError(path, message string) *ApiError {
	return apierr.FieldError(path, message)
}

func ValidationFields(message string, fields ...Field) *ApiError {
	return apierr.ValidationFields(message, fields...)
}

func NotFoundError(resource string, id any) *ApiError {
	return apierr.NotFound(resource, id)
}

func ForbiddenError(permission, resource string, resourceID any) *ApiError {
	return apierr.Forbidden(permission, resource, resourceID)
}

func ConflictError(message, field string, value any) *ApiError {
	return apierr.Conflict(message, field, value)
}

// StateError is a 409 whose code names the state that refuses the request.
func StateError(code, message string, details any) *ApiError {
	return apierr.State(code, message, details)
}

// The 403/409 codes for identity state refusals.
const (
	CodeParentDeleted       = "PARENT_DELETED"
	CodeGraceExpired        = "GRACE_EXPIRED"
	CodeNodePurged          = "NODE_PURGED"
	CodeSlugNotReleasable   = "SLUG_NOT_RELEASABLE"
	CodeInviteNotRedeemable = "INVITE_NOT_REDEEMABLE"
	CodeInviteEmailMismatch = "INVITE_EMAIL_MISMATCH"
	CodeCursorAhead         = "CURSOR_AHEAD"
	CodeKeyRevoked          = "KEY_REVOKED"
	CodeLastIdPLink         = "LAST_IDP_LINK"
)

// InviteEmailMismatchError: redeeming an email-bound invite with a user whose
// verified email doesn't match (or is absent).
func InviteEmailMismatchError() *ApiError {
	return &ApiError{
		Type:    "invalid_request_error",
		Code:    CodeInviteEmailMismatch,
		Message: "This invite was issued for a different email address.",
		Details: nil,
		Status:  fiber.StatusForbidden,
		Kind:    KindAuth,
	}
}

func ParentDeletedError(parentKind, parentID string) *ApiError {
	return StateError(CodeParentDeleted, fmt.Sprintf("Restore the %s first.", parentKind),
		map[string]any{"parent_id": parentID})
}

func GraceExpiredError() *ApiError {
	return StateError(CodeGraceExpired, "This can no longer be restored.", nil)
}

func NodePurgedError(kind string) *ApiError {
	return StateError(CodeNodePurged, fmt.Sprintf("This %s was permanently deleted.", kind), nil)
}

func SlugNotReleasableError() *ApiError {
	return StateError(CodeSlugNotReleasable, "Only a purged root's slug can be released.", nil)
}

func InviteNotRedeemableError(message, reason string) *ApiError {
	return StateError(CodeInviteNotRedeemable, message, map[string]any{"reason": reason})
}

func CursorAheadError() *ApiError {
	return StateError(CodeCursorAhead, "The log has no event at this cursor. Read from its first event.", map[string]any{"reason": "ahead"})
}

func CursorTimelineMismatchError(timeline string) *ApiError {
	return StateError(CodeCursorAhead,
		"Cursor timeline does not match the current database timeline (the database may have been restored or reset).",
		map[string]any{"reason": "timeline_mismatch", "timeline": timeline},
	)
}

func KeyRevokedError() *ApiError {
	return StateError(CodeKeyRevoked, "A revoked key can't be changed.", nil)
}

// LastIdPLinkError refuses deleting the user's sole remaining IdP link so the
// account cannot become permanently orphaned.
func LastIdPLinkError() *ApiError {
	return StateError(CodeLastIdPLink, "Cannot remove the user's last identity provider link.", nil)
}

func PayloadTooLargeError(maxSizeBytes int64) *ApiError {
	return apierr.PayloadTooLarge(maxSizeBytes)
}

func UnauthorizedError(reason string) *ApiError {
	return apierr.Unauthorized(reason)
}

func InternalError() *ApiError {
	return apierr.Internal()
}

func ServiceUnavailableError() *ApiError {
	return apierr.ServiceUnavailable()
}

// FromError maps any handler error (including wrapped errors) to an *ApiError.
func FromError(err error) *ApiError {
	return fibererr.FromError(err, DefaultMaxBodyBytes)
}

// FiberErrorHandler is Fiber's top-level JSON error handler for identity.
func FiberErrorHandler(c fiber.Ctx, err error) error {
	return fibererr.Handler(DefaultMaxBodyBytes)(c, err)
}

// FiberErrorHandlerWithLimit returns a Fiber JSON error handler reporting maxBodyBytes on 413.
func FiberErrorHandlerWithLimit(maxBodyBytes int64) fiber.ErrorHandler {
	return fibererr.Handler(maxBodyBytes)
}
