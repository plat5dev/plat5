// Package apierr defines Plat5's canonical API error envelope and error
// constructors shared across control-plane, identity, and audit.
package apierr

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// ErrorKind represents standard error categories for telemetry.
type ErrorKind string

// Closed set: auth, network, db, io, internal, validation.
const (
	KindAuth       ErrorKind = "auth"
	KindNetwork    ErrorKind = "network"
	KindDB         ErrorKind = "db"
	KindIO         ErrorKind = "io"
	KindInternal   ErrorKind = "internal"
	KindValidation ErrorKind = "validation"
)

func (k ErrorKind) String() string { return string(k) }

// FallbackValidation is used only when a caller supplies an empty validation message.
const FallbackValidation = "Invalid request parameters."

// APIError is a Plat5-standardized API error.
type APIError struct {
	Type    string
	Code    string
	Message string
	Details any
	Status  int
	Kind    ErrorKind
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Field is one validation field violation in details.fields.
type Field struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// Body is the JSON body inside Envelope.
type Body struct {
	Type      string  `json:"type"`
	Code      string  `json:"code"`
	Message   string  `json:"message"`
	RequestID *string `json:"request_id"`
	Details   any     `json:"details"`
}

// Envelope is the top-level JSON error response (`{"error": ...}`).
type Envelope struct {
	Error Body `json:"error"`
}

// Response builds the JSON Envelope for e, serializing empty requestID as null.
func (e *APIError) Response(requestID string) Envelope {
	env := Envelope{
		Error: Body{
			Type:    e.Type,
			Code:    e.Code,
			Message: e.Message,
			Details: e.Details,
		},
	}
	if requestID != "" {
		id := requestID
		env.Error.RequestID = &id
	}
	return env
}

// WriteHTTP writes e as a JSON Plat5 error envelope on a net/http ResponseWriter.
func WriteHTTP(w http.ResponseWriter, requestID string, e *APIError) {
	if e == nil {
		e = Internal()
	}
	w.Header().Set("Content-Type", "application/json")
	if e.Status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="plat5"`)
	}
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(e.Response(requestID))
}

// Validation builds a 422 VALIDATION_ERROR.
func Validation(message string, details any) *APIError {
	if message == "" {
		message = FallbackValidation
	}
	return &APIError{
		Type:    "invalid_request_error",
		Code:    "VALIDATION_ERROR",
		Message: message,
		Details: details,
		Status:  http.StatusUnprocessableEntity,
		Kind:    KindValidation,
	}
}

// ValidationFields builds a 422 VALIDATION_ERROR with details.fields.
func ValidationFields(message string, fields ...Field) *APIError {
	if message == "" {
		if len(fields) == 1 && fields[0].Message != "" {
			message = fields[0].Message
		} else {
			message = FallbackValidation
		}
	}
	return Validation(message, map[string]any{"fields": fields})
}

// FieldError builds a single-field 422 VALIDATION_ERROR.
func FieldError(path, message string) *APIError {
	if message == "" {
		message = fmt.Sprintf("invalid value for %s", path)
		if path == "" {
			message = FallbackValidation
		}
	}
	return ValidationFields(message, Field{Path: path, Message: message})
}

// InvalidRequest builds a 400 INVALID_REQUEST with an actionable message.
func InvalidRequest(message string) *APIError {
	if message == "" {
		message = "Malformed request."
	}
	return &APIError{
		Type:    "invalid_request_error",
		Code:    "INVALID_REQUEST",
		Message: message,
		Status:  http.StatusBadRequest,
		Kind:    KindValidation,
	}
}

// NotFound builds a 404 NOT_FOUND.
func NotFound(resource string, id any) *APIError {
	if resource == "" {
		resource = "resource"
	}
	return &APIError{
		Type:    "invalid_request_error",
		Code:    "NOT_FOUND",
		Message: "Resource not found.",
		Details: map[string]any{
			"resource": resource,
			"id":       id,
		},
		Status: http.StatusNotFound,
		Kind:   KindValidation,
	}
}

// MethodNotAllowed builds a 405 METHOD_NOT_ALLOWED.
func MethodNotAllowed() *APIError {
	return &APIError{
		Type:    "invalid_request_error",
		Code:    "METHOD_NOT_ALLOWED",
		Message: "Method not allowed.",
		Status:  http.StatusMethodNotAllowed,
		Kind:    KindValidation,
	}
}

// Forbidden builds a 403 FORBIDDEN.
func Forbidden(permission, resource string, resourceID any) *APIError {
	return &APIError{
		Type:    "invalid_request_error",
		Code:    "FORBIDDEN",
		Message: "You don't have permission to do that.",
		Details: map[string]any{
			"permission":  permission,
			"resource":    resource,
			"resource_id": resourceID,
		},
		Status: http.StatusForbidden,
		Kind:   KindAuth,
	}
}

// Conflict builds a 409 CONFLICT for unique/already-exists collisions.
func Conflict(message, field string, value any) *APIError {
	if message == "" {
		message = "Resource already exists."
	}
	return &APIError{
		Type:    "invalid_request_error",
		Code:    "CONFLICT",
		Message: message,
		Details: map[string]any{
			"field": field,
			"value": value,
		},
		Status: http.StatusConflict,
		Kind:   KindValidation,
	}
}

// State builds a 409 state-refusal error with a specific error code.
func State(code, message string, details any) *APIError {
	return &APIError{
		Type:    "invalid_request_error",
		Code:    code,
		Message: message,
		Details: details,
		Status:  http.StatusConflict,
		Kind:    KindValidation,
	}
}

// PayloadTooLarge builds a 413 PAYLOAD_TOO_LARGE carrying the real max_size_bytes.
func PayloadTooLarge(maxSizeBytes int64) *APIError {
	return &APIError{
		Type:    "invalid_request_error",
		Code:    "PAYLOAD_TOO_LARGE",
		Message: "Request body is too large.",
		Details: map[string]any{
			"max_size_bytes": maxSizeBytes,
		},
		Status: http.StatusRequestEntityTooLarge,
		Kind:   KindValidation,
	}
}

// Unauthorized builds a 401 UNAUTHORIZED.
func Unauthorized(reason string) *APIError {
	return &APIError{
		Type:    "invalid_request_error",
		Code:    "UNAUTHORIZED",
		Message: "Authentication required.",
		Details: map[string]any{
			"reason": reason,
		},
		Status: http.StatusUnauthorized,
		Kind:   KindAuth,
	}
}

// Internal builds a 500 INTERNAL_ERROR.
func Internal() *APIError {
	return &APIError{
		Type:    "api_error",
		Code:    "INTERNAL_ERROR",
		Message: "An unexpected error occurred.",
		Status:  http.StatusInternalServerError,
		Kind:    KindInternal,
	}
}

// ServiceUnavailable builds a 503 SERVICE_UNAVAILABLE.
func ServiceUnavailable() *APIError {
	return &APIError{
		Type:    "api_error",
		Code:    "SERVICE_UNAVAILABLE",
		Message: "Service temporarily unavailable.",
		Status:  http.StatusServiceUnavailable,
		Kind:    KindNetwork,
	}
}
