package errors

import (
	stderrors "errors"
	"testing"

	"github.com/gofiber/fiber/v3"
)

func TestFromErrorNeverTurnsAClientErrorInto500(t *testing.T) {
	for _, code := range []int{
		fiber.StatusUnsupportedMediaType,
		fiber.StatusUnprocessableEntity,
		fiber.StatusRequestHeaderFieldsTooLarge,
	} {
		got := FromError(fiber.NewError(code))
		if got.Status != fiber.StatusBadRequest || got.Code != "INVALID_REQUEST" {
			t.Errorf("fiber %d: got %d %s, want 400 INVALID_REQUEST", code, got.Status, got.Code)
		}
	}
	if got := FromError(fiber.NewError(fiber.StatusMethodNotAllowed)); got.Status != fiber.StatusMethodNotAllowed || got.Code != "METHOD_NOT_ALLOWED" {
		t.Errorf("fiber 405: got %d %s, want 405 METHOD_NOT_ALLOWED", got.Status, got.Code)
	}
	if got := FromError(fiber.ErrUnprocessableEntity); got.Status != fiber.StatusBadRequest {
		t.Errorf("Bind().Body's 422: got %d", got.Status)
	}
}

func TestFromErrorKeepsTheStatusesItKnows(t *testing.T) {
	for code, want := range map[int]string{
		fiber.StatusBadRequest:            "INVALID_REQUEST",
		fiber.StatusNotFound:              "NOT_FOUND",
		fiber.StatusMethodNotAllowed:      "METHOD_NOT_ALLOWED",
		fiber.StatusRequestEntityTooLarge: "PAYLOAD_TOO_LARGE",
		fiber.StatusServiceUnavailable:    "SERVICE_UNAVAILABLE",
	} {
		got := FromError(fiber.NewError(code))
		if got.Status != code || got.Code != want {
			t.Errorf("fiber %d: got %d %s, want %d %s", code, got.Status, got.Code, code, want)
		}
	}
	if got := FromError(fiber.NewError(fiber.StatusInternalServerError)); got.Status != 500 {
		t.Errorf("fiber 500: got %d", got.Status)
	}
	if got := FromError(stderrors.New("boom")); got.Status != 500 {
		t.Errorf("plain error: got %d", got.Status)
	}
}

func TestFromErrorBindErrors(t *testing.T) {
	if got := FromError(&fiber.BindError{Source: "body", Err: stderrors.New("unexpected EOF")}); got.Status != fiber.StatusBadRequest || got.Code != "INVALID_REQUEST" {
		t.Errorf("unreadable body: got %d %s", got.Status, got.Code)
	}
	if got := FromError(&fiber.BindError{Source: "body", Field: "display_name", Err: stderrors.New("wrong type")}); got.Status != fiber.StatusUnprocessableEntity {
		t.Errorf("wrong type: got %d %s", got.Status, got.Code)
	}
}

func TestCursorAheadErrorHasReasonDetails(t *testing.T) {
	got := CursorAheadError()
	if got.Status != fiber.StatusConflict || got.Code != CodeCursorAhead {
		t.Fatalf("got status=%d code=%q, want 409 %s", got.Status, got.Code, CodeCursorAhead)
	}
	details, ok := got.Details.(map[string]any)
	if !ok || details["reason"] != "ahead" {
		t.Fatalf("got details=%#v, want map[reason:ahead]", got.Details)
	}
}
