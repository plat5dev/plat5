package plat5http

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultLifecycleTimeout bounds each long-poll HTTP request to identity's
	// GET /internal/events endpoint (identity waits up to 25s before returning 204).
	DefaultLifecycleTimeout = 40 * time.Second

	// DefaultLifecycleRetryDelay is the wait between retries after transient errors.
	DefaultLifecycleRetryDelay = 5 * time.Second

	lifecycleEventsPath = "/internal/events"

	// maxLifecycleResponseBytes caps decoded 200 OK lifecycle response bodies.
	maxLifecycleResponseBytes int64 = 4 << 20

	// fastEmptyPollThreshold and fastEmptyPollBackoff guard FollowEvents against
	// tight spin loops when an upstream returns immediate 204 or empty 200.
	fastEmptyPollThreshold = time.Second
	fastEmptyPollBackoff   = 250 * time.Millisecond
)

// ErrCursorAhead indicates identity returned 409 CURSOR_AHEAD (cursor past head
// or mismatched Postgres timeline after restore). Readers should reset their
// persisted cursor and replay from the first event.
var ErrCursorAhead = errors.New("lifecycle cursor ahead or timeline mismatch")

// CursorAheadError wraps ErrCursorAhead with optional structured details from
// identity's 409 CURSOR_AHEAD response.
type CursorAheadError struct {
	Reason   string
	Timeline string
}

func (e *CursorAheadError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("lifecycle cursor reset required (%s)", e.Reason)
	}
	return ErrCursorAhead.Error()
}

func (e *CursorAheadError) Unwrap() error { return ErrCursorAhead }

// LifecycleHTTPError reports an unexpected non-2xx status from GET /internal/events.
type LifecycleHTTPError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *LifecycleHTTPError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("lifecycle log returned %d (%s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("lifecycle log returned %d", e.StatusCode)
}

// LifecycleEvent is one event from GET {IDENTITY_INTERNAL_URL}/internal/events.
type LifecycleEvent struct {
	ID              string `json:"id"`
	Type            string `json:"type"`
	Kind            string `json:"kind,omitempty"`
	NodeID          string `json:"node_id,omitempty"`
	ParentID        string `json:"parent_id,omitempty"`
	MemberID        string `json:"member_id,omitempty"`
	MemberType      string `json:"member_type,omitempty"`
	RootID          string `json:"root_id,omitempty"`
	UserID          string `json:"user_id,omitempty"`
	CreatorMemberID string `json:"creator_member_id,omitempty"`
	RequestID       string `json:"request_id,omitempty"`
	OccurredAt      string `json:"occurred_at"`
}

// LifecyclePage is the decoded response from a single GET /internal/events poll.
// On 204 No Content, Events is nil and HasMore is false.
type LifecyclePage struct {
	Events  []LifecycleEvent
	HasMore bool
}

// FetchEventsOptions configures a single FetchPage call.
type FetchEventsOptions struct {
	After string
	Types []string
	Limit int
}

// CursorResetInfo describes a 409 CURSOR_AHEAD reset event delivered to OnReset.
type CursorResetInfo struct {
	PreviousCursor string
	Reason         string
	Timeline       string
}

// FollowEventsOptions configures LifecycleClient.FollowEvents.
type FollowEventsOptions struct {
	// After is the initial opaque cursor (empty starts from the first event).
	After string
	// Types optionally filters events (e.g. []string{"node.purged", "user.deleted"}).
	Types []string
	// Limit optionally caps events per page (1..100; 0 uses server default).
	Limit int
	// RetryDelay is the wait before retrying after transient fetch or handler errors.
	// Defaults to DefaultLifecycleRetryDelay (5s) when <= 0.
	RetryDelay time.Duration
	// OnReset is called on 409 CURSOR_AHEAD before clearing the cursor and
	// replaying from the first event. Returning an error stops FollowEvents.
	OnReset func(ctx context.Context, info CursorResetInfo) error
	// OnError is optionally called on transient errors before sleeping RetryDelay.
	// Returning a non-nil error stops FollowEvents and returns that error.
	OnError func(ctx context.Context, err error) error
}

// LifecycleClient polls identity's internal lifecycle event log
// (GET {IDENTITY_INTERNAL_URL}/internal/events).
type LifecycleClient struct {
	eventsURL string
	client    *http.Client
}

// NewLifecycleClient creates a LifecycleClient targeting identityInternalURL.
// If httpClient is nil, a client with DefaultLifecycleTimeout (40s) is used.
// If httpClient is provided with Timeout == 0, a shallow copy with
// DefaultLifecycleTimeout is used so long-poll requests remain bounded.
func NewLifecycleClient(identityInternalURL string, httpClient *http.Client) *LifecycleClient {
	var client *http.Client
	if httpClient == nil {
		client = &http.Client{Timeout: DefaultLifecycleTimeout}
	} else {
		cp := *httpClient
		if cp.Timeout <= 0 {
			cp.Timeout = DefaultLifecycleTimeout
		}
		client = &cp
	}
	return &LifecycleClient{
		eventsURL: strings.TrimRight(strings.TrimSpace(identityInternalURL), "/") + lifecycleEventsPath,
		client:    client,
	}
}

// NewLifecycleClientFromEnv creates a LifecycleClient from IDENTITY_INTERNAL_URL.
func NewLifecycleClientFromEnv(httpClient *http.Client) (*LifecycleClient, error) {
	raw := strings.TrimSpace(os.Getenv("IDENTITY_INTERNAL_URL"))
	if raw == "" {
		return nil, errors.New("IDENTITY_INTERNAL_URL is required")
	}
	return NewLifecycleClient(raw, httpClient), nil
}

// Timeout returns the bounded HTTP request timeout configured on the client.
func (c *LifecycleClient) Timeout() time.Duration {
	return c.client.Timeout
}

// FetchPage performs one GET /internal/events request.
//   - 200 OK returns the decoded page.
//   - 204 No Content returns an empty page and nil error.
//   - 409 CURSOR_AHEAD returns *CursorAheadError (matching ErrCursorAhead).
func (c *LifecycleClient) FetchPage(ctx context.Context, opts FetchEventsOptions) (*LifecyclePage, error) {
	q := url.Values{}
	if opts.After != "" {
		q.Set("after", opts.After)
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if len(opts.Types) > 0 {
		q.Set("types", strings.Join(opts.Types, ","))
	}
	reqURL := c.eventsURL
	if encoded := q.Encode(); encoded != "" {
		reqURL += "?" + encoded
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()

	switch res.StatusCode {
	case http.StatusNoContent:
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1024))
		return &LifecyclePage{}, nil
	case http.StatusConflict:
		return nil, parseConflictError(res.Body)
	case http.StatusOK:
	default:
		return nil, parseHTTPError(res.StatusCode, res.Body)
	}

	var payload struct {
		Events  *[]LifecycleEvent `json:"events"`
		HasMore bool              `json:"has_more"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxLifecycleResponseBytes)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode lifecycle events: %w", err)
	}
	if payload.Events == nil {
		return nil, errors.New("lifecycle response missing events")
	}
	for i, ev := range *payload.Events {
		if strings.TrimSpace(ev.ID) == "" {
			return nil, fmt.Errorf("lifecycle response event[%d] missing id", i)
		}
	}
	return &LifecyclePage{
		Events:  *payload.Events,
		HasMore: payload.HasMore,
	}, nil
}

// FollowEvents long-polls GET /internal/events until ctx is canceled or a fatal
// callback error is returned.
//
// Behavior:
//   - 200 OK: invokes handler(ctx, events); advances cursor to the last event's
//     ID only after handler returns nil, then polls again immediately.
//   - 204 No Content / empty 200 OK: keeps the same cursor; if the poll returned
//     faster than 1s, sleeps up to 250ms (capped to RetryDelay) to prevent tight
//     spin loops.
//   - 409 CURSOR_AHEAD: calls opts.OnReset (if set), clears the cursor to "",
//     and replays from the first event (sleeping RetryDelay if the cursor was
//     already empty or on consecutive resets).
//   - Transient errors: calls opts.OnError (if set), sleeps opts.RetryDelay, and retries.
func (c *LifecycleClient) FollowEvents(
	ctx context.Context,
	opts FollowEventsOptions,
	handler func(context.Context, []LifecycleEvent) error,
) error {
	if handler == nil {
		return errors.New("lifecycle event handler is required")
	}
	retryDelay := opts.RetryDelay
	if retryDelay <= 0 {
		retryDelay = DefaultLifecycleRetryDelay
	}
	cursor := opts.After
	consecutiveResets := 0

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		pollStart := time.Now()
		page, err := c.FetchPage(ctx, FetchEventsOptions{
			After: cursor,
			Types: opts.Types,
			Limit: opts.Limit,
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var ahead *CursorAheadError
			if errors.As(err, &ahead) {
				prevCursor := cursor
				consecutiveResets++
				info := CursorResetInfo{
					PreviousCursor: prevCursor,
					Reason:         ahead.Reason,
					Timeline:       ahead.Timeline,
				}
				if opts.OnReset != nil {
					if rerr := opts.OnReset(ctx, info); rerr != nil {
						return rerr
					}
				}
				cursor = ""
				if prevCursor == "" || consecutiveResets > 1 {
					if !sleepContext(ctx, retryDelay) {
						return ctx.Err()
					}
				}
				continue
			}
			if opts.OnError != nil {
				if oerr := opts.OnError(ctx, err); oerr != nil {
					return oerr
				}
			}
			if !sleepContext(ctx, retryDelay) {
				return ctx.Err()
			}
			continue
		}

		if len(page.Events) == 0 {
			if time.Since(pollStart) < fastEmptyPollThreshold {
				backoff := fastEmptyPollBackoff
				if retryDelay < backoff {
					backoff = retryDelay
				}
				if !sleepContext(ctx, backoff) {
					return ctx.Err()
				}
			}
			continue
		}

		if err := handler(ctx, page.Events); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if opts.OnError != nil {
				if oerr := opts.OnError(ctx, err); oerr != nil {
					return oerr
				}
			}
			if !sleepContext(ctx, retryDelay) {
				return ctx.Err()
			}
			continue
		}

		consecutiveResets = 0
		if lastID := page.Events[len(page.Events)-1].ID; lastID != "" {
			cursor = lastID
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

type plat5ErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Details struct {
			Reason   string `json:"reason"`
			Timeline string `json:"timeline"`
		} `json:"details"`
	} `json:"error"`
}

func parseConflictError(body io.Reader) error {
	raw, _ := io.ReadAll(io.LimitReader(body, 4096))
	var env plat5ErrorEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && env.Error.Code != "" {
		if env.Error.Code == "CURSOR_AHEAD" {
			return &CursorAheadError{
				Reason:   env.Error.Details.Reason,
				Timeline: env.Error.Details.Timeline,
			}
		}
		return &LifecycleHTTPError{
			StatusCode: http.StatusConflict,
			Code:       env.Error.Code,
			Message:    env.Error.Message,
		}
	}
	return &LifecycleHTTPError{StatusCode: http.StatusConflict}
}

func parseHTTPError(status int, body io.Reader) error {
	raw, _ := io.ReadAll(io.LimitReader(body, 4096))
	var env plat5ErrorEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && env.Error.Code != "" {
		return &LifecycleHTTPError{
			StatusCode: status,
			Code:       env.Error.Code,
			Message:    env.Error.Message,
		}
	}
	return &LifecycleHTTPError{StatusCode: status}
}
