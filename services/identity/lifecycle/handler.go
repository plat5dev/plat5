package lifecycle

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

// LongPollWait is how long a read with nothing to answer waits for a newer
// event before answering 204.
const LongPollWait = 25 * time.Second

type eventStore interface {
	Head(ctx context.Context) (feedhead.Cursor, error)
	List(ctx context.Context, after feedhead.Cursor, limit int, types []string) ([]*Event, bool, error)
}

type Handler struct {
	store eventStore
	head  *feedhead.Head
	wait  time.Duration
}

// NewHandler serves the lifecycle log from store. When store has a Postgres
// pool, cross-replica LISTEN/NOTIFY wakeups on EventsNotifyChannel are enabled
// automatically (with non-fatal fallback to polling).
func NewHandler(store *Store, wait time.Duration) *Handler {
	head := feedhead.New()
	if store != nil && store.Pool() != nil {
		head.WithListen(store.Pool(), EventsNotifyChannel)
	}
	return &Handler{store: store, head: head, wait: wait}
}

// WithListen overrides the Postgres pool and LISTEN channel used by Follow.
func (h *Handler) WithListen(pool *pgxpool.Pool, channel string) *Handler {
	h.head.WithListen(pool, channel)
	return h
}

// Follow polls the visible log head every interval (and on local Notify calls)
// until ctx ends, waking waiting readers when it advances or resets.
func (h *Handler) Follow(ctx context.Context, interval time.Duration, log *slog.Logger) {
	h.head.Follow(ctx, h.store.Head, interval, log)
}

// Notify coalesces an immediate head refresh after a local lifecycle event commits.
func (h *Handler) Notify() {
	h.head.Notify()
}

// Close releases all waiting long-poll readers immediately during shutdown.
func (h *Handler) Close() {
	h.head.Close()
}

// EventResponse is one lifecycle event on GET /internal/events.
type EventResponse struct {
	ID              string  `json:"id"`
	Type            string  `json:"type"`
	Kind            *string `json:"kind,omitempty"`
	NodeID          *string `json:"node_id,omitempty"`
	ParentID        *string `json:"parent_id,omitempty"`
	CreatorMemberID *string `json:"creator_member_id,omitempty"`
	MemberID        *string `json:"member_id,omitempty"`
	MemberType      *string `json:"member_type,omitempty"`
	RootID          *string `json:"root_id,omitempty"`
	UserID          *string `json:"user_id,omitempty"`
	RequestID       *string `json:"request_id,omitempty"`
	OccurredAt      string  `json:"occurred_at"`
}

type ListResponse struct {
	Events  []EventResponse `json:"events"`
	HasMore bool            `json:"has_more"`
}

// Path is the lifecycle log's path on the internal port.
const Path = "/internal/events"

// List is GET /internal/events (lock-free Postgres 17 commit-visibility order).
func (h *Handler) List(c fiber.Ctx) error {
	ctx := c.Context()
	q, err := parseQuery(c)
	if err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, h.wait)
	defer cancel()
	for {
		epoch := h.head.AdvanceEpoch()
		head, err := h.store.Head(ctx)
		if err != nil {
			return httpx.MapDB(ctx, err, "failed to read the events head", httpx.DBErr{})
		}
		h.head.SyncIfEpoch(head, epoch)
		if !q.after.IsZero() {
			if q.after.Timeline != head.Timeline {
				return errors.CursorTimelineMismatchError(head.Timeline)
			}
			if q.after.Compare(head) > 0 {
				return errors.CursorAheadError()
			}
		}
		events, more, err := h.store.List(ctx, q.after, q.limit, q.types)
		if err != nil {
			return httpx.MapDB(ctx, err, "failed to list events", httpx.DBErr{})
		}
		if len(events) > 0 {
			c.Set("Cache-Control", "no-store")
			return c.JSON(response(events, more))
		}
		if !h.head.WaitPast(wait, head) {
			return c.SendStatus(fiber.StatusNoContent)
		}
	}
}

func response(events []*Event, more bool) ListResponse {
	out := ListResponse{Events: make([]EventResponse, 0, len(events)), HasMore: more}
	for _, e := range events {
		var reqID *string
		if e.RequestID != nil && *e.RequestID != "" {
			reqID = e.RequestID
		}
		out.Events = append(out.Events, EventResponse{
			ID:              e.Cursor.String(),
			Type:            e.Type,
			Kind:            e.Kind,
			NodeID:          e.NodeID,
			ParentID:        e.ParentID,
			CreatorMemberID: e.CreatorMemberID,
			MemberID:        e.MemberID,
			MemberType:      e.MemberType,
			RootID:          e.RootID,
			UserID:          e.UserID,
			RequestID:       reqID,
			OccurredAt:      httpx.FormatTime(e.OccurredAt),
		})
	}
	return out
}

type query struct {
	after feedhead.Cursor
	limit int
	types []string
}

func parseQuery(c fiber.Ctx) (query, error) {
	var q query
	limit, err := httpx.ParseLimit(c)
	if err != nil {
		return q, err
	}
	q.limit = limit
	args := c.Request().URI().QueryArgs()
	if args.Has("after") {
		cur, err := feedhead.ParseCursor(strings.TrimSpace(string(args.Peek("after"))))
		if err != nil {
			return q, errors.FieldError("after", "after must be a valid opaque cursor returned by a previous events response.")
		}
		q.after = cur
	}
	if args.Has("types") {
		for _, t := range strings.Split(string(args.Peek("types")), ",") {
			if !slices.Contains(Types, t) {
				return q, errors.FieldError("types", "types must be a comma-separated list of lifecycle event types.")
			}
			q.types = append(q.types, t)
		}
	}
	return q, nil
}
