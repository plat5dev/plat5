package events

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/audit/internal/dbx"
	"github.com/plat5dev/plat5/audit/internal/httpx"
	"github.com/plat5dev/plat5/audit/internal/id"
	"github.com/plat5dev/plat5/audit/metrics"
	"github.com/plat5dev/plat5/internal/svc/apierr"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

const (
	// ExportPath is the internal deployment-wide SIEM / WORM export feed.
	ExportPath = "/internal/events"
	// LongPollWait bounds how long GET /internal/events waits before returning 204.
	LongPollWait = 25 * time.Second
	// PollInterval is how often Follow polls Postgres when no local wakeup occurs.
	PollInterval = feedhead.DefaultPollInterval

	defaultExportLimit = 100
	maxExportLimit     = 1000
	maxTextLen         = 1024
)

type store interface {
	CreateIntent(ctx context.Context, in *Intent, final *Outcome) (bool, error)
	RecordServiceEvent(ctx context.Context, in *Intent, out *Outcome) (string, bool, error)
	ApplyOutcome(ctx context.Context, requestID string, out *Outcome) (string, error)
	List(ctx context.Context, f Filter) ([]*Event, bool, error)
	ExportHead(ctx context.Context) (feedhead.Cursor, error)
	ExportPage(ctx context.Context, after feedhead.Cursor, limit int) (ExportPageResult, error)
}

type Handler struct {
	store store
	head  *feedhead.Head
	wait  time.Duration
}

func NewHandler(s *Store, wait time.Duration) *Handler {
	head := feedhead.New()
	if s != nil && s.Pool() != nil {
		head.WithListen(s.Pool(), ExportNotifyChannel)
	}
	h := &Handler{store: s, head: head, wait: wait}
	if s != nil {
		s.WithExportNotifier(h.Notify)
	}
	return h
}

// WithListen overrides the Postgres pool and LISTEN channel used by Follow.
func (h *Handler) WithListen(pool *pgxpool.Pool, channel string) *Handler {
	h.head.WithListen(pool, channel)
	return h
}

// Follow polls the visible export head every interval (and on local commits)
// until ctx ends, waking long-poll readers on writes and releasing them on shutdown.
func (h *Handler) Follow(ctx context.Context, interval time.Duration, log *slog.Logger) {
	h.head.Follow(ctx, h.store.ExportHead, interval, log)
}

// Notify coalesces an immediate export-head poll after a local finalized commit.
func (h *Handler) Notify() {
	h.head.Notify()
}

// Close releases all waiting long-poll readers immediately during shutdown.
func (h *Handler) Close() {
	h.head.Close()
}

// MountInternal registers the gateway and opt-in service outbox write routes on
// a router scoped under /internal. The deployment-wide export feed (ExportPath)
// is mounted separately off traces and request metrics.
func (h *Handler) MountInternal(router fiber.Router) {
	router.Post("/events", h.PostEvent)
	router.Put("/events/:request_id", h.PutIntent)
	router.Patch("/events/:request_id", h.PatchOutcome)
}

// MountPublic registers the reads. Declarative audit: true in plat5.yml
// publishes node logs (when tenancy is configured) and /user/audit-events.
// /resources/:type/:id/audit-events is mounted on audit's service port for
// explicit operator/customer routing.
func (h *Handler) MountPublic(router fiber.Router) {
	router.Get("/nodes/:node_id/audit-events", h.ListNode)
	router.Get("/users/:user_id/audit-events", h.ListUser)
	router.Get("/resources/:type/:id/audit-events", h.ListResource)
}

// PostEvent ingests an opt-in transactional outbox or background-job audit
// event (Contract 7). Writes are idempotent on idempotency_key within ±1 day.
func (h *Handler) PostEvent(c fiber.Ctx) error {
	in, out, err := ParseServiceEvent(c.Body())
	if err != nil {
		return err
	}
	eventID, created, err := h.store.RecordServiceEvent(c.Context(), in, out)
	if err != nil {
		return dbError(c.Context(), "record service audit event", err)
	}
	if !created {
		metrics.RecordServiceEvent(metrics.IntentExisting)
		return c.Status(fiber.StatusOK).JSON(fiber.Map{"id": eventID})
	}
	metrics.RecordServiceEvent(metrics.IntentCreated)
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"id": eventID})
}

// PutIntent creates the event, pending or, for a gateway refusal, final. An
// existing one is left alone.
func (h *Handler) PutIntent(c fiber.Ctx) error {
	in, final, err := ParseIntent(httpx.PathParam(c, "request_id"), c.Body())
	if err != nil {
		return err
	}
	created, err := h.store.CreateIntent(c.Context(), in, final)
	if err != nil {
		return dbError(c.Context(), "create audit intent", err)
	}
	if !created {
		metrics.RecordIntent(metrics.IntentExisting)
		return c.SendStatus(fiber.StatusOK)
	}
	metrics.RecordIntent(metrics.IntentCreated)
	return c.SendStatus(fiber.StatusCreated)
}

// PatchOutcome applies the outcome once. A final event is left unchanged.
func (h *Handler) PatchOutcome(c fiber.Ctx) error {
	requestID := httpx.PathParam(c, "request_id")
	out, err := ParseOutcome(requestID, c.Body())
	if err != nil {
		return err
	}
	result, err := h.store.ApplyOutcome(c.Context(), requestID, out)
	if stderrors.Is(err, ErrNotFound) {
		metrics.RecordOutcome(metrics.OutcomeNotFound)
		return apierr.NotFound("audit_event", requestID)
	}
	if err != nil {
		return dbError(c.Context(), "apply audit outcome", err)
	}
	metrics.RecordOutcome(result)
	return c.SendStatus(fiber.StatusNoContent)
}

type listResponse struct {
	AuditEvents []eventResponse `json:"audit_events"`
	HasMore     bool            `json:"has_more"`
}

type exportEventResponse struct {
	Seq string `json:"seq"`
	eventResponse
}

type exportResponse struct {
	AuditEvents []exportEventResponse `json:"audit_events"`
	HasMore     bool                  `json:"has_more"`
}

type eventResponse struct {
	ID            string            `json:"id"`
	OccurredAt    string            `json:"occurred_at"`
	Source        string            `json:"source"`
	RequestID     *string           `json:"request_id"`
	Action        *string           `json:"action"`
	RootID        *string           `json:"root_id"`
	Nodes         []Node            `json:"nodes"`
	Actor         Actor             `json:"actor"`
	Service       string            `json:"service"`
	Method        *string           `json:"method"`
	Route         *string           `json:"route"`
	Params        map[string]string `json:"params"`
	IP            *string           `json:"ip"`
	UserAgent     *string           `json:"user_agent"`
	Outcome       string            `json:"outcome"`
	Status        *int              `json:"status"`
	Details       json.RawMessage   `json:"details"`
	CreatedID     *string           `json:"created_id"`
	Resource      *string           `json:"resource"`
	NamedNodeIDs  []string          `json:"named_node_ids"`
	NamedMemberID *string           `json:"named_member_id"`
}

func toResponse(e *Event) eventResponse {
	source := e.Source
	if source == "" {
		source = SourceGateway
	}
	actor := e.Actor
	if actor.Type == "" {
		switch {
		case actor.MemberID != nil:
			actor.Type = ActorMember
		case actor.UserID != nil:
			actor.Type = ActorUser
		default:
			actor.Type = ActorSystem
		}
	}
	nodes := e.Nodes
	if nodes == nil {
		nodes = []Node{}
	}
	params := e.Params
	if params == nil {
		params = map[string]string{}
	}
	details := e.Details
	if details == nil {
		details = json.RawMessage("null")
	}
	named := e.NamedNodeIDs
	if named == nil {
		named = []string{}
	}
	return eventResponse{
		ID:            e.ID,
		OccurredAt:    e.OccurredAt.UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		Source:        source,
		RequestID:     e.RequestID,
		Action:        e.Action,
		RootID:        e.RootID,
		Nodes:         nodes,
		Actor:         actor,
		Service:       e.Service,
		Method:        e.Method,
		Route:         e.Route,
		Params:        params,
		IP:            e.IP,
		UserAgent:     e.UserAgent,
		Outcome:       e.Outcome.Outcome,
		Status:        e.Status,
		Details:       details,
		CreatedID:     e.CreatedID,
		Resource:      e.Resource,
		NamedNodeIDs:  named,
		NamedMemberID: e.NamedMemberID,
	}
}

// ListNode is one page of a node's log, newest first: the events on it and
// below it, those that named it, and the one that created it.
func (h *Handler) ListNode(c fiber.Ctx) error {
	nodeID := httpx.PathParam(c, "node_id")
	if !id.Valid(nodeID) {
		return apierr.FieldError("node_id", "node_id must be a valid canonical lowercase ULID")
	}
	f, err := parseFilter(c)
	if err != nil {
		return err
	}
	f.Log, f.NodeRead = NodeLogKey(nodeID), true
	return h.list(c, f)
}

// ListUser is one page of a person's own log, their user routes' events,
// newest first.
func (h *Handler) ListUser(c fiber.Ctx) error {
	userID := httpx.PathParam(c, "user_id")
	if userID == "" || len(userID) > maxNodeFieldLen || strings.ContainsRune(userID, ':') || !visibleASCII(userID) {
		return apierr.FieldError("user_id", "user_id must be a valid user identifier")
	}
	f, err := parseFilter(c)
	if err != nil {
		return err
	}
	f.Log = UserLogKey(userID)
	return h.list(c, f)
}

// ListResource is one page of a `<type>:<id>` resource's log, newest first.
func (h *Handler) ListResource(c fiber.Ctx) error {
	resType := httpx.PathParam(c, "type")
	if !validResourceType(resType) {
		return apierr.FieldError("type", "type must be 1 to 64 printable non-whitespace ASCII characters without '/' or ':'")
	}
	resID := httpx.PathParam(c, "id")
	if !validResourceID(resID) {
		return apierr.FieldError("id", "id must be 1 to 256 printable non-whitespace ASCII characters without '/'")
	}
	f, err := parseFilter(c)
	if err != nil {
		return err
	}
	f.Log = ResourceLogKey(resType + ":" + resID)
	return h.list(c, f)
}

func (h *Handler) list(c fiber.Ctx, f Filter) error {
	list, hasMore, err := h.store.List(c.Context(), f)
	if err != nil {
		return dbError(c.Context(), "list audit events", err)
	}
	resp := listResponse{AuditEvents: make([]eventResponse, 0, len(list)), HasMore: hasMore}
	for _, e := range list {
		resp.AuditEvents = append(resp.AuditEvents, toResponse(e))
	}
	return c.JSON(resp)
}

// Export is GET /internal/events: deployment-wide finalized audit events in
// commit-visibility order for SIEM / WORM archival (P4-1, B-2).
// Long-polls up to h.wait and answers 204 when no newer event commits.
func (h *Handler) Export(c fiber.Ctx) error {
	ctx := c.Context()
	after, limit, err := parseExportQuery(c)
	if err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, h.wait)
	defer cancel()
	for {
		epoch := h.head.AdvanceEpoch()
		page, err := h.store.ExportPage(ctx, after, limit)
		if err != nil {
			return dbError(ctx, "export audit events", err)
		}
		st := page.Status
		h.head.SyncIfEpoch(st.Head, epoch)
		if !after.IsZero() {
			if after.Timeline != st.Head.Timeline {
				return apierr.State("CURSOR_AHEAD",
					"Cursor timeline does not match the current database timeline (the database may have been restored or reset).",
					map[string]any{"reason": "timeline_mismatch", "timeline": st.Head.Timeline},
				)
			}
			if after.Compare(st.Head) > 0 {
				return apierr.State("CURSOR_AHEAD",
					"Cursor is ahead of the audit export log.",
					map[string]any{"reason": "ahead"},
				)
			}
			if !st.PrunedCursor.IsZero() && after.Compare(st.PrunedCursor) < 0 {
				details := map[string]any{"reason": "pruned"}
				if st.PrunedThrough != nil {
					details["pruned_through"] = st.PrunedThrough.UTC().Format(time.RFC3339)
				}
				return apierr.State("CURSOR_AHEAD",
					"Cursor points to audit history that has already been pruned.",
					details,
				)
			}
		}

		if len(page.Events) > 0 {
			resp := exportResponse{
				AuditEvents: make([]exportEventResponse, 0, len(page.Events)),
				HasMore:     page.HasMore,
			}
			for _, e := range page.Events {
				resp.AuditEvents = append(resp.AuditEvents, exportEventResponse{
					Seq:           e.ExportCursor.String(),
					eventResponse: toResponse(e),
				})
			}
			c.Set("Cache-Control", "no-store")
			return c.JSON(resp)
		}
		if !h.head.WaitPast(wait, st.Head) {
			return c.SendStatus(fiber.StatusNoContent)
		}
	}
}

func parseExportQuery(c fiber.Ctx) (feedhead.Cursor, int, error) {
	var after feedhead.Cursor
	limit := defaultExportLimit
	var bad fieldErrs
	seen := map[string]bool{}

	for k, v := range c.Request().URI().QueryArgs().All() {
		key, value := string(k), strings.TrimSpace(string(v))
		if seen[key] {
			bad.add(key, fmt.Sprintf("duplicate query parameter %q", key))
			continue
		}
		seen[key] = true
		switch key {
		case "after":
			cur, err := feedhead.ParseCursor(value)
			if err != nil {
				bad.add(key, "after must be a valid opaque cursor returned by a previous export response")
				continue
			}
			after = cur
		case "limit":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 {
				bad.add(key, "limit must be a positive integer")
				continue
			}
			limit = min(n, maxExportLimit)
		default:
			bad.add(key, fmt.Sprintf("unknown query parameter %q", key))
		}
	}
	if err := bad.err(); err != nil {
		return feedhead.Cursor{}, 0, err
	}
	return after, limit, nil
}

func dbError(ctx context.Context, msg string, err error) error {
	httpx.LogError(ctx, msg, err, apierr.KindDB)
	if dbx.Unavailable(err) {
		return apierr.ServiceUnavailable()
	}
	return apierr.Internal()
}

// parseFilter reads the list query. Unknown, repeated, or malformed params are 422.
func parseFilter(c fiber.Ctx) (Filter, error) {
	f := Filter{Limit: httpx.DefaultListLimit}
	var bad fieldErrs
	seen := map[string]bool{}

	for k, v := range c.Request().URI().QueryArgs().All() {
		key, value := string(k), strings.TrimSpace(string(v))
		if seen[key] {
			bad.add(key, fmt.Sprintf("duplicate query parameter %q", key))
			continue
		}
		seen[key] = true

		if name, ok := paramFilterName(key); ok {
			if !validParamName(name) || value == "" || len(value) > maxTextLen || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
				bad.add(key, "params filter must name an alphanumeric/underscore route param with a non-empty UTF-8 value")
				continue
			}
			if f.Params == nil {
				f.Params = map[string]string{}
			}
			f.Params[name] = value
			continue
		}

		switch key {
		case "limit":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 {
				bad.add(key, "limit must be a positive integer")
				continue
			}
			f.Limit = min(n, httpx.MaxListLimit)
		case "starting_after":
			if !id.Valid(value) {
				bad.add(key, "starting_after must be a valid audit event ID")
				continue
			}
			f.StartingAfter = value
		case "source":
			if value != SourceGateway && value != SourceService {
				bad.add(key, "source must be 'gateway' or 'service'")
				continue
			}
			f.Source = value
		case "action":
			f.Action = filterText(&bad, key, value)
		case "actor_member_id":
			f.ActorMemberID = filterText(&bad, key, value)
		case "service":
			f.Service = filterText(&bad, key, value)
		case "method":
			f.Method = filterText(&bad, key, value)
		case "route":
			f.Route = filterText(&bad, key, value)
		case "outcome":
			if !validOutcome(value) {
				bad.add(key, "outcome must be one of pending, rejected, responded, no_response, or recorded")
				continue
			}
			f.Outcome = value
		case "status":
			n, err := strconv.Atoi(value)
			if err != nil || n < 100 || n > 599 {
				bad.add(key, "status must be an HTTP status code between 100 and 599")
				continue
			}
			f.Status = &n
		case "request_id":
			f.RequestID = filterText(&bad, key, value)
		case "created_id":
			f.CreatedID = filterText(&bad, key, value)
		case "resource":
			if err := validateResource("resource", &value); err != nil {
				bad.add(key, "resource must be '<type>:<id>' using printable non-whitespace ASCII without '/' (type 1-64 chars without ':', id 1-256 chars)")
				continue
			}
			f.Resource = value
		case "occurred_after", "occurred_before":
			t, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				bad.add(key, fmt.Sprintf("%s must be an RFC 3339 timestamp", key))
				continue
			}
			if key == "occurred_after" {
				f.OccurredAfter = &t
			} else {
				f.OccurredBefore = &t
			}
		default:
			bad.add(key, fmt.Sprintf("unknown query parameter %q", key))
		}
	}
	if err := bad.err(); err != nil {
		return Filter{}, err
	}
	return f, nil
}

// paramFilterName is name for a "params[name]" key.
func paramFilterName(key string) (string, bool) {
	if !strings.HasPrefix(key, "params[") || !strings.HasSuffix(key, "]") {
		return "", false
	}
	return key[len("params[") : len(key)-1], true
}

type fieldErrs []apierr.Field

func (f *fieldErrs) add(path, msg string) {
	*f = append(*f, apierr.Field{Path: path, Message: msg})
}

func (f fieldErrs) err() error {
	if len(f) == 0 {
		return nil
	}
	return apierr.ValidationFields("", f...)
}

// filterText is an exact-match value: 1..maxTextLen bytes of visible ASCII (0x21..0x7e).
func filterText(bad *fieldErrs, key, value string) string {
	if value == "" || len(value) > maxTextLen || !visibleASCII(value) {
		bad.add(key, fmt.Sprintf("%s must be 1 to %d printable non-whitespace ASCII characters", key, maxTextLen))
		return ""
	}
	return value
}

func visibleASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// validParamName is a route param's name in a params[<name>] filter.
func validParamName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
