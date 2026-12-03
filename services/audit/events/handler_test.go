package events

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/plat5dev/plat5/audit/internal/httpx"
	"github.com/plat5dev/plat5/internal/svc/apierr/fibererr"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

// faultStore is a minimal fault-injection shim (Q-2) used solely to verify
// DB-unavailable (503) vs internal-DB-error (500) HTTP status mapping.
type faultStore struct {
	err error
}

func (f faultStore) CreateIntent(context.Context, *Intent, *Outcome) (bool, error) {
	return false, f.err
}
func (f faultStore) RecordServiceEvent(context.Context, *Intent, *Outcome) (string, bool, error) {
	return "", false, f.err
}
func (f faultStore) ApplyOutcome(context.Context, string, *Outcome) (string, error) {
	return "", f.err
}
func (f faultStore) List(context.Context, Filter) ([]*Event, bool, error) {
	return nil, false, f.err
}
func (f faultStore) ExportHead(context.Context) (feedhead.Cursor, error) {
	return feedhead.Cursor{}, f.err
}
func (f faultStore) ExportStatus(context.Context) (ExportStatus, error) {
	return ExportStatus{}, f.err
}
func (f faultStore) Export(context.Context, feedhead.Cursor, int) ([]*Event, bool, error) {
	return nil, false, f.err
}

func newTestApp(s store, wait time.Duration) (*fiber.App, *Handler) {
	if wait <= 0 {
		wait = 25 * time.Millisecond
	}
	var h *Handler
	if realStore, ok := s.(*Store); ok {
		h = NewHandler(realStore, wait)
	} else {
		h = &Handler{store: s, head: feedhead.New(), wait: wait}
	}
	app := fiber.New(fiber.Config{
		BodyLimit:    httpx.MaxBodyBytes,
		ErrorHandler: fibererr.Handler(httpx.MaxBodyBytes),
	})
	h.MountPublic(app)
	app.Get(ExportPath, h.Export)
	h.MountInternal(app.Group("/internal"))
	return app, h
}

func do(t *testing.T, app *fiber.App, method, path, body string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestIntentThenOutcome(t *testing.T) {
	s, _ := newTestStore(t)
	app, _ := newTestApp(s, 0)
	intent := testIntentJSON(time.Now().UTC())

	if code, body := do(t, app, http.MethodPut, "/internal/events/req-1", intent); code != http.StatusCreated {
		t.Fatalf("intent: %d %s", code, body)
	}
	if code, _ := do(t, app, http.MethodPut, "/internal/events/req-1", intent); code != http.StatusOK {
		t.Fatalf("a retried intent is 200: %d", code)
	}
	if code, body := do(t, app, http.MethodPut, "/internal/events/req-2", `{}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed intent: %d %s", code, body)
	}

	responded := `{"outcome":"responded","status":200,"details":{"role":{"from":"developer","to":"admin"}}}`
	if code, body := do(t, app, http.MethodPatch, "/internal/events/req-1", responded); code != http.StatusNoContent {
		t.Fatalf("outcome: %d %s", code, body)
	}
	if code, _ := do(t, app, http.MethodPatch, "/internal/events/req-1", `{"outcome":"no_response","status":502}`); code != http.StatusNoContent {
		t.Fatalf("an outcome on a final event is 204: %d", code)
	}

	// Verify first outcome persisted in real Postgres.
	list, _, err := s.List(context.Background(), Filter{Log: "01j9zx4k7m2p5q8r1s3t6v9w0y", NodeRead: true, Limit: 10})
	if err != nil || len(list) != 1 || list[0].Outcome.Outcome != OutcomeResponded || *list[0].Status != 200 {
		t.Fatalf("the first outcome wins: %v %+v", err, list)
	}
	if code, _ := do(t, app, http.MethodPatch, "/internal/events/nope", responded); code != http.StatusNotFound {
		t.Fatalf("an outcome with no intent is 404: %d", code)
	}
}

func TestRejectedIsWrittenFinal(t *testing.T) {
	s, _ := newTestStore(t)
	app, _ := newTestApp(s, 0)
	intent := testIntentJSON(time.Now().UTC())

	rejected := strings.Replace(intent, `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "rejected", "status": 403,`, 1)
	if code, body := do(t, app, http.MethodPut, "/internal/events/req-r", rejected); code != http.StatusCreated {
		t.Fatalf("rejected: %d %s", code, body)
	}
	list, _, err := s.List(context.Background(), Filter{Log: "01j9zx4k7m2p5q8r1s3t6v9w0y", NodeRead: true, Limit: 10})
	if err != nil || len(list) != 1 || list[0].Outcome.Outcome != OutcomeRejected || *list[0].Status != 403 {
		t.Fatalf("written final: %v %+v", err, list)
	}
	if code, _ := do(t, app, http.MethodPut, "/internal/events/req-r", rejected); code != http.StatusOK {
		t.Fatalf("a retried refusal is 200: %d", code)
	}
}

func TestPostServiceEvent(t *testing.T) {
	s, _ := newTestStore(t)
	app, _ := newTestApp(s, 0)

	body := fmt.Sprintf(`{
		"idempotency_key": "outbox-1",
		"occurred_at": %q,
		"service": "billing",
		"action": "invoice.finalized",
		"nodes": [{"kind": "organization", "id": "01o"}],
		"actor": {"type": "system", "ref": "billing-worker"},
		"details": {"amount": 100}
	}`, time.Now().UTC().Format(time.RFC3339Nano))

	code, resp1 := do(t, app, http.MethodPost, "/internal/events", body)
	if code != http.StatusCreated {
		t.Fatalf("first service event: %d %s", code, resp1)
	}
	var r1, r2 struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(resp1, &r1); err != nil || r1.ID == "" {
		t.Fatalf("first response: %s %v", resp1, err)
	}

	code, resp2 := do(t, app, http.MethodPost, "/internal/events", body)
	if code != http.StatusOK {
		t.Fatalf("duplicate service event is 200: %d %s", code, resp2)
	}
	if err := json.Unmarshal(resp2, &r2); err != nil || r2.ID != r1.ID {
		t.Fatalf("duplicate returned id %q, want %q", r2.ID, r1.ID)
	}
	if code, _ := do(t, app, http.MethodPost, "/internal/events", `{}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed service event: %d", code)
	}
}

func TestListShapeAndFilters(t *testing.T) {
	s, _ := newTestStore(t)
	app, _ := newTestApp(s, 0)
	now := time.Now().UTC().Truncate(time.Millisecond)

	// Write one tree event (with null optional fields) and one user event.
	tree := &Intent{
		Source:     SourceGateway,
		RequestID:  strPtr("req-shape-1"),
		OccurredAt: now,
		RootID:     strPtr("01o"),
		Nodes:      []Node{{Kind: "organization", ID: "01o"}},
		Actor:      Actor{Type: ActorMember, MemberID: strPtr("01m"), AuthType: strPtr(AuthMemberKey), KeyID: strPtr("01k")},
		Service:    "identity",
		Method:     strPtr("DELETE"),
		Route:      strPtr("/orgs/{organization}"),
		Params:     map[string]string{},
		IP:         strPtr("203.0.113.7"),
	}
	if _, err := s.CreateIntent(context.Background(), tree, &Outcome{Outcome: OutcomeRejected, Status: intPtr(403)}); err != nil {
		t.Fatal(err)
	}

	code, body := do(t, app, http.MethodGet, "/nodes/01o/audit-events", "")
	if code != http.StatusOK {
		t.Fatalf("list: %d %s", code, body)
	}
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if resp["has_more"] != false {
		t.Fatalf("has_more: %s", body)
	}
	e := resp["audit_events"].([]any)[0].(map[string]any)
	if e["occurred_at"] != now.Format("2006-01-02T15:04:05.000Z07:00") || e["source"] != "gateway" {
		t.Fatalf("occurred_at/source: %s", body)
	}
	for _, k := range []string{"details", "user_agent", "created_id", "named_member_id", "action"} {
		if v, ok := e[k]; !ok || v != nil {
			t.Fatalf("%s is present and null: %s", k, body)
		}
	}
	if n, ok := e["named_node_ids"].([]any); !ok || len(n) != 0 {
		t.Fatalf("named_node_ids is []: %s", body)
	}
	if p, ok := e["params"].(map[string]any); !ok || len(p) != 0 {
		t.Fatalf("params is {}: %s", body)
	}
	actor := e["actor"].(map[string]any)
	if actor["type"] != "member" || actor["member_id"] != "01m" || actor["user_id"] != nil ||
		actor["auth_type"] != "member_key" || actor["key_id"] != "01k" || actor["ref"] != nil {
		t.Fatalf("actor: %s", body)
	}

	// User route log keeps user_id and named fields.
	if _, err := s.CreateIntent(context.Background(), userEvent("req-shape-2", now), &Outcome{
		Outcome: OutcomeResponded, Status: intPtr(201), NamedNodeIDs: []string{"01o"}, NamedMemberID: strPtr("01m"),
	}); err != nil {
		t.Fatal(err)
	}
	code, body = do(t, app, http.MethodGet, "/users/01u/audit-events", "")
	if code != http.StatusOK {
		t.Fatalf("person's list: %d %s", code, body)
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	e = resp["audit_events"].([]any)[0].(map[string]any)
	if e["root_id"] != nil || len(e["nodes"].([]any)) != 0 || e["named_node_ids"].([]any)[0] != "01o" || e["named_member_id"] != "01m" ||
		e["actor"].(map[string]any)["user_id"] != "01u" || e["actor"].(map[string]any)["key_id"] != nil {
		t.Fatalf("user route event: %s", body)
	}

	// Valid full filter query executes cleanly against Postgres.
	q := "?limit=500&starting_after=01zz2z6q3y8d5v2k9n4r7t1w0x&source=gateway&actor_member_id=01m&service=identity&method=DELETE" +
		"&route=%2Forgs%2F%7Borganization%7D&outcome=rejected&status=403&request_id=req-shape-1" +
		"&occurred_after=" + url.QueryEscape(now.Add(-time.Hour).Format(time.RFC3339)) +
		"&occurred_before=" + url.QueryEscape(now.Add(time.Hour).Format(time.RFC3339))
	if code, body := do(t, app, http.MethodGet, "/nodes/01o/audit-events"+q, ""); code != http.StatusOK || !strings.Contains(string(body), "req-shape-1") {
		t.Fatalf("filtered list: %d %s", code, body)
	}

	// Invalid filter queries must return 422 with actionable field messages.
	for name, badQ := range map[string]string{
		"unknown param":            "?actor=01m",
		"bad source":               "?source=operator",
		"empty action":             "?action=",
		"repeated param":           "?service=a&service=b",
		"bad status":               "?status=4xx",
		"status overflow":          "?status=9999999999",
		"status negative overflow": "?status=-9999999999",
		"bad cursor":               "?starting_after=nope",
		"uppercase cursor":         "?starting_after=01JA2Z6Q3Y8D5V2K9N4R7T1W0X",
		"bad time":                 "?occurred_after=yesterday",
		"empty param":              "?params%5Bmember_id%5D=",
		"bad param name":           "?params%5Bmember-id%5D=m",
		"nul byte in param":        "?params%5Bmember_id%5D=a%00b",
		"invalid utf8 in param":    "?params%5Bmember_id%5D=%ff",
		"zero limit":               "?limit=0",
		"empty value":              "?service=",
		"bad request id":           "?request_id=a%20b",
		"bad created id":           "?created_id=a%20b",
		"bracketless key":          "?params=m",
		"key prefix, no key":       "?key_prefix=plat5-uk-1",
	} {
		t.Run(name, func(t *testing.T) {
			code, body := do(t, app, http.MethodGet, "/nodes/01o/audit-events"+badQ, "")
			if code != http.StatusUnprocessableEntity {
				t.Fatalf("want 422, got %d %s", code, body)
			}
			if strings.Contains(string(body), "That doesn't look right") {
				t.Fatalf("generic placeholder error message leaked: %s", body)
			}
		})
	}
}

func TestStoreErrorStatusMapping(t *testing.T) {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	routes := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"post service event", http.MethodPost, "/internal/events", fmt.Sprintf(`{"idempotency_key":"k1","occurred_at":%q,"service":"billing","action":"invoice.finalized","actor":{"type":"system"}}`, nowStr)},
		{"put intent", http.MethodPut, "/internal/events/req-1", testIntentJSON(time.Now().UTC())},
		{"patch outcome", http.MethodPatch, "/internal/events/req-1", `{"outcome":"responded","status":200}`},
		{"export", http.MethodGet, "/internal/events", ""},
		{"list node", http.MethodGet, "/nodes/01o/audit-events", ""},
		{"list user", http.MethodGet, "/users/01u/audit-events", ""},
	}
	errs := []struct {
		name     string
		err      error
		wantCode int
		wantErr  string
	}{
		{"timeout", context.DeadlineExceeded, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE"},
		{"connection lost", &pgconn.PgError{Code: "08006"}, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE"},
		{"internal db error", stderrors.New("scan: wrong type"), http.StatusInternalServerError, "INTERNAL_ERROR"},
		{"sql bug", &pgconn.PgError{Code: "42703"}, http.StatusInternalServerError, "INTERNAL_ERROR"},
	}

	for _, r := range routes {
		for _, tc := range errs {
			t.Run(r.name+"/"+tc.name, func(t *testing.T) {
				app, _ := newTestApp(faultStore{err: tc.err}, 0)
				code, body := do(t, app, r.method, r.path, r.body)
				if code != tc.wantCode {
					t.Fatalf("want %d, got %d %s", tc.wantCode, code, body)
				}
				var env struct {
					Error struct {
						Code string `json:"code"`
					} `json:"error"`
				}
				if err := json.Unmarshal(body, &env); err != nil {
					t.Fatalf("unmarshal %s: %v", body, err)
				}
				if env.Error.Code != tc.wantErr {
					t.Fatalf("want code %s, got %s", tc.wantErr, env.Error.Code)
				}
			})
		}
	}
}

func TestExportCursorsAheadTimelineAndPruned(t *testing.T) {
	s, pool := newTestStore(t)
	app, _ := newTestApp(s, 20*time.Millisecond)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	// Empty feed long-polls until wait expires, then answers 204 No Content.
	code, body := do(t, app, http.MethodGet, "/internal/events", "")
	if code != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("empty export: %d %q", code, body)
	}

	// Write 2 finalized events and export page by page with opaque cursor.
	for i := 1; i <= 2; i++ {
		if _, err := s.CreateIntent(ctx, testIntent(fmt.Sprintf("req-exp-%d", i), now.Add(time.Duration(i)*time.Second)),
			&Outcome{Outcome: OutcomeResponded, Status: intPtr(201)}); err != nil {
			t.Fatal(err)
		}
	}
	code, body = do(t, app, http.MethodGet, "/internal/events?limit=1", "")
	if code != http.StatusOK {
		t.Fatalf("export page 1: %d %s", code, body)
	}
	var resp1 struct {
		AuditEvents []struct {
			Seq       string `json:"seq"`
			RequestID string `json:"request_id"`
		} `json:"audit_events"`
		HasMore bool `json:"has_more"`
	}
	if err := json.Unmarshal(body, &resp1); err != nil || !resp1.HasMore || len(resp1.AuditEvents) != 1 || resp1.AuditEvents[0].RequestID != "req-exp-1" {
		t.Fatalf("page 1: %s (%v)", body, err)
	}
	cur1, err := feedhead.ParseCursor(resp1.AuditEvents[0].Seq)
	if err != nil {
		t.Fatalf("invalid opaque cursor %q: %v", resp1.AuditEvents[0].Seq, err)
	}

	code, body = do(t, app, http.MethodGet, "/internal/events?after="+url.QueryEscape(cur1.String())+"&limit=5000", "")
	if code != http.StatusOK || !strings.Contains(string(body), "req-exp-2") {
		t.Fatalf("export page 2: %d %s", code, body)
	}

	// Cursor ahead on same timeline -> 409 CURSOR_AHEAD (reason=ahead).
	ahead := feedhead.Cursor{Timeline: cur1.Timeline, Xid: cur1.Xid + 100000, Seq: cur1.Seq + 100}
	code, body = do(t, app, http.MethodGet, "/internal/events?after="+url.QueryEscape(ahead.String()), "")
	if code != http.StatusConflict || !strings.Contains(string(body), `"CURSOR_AHEAD"`) || !strings.Contains(string(body), `"ahead"`) {
		t.Fatalf("cursor ahead: %d %s", code, body)
	}

	// Different DB timeline (PITR / reset) -> 409 CURSOR_AHEAD (reason=timeline_mismatch).
	wrongTL := feedhead.Cursor{Timeline: "other-timeline-after-pitr", Xid: 1, Seq: 1}
	code, body = do(t, app, http.MethodGet, "/internal/events?after="+url.QueryEscape(wrongTL.String()), "")
	if code != http.StatusConflict || !strings.Contains(string(body), `"CURSOR_AHEAD"`) || !strings.Contains(string(body), `"timeline_mismatch"`) {
		t.Fatalf("timeline mismatch: %d %s", code, body)
	}

	// Pruned watermark ahead of consumer cursor -> 409 CURSOR_AHEAD (reason=pruned).
	st, err := s.ExportStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE audit_export_state SET pruned_through = now(), pruned_xid = $1::xid8, pruned_seq = $2 WHERE id = true`,
		fmt.Sprintf("%d", st.Head.Xid), st.Head.Seq); err != nil {
		t.Fatal(err)
	}
	code, body = do(t, app, http.MethodGet, "/internal/events?after="+url.QueryEscape(cur1.String()), "")
	if code != http.StatusConflict || !strings.Contains(string(body), `"CURSOR_AHEAD"`) || !strings.Contains(string(body), `"pruned"`) {
		t.Fatalf("pruned cursor: %d %s", code, body)
	}

	for name, q := range map[string]string{
		"plain integer": "?after=41",
		"zero":          "?after=0",
		"negative":      "?after=-1",
		"bad format":    "?after=abc:def:ghi",
		"zero limit":    "?limit=0",
		"unknown":       "?foo=bar",
		"repeated":      "?limit=10&limit=20",
	} {
		t.Run(name, func(t *testing.T) {
			if code, body := do(t, app, http.MethodGet, "/internal/events"+q, ""); code != http.StatusUnprocessableEntity {
				t.Fatalf("want 422, got %d %s", code, body)
			}
		})
	}
}

func TestExportLongPollWakesOnCommit(t *testing.T) {
	s, _ := newTestStore(t)
	app, h := newTestApp(s, 2*time.Second)

	followCtx, cancelFollow := context.WithCancel(context.Background())
	doneFollow := make(chan struct{})
	go func() {
		defer close(doneFollow)
		h.Follow(followCtx, 5*time.Second, nil) // long poll interval proves Notify() wakes it immediately
	}()
	defer func() {
		cancelFollow()
		<-doneFollow
	}()

	go func() {
		time.Sleep(40 * time.Millisecond)
		_, _ = s.CreateIntent(context.Background(), testIntent("req-wake", time.Now().UTC()), &Outcome{Outcome: OutcomeResponded, Status: intPtr(200)})
	}()

	start := time.Now()
	code, body := do(t, app, http.MethodGet, "/internal/events", "")
	if code != http.StatusOK || !strings.Contains(string(body), `"req-wake"`) {
		t.Fatalf("long-poll wake: %d %s", code, body)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("long-poll took too long to wake via Notify(): %v", time.Since(start))
	}
}
