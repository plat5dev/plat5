package events

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/plat5dev/plat5/audit/errors"
	"github.com/plat5dev/plat5/audit/metrics"
)

type fakeStore struct {
	mu           sync.Mutex
	byRequest    map[string]*Event
	byIdemKey    map[string]*Event
	lastList     Filter
	list         []*Event
	exportHead   int64
	exportEvents []*Event
	exportMore   bool
	exportAfter  int64
	exportLimit  int
	err          error
}

func (f *fakeStore) CreateIntent(_ context.Context, in *Intent, final *Outcome) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	if f.byRequest == nil {
		f.byRequest = map[string]*Event{}
	}
	reqID := ""
	if in.RequestID != nil {
		reqID = *in.RequestID
	}
	if _, ok := f.byRequest[reqID]; ok {
		return false, nil
	}
	e := &Event{Intent: *in, Outcome: Outcome{Outcome: OutcomePending}}
	if final != nil {
		e.Outcome = *final
	}
	f.byRequest[reqID] = e
	return true, nil
}

func (f *fakeStore) RecordServiceEvent(_ context.Context, in *Intent, out *Outcome) (string, bool, error) {
	if f.err != nil {
		return "", false, f.err
	}
	if f.byIdemKey == nil {
		f.byIdemKey = map[string]*Event{}
	}
	key := ""
	if in.IdempotencyKey != nil {
		key = *in.IdempotencyKey
	}
	if existing, ok := f.byIdemKey[key]; ok {
		return existing.ID, false, nil
	}
	id := "01svc" + key
	f.byIdemKey[key] = &Event{ID: id, Intent: *in, Outcome: *out}
	return id, true, nil
}

func (f *fakeStore) ApplyOutcome(_ context.Context, requestID string, out *Outcome) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	e, ok := f.byRequest[requestID]
	if !ok {
		return "", ErrNotFound
	}
	if e.Outcome.Outcome != OutcomePending {
		return metrics.OutcomeFinal, nil
	}
	e.Outcome = *out
	return metrics.OutcomeApplied, nil
}

func (f *fakeStore) List(_ context.Context, filter Filter) ([]*Event, bool, error) {
	if f.err != nil {
		return nil, false, f.err
	}
	f.lastList = filter
	return f.list, false, nil
}

func (f *fakeStore) ExportHead(_ context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	return f.exportHead, nil
}

func (f *fakeStore) Export(_ context.Context, after int64, limit int) ([]*Event, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, false, f.err
	}
	f.exportAfter = after
	f.exportLimit = limit
	return f.exportEvents, f.exportMore, nil
}

func newTestApp(s *fakeStore) *fiber.App {
	h := &Handler{store: s, head: NewHead(), wait: 20 * time.Millisecond}
	app := fiber.New(fiber.Config{ErrorHandler: errors.FiberErrorHandler})
	h.MountPublic(app)
	app.Get(ExportPath, h.Export)
	h.MountInternal(app.Group("/internal"))
	return app
}

func do(t *testing.T, app *fiber.App, method, path, body string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestIntentThenOutcome(t *testing.T) {
	s := &fakeStore{}
	app := newTestApp(s)

	if code, body := do(t, app, http.MethodPut, "/internal/events/req-1", validIntent); code != http.StatusCreated {
		t.Fatalf("intent: %d %s", code, body)
	}
	if code, _ := do(t, app, http.MethodPut, "/internal/events/req-1", validIntent); code != http.StatusOK {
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
	if got := s.byRequest["req-1"].Outcome; got.Outcome != OutcomeResponded || *got.Status != 200 {
		t.Fatalf("the first outcome wins: %+v", got)
	}
	if code, _ := do(t, app, http.MethodPatch, "/internal/events/nope", responded); code != http.StatusNotFound {
		t.Fatalf("an outcome with no intent is 404: %d", code)
	}
}

func TestRejectedIsWrittenFinal(t *testing.T) {
	s := &fakeStore{}
	app := newTestApp(s)

	rejected := strings.Replace(validIntent, `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "rejected", "status": 403,`, 1)
	if code, body := do(t, app, http.MethodPut, "/internal/events/req-r", rejected); code != http.StatusCreated {
		t.Fatalf("rejected: %d %s", code, body)
	}
	if got := s.byRequest["req-r"].Outcome; got.Outcome != OutcomeRejected || *got.Status != 403 {
		t.Fatalf("written final: %+v", got)
	}
	if code, _ := do(t, app, http.MethodPut, "/internal/events/req-r", rejected); code != http.StatusOK {
		t.Fatalf("a retried refusal is 200: %d", code)
	}
}

func TestPostServiceEvent(t *testing.T) {
	s := &fakeStore{}
	app := newTestApp(s)

	body := `{
		"idempotency_key": "outbox-1",
		"occurred_at": "2026-10-08T18:30:00Z",
		"service": "billing",
		"action": "invoice.finalized",
		"nodes": [{"kind": "organization", "id": "01o"}],
		"actor": {"type": "system", "ref": "billing-worker"},
		"details": {"amount": 100}
	}`
	code, resp := do(t, app, http.MethodPost, "/internal/events", body)
	if code != http.StatusCreated || !strings.Contains(string(resp), `"id":"01svcoutbox-1"`) {
		t.Fatalf("first service event: %d %s", code, resp)
	}
	code, resp = do(t, app, http.MethodPost, "/internal/events", body)
	if code != http.StatusOK || !strings.Contains(string(resp), `"id":"01svcoutbox-1"`) {
		t.Fatalf("duplicate service event is 200: %d %s", code, resp)
	}
	if code, _ := do(t, app, http.MethodPost, "/internal/events", `{}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed service event: %d", code)
	}
}

func TestListShape(t *testing.T) {
	s := &fakeStore{list: []*Event{{
		ID: "01ja2z6q3y8d5v2k9n4r7t1w0x",
		Intent: Intent{
			Source:     SourceGateway,
			RequestID:  strPtr("req-1"),
			OccurredAt: time.Date(2026, 10, 8, 18, 30, 0, 120_000_000, time.UTC),
			RootID:     strPtr("01o"),
			Nodes:      []Node{{Kind: "organization", ID: "01o"}},
			Actor: Actor{Type: ActorMember, MemberID: strPtr("01m"), AuthType: strPtr(AuthMemberKey),
				KeyID: strPtr("01k")},
			Service: "identity",
			Method:  strPtr("DELETE"),
			Route:   strPtr("/orgs/{organization}"),
			IP:      strPtr("203.0.113.7"),
		},
		Outcome: Outcome{Outcome: OutcomeRejected, Status: intPtr(403)},
	}}}
	app := newTestApp(s)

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
	if e["occurred_at"] != "2026-10-08T18:30:00.120Z" {
		t.Fatalf("occurred_at is UTC with milliseconds: %v", e["occurred_at"])
	}
	if e["source"] != "gateway" {
		t.Fatalf("source: %s", body)
	}
	for _, k := range []string{"details", "user_agent", "created_id", "named_member_id", "action"} {
		if v, ok := e[k]; !ok || v != nil {
			t.Fatalf("%s is present and null: %s", k, body)
		}
	}
	if n, ok := e["named_node_ids"].([]any); !ok || len(n) != 0 {
		t.Fatalf("named_node_ids is [] when none are named: %s", body)
	}
	if p, ok := e["params"].(map[string]any); !ok || len(p) != 0 {
		t.Fatalf("params is {} when the route has none: %s", body)
	}
	if e["root_id"] != "01o" || len(e["nodes"].([]any)) != 1 {
		t.Fatalf("root and chain: %s", body)
	}
	actor := e["actor"].(map[string]any)
	if actor["type"] != "member" || actor["member_id"] != "01m" || actor["user_id"] != nil ||
		actor["auth_type"] != "member_key" || actor["key_id"] != "01k" || actor["ref"] != nil {
		t.Fatalf("actor: %s", body)
	}
	if _, ok := actor["principal"]; ok {
		t.Fatalf("principal is not part of actor: %s", body)
	}
	if _, ok := actor["key_prefix"]; ok {
		t.Fatalf("the key is its id: %s", body)
	}
	if s.lastList.Log != "01o" || !s.lastList.NodeRead || s.lastList.Limit != 50 {
		t.Fatalf("filter: %+v", s.lastList)
	}

	// A person's own log: a user route's event has no root and empty nodes.
	s.list = []*Event{{ID: "01ja2z6q3y8d5v2k9n4r7t1w0x", Intent: Intent{
		Source: SourceGateway, RequestID: strPtr("req-2"), OccurredAt: testNow, Nodes: []Node{},
		Actor:   Actor{Type: ActorUser, UserID: strPtr("01u"), AuthType: strPtr(AuthJWT)},
		Service: "identity", Method: strPtr("POST"), Route: strPtr("/orgs"), IP: strPtr("203.0.113.7"),
	}, Outcome: Outcome{Outcome: OutcomeResponded, Status: intPtr(201), NamedNodeIDs: []string{"01o"}, NamedMemberID: strPtr("01m")}}}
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
	if s.lastList.Log != "user:01u" || s.lastList.NodeRead {
		t.Fatalf("filter: %+v", s.lastList)
	}
}

func TestListFilters(t *testing.T) {
	s := &fakeStore{}
	app := newTestApp(s)

	q := "?limit=500&starting_after=01ja2z6q3y8d5v2k9n4r7t1w0x&source=service&action=invoice.finalized&actor_member_id=01m&service=identity&method=PATCH" +
		"&route=%2Forgs%2F%7Borganization%7D%2Fmembers%2F%7Bmember_id%7D&outcome=pending&status=403&request_id=req-1&created_id=01c" +
		"&params%5Bmember_id%5D=01n&occurred_after=2026-10-01T00:00:00Z&occurred_before=2026-10-09T00:00:00Z"
	if code, body := do(t, app, http.MethodGet, "/nodes/01o/audit-events"+q, ""); code != http.StatusOK {
		t.Fatalf("list: %d %s", code, body)
	}
	f := s.lastList
	if f.Limit != 100 {
		t.Fatalf("limit is clamped to 100: %d", f.Limit)
	}
	if f.Source != SourceService || f.Action != "invoice.finalized" ||
		f.Route != "/orgs/{organization}/members/{member_id}" || f.Params["member_id"] != "01n" || f.ActorMemberID != "01m" ||
		f.Method != "PATCH" || f.Outcome != OutcomePending || f.Status == nil || *f.Status != 403 || f.RequestID != "req-1" ||
		f.CreatedID != "01c" || f.OccurredAfter == nil || f.OccurredBefore == nil {
		t.Fatalf("filter: %+v", f)
	}

	for name, q := range map[string]string{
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
			if code, body := do(t, app, http.MethodGet, "/nodes/01o/audit-events"+q, ""); code != http.StatusUnprocessableEntity {
				t.Fatalf("want 422, got %d %s", code, body)
			}
		})
	}
}

func TestStoreErrorStatusMapping(t *testing.T) {
	routes := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"post service event", http.MethodPost, "/internal/events", `{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"invoice.finalized","actor":{"type":"system"}}`},
		{"put intent", http.MethodPut, "/internal/events/req-1", validIntent},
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
				s := &fakeStore{err: tc.err}
				app := newTestApp(s)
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

func TestExport(t *testing.T) {
	seq1 := int64(41)
	s := &fakeStore{
		exportHead: 41,
		exportEvents: []*Event{{
			ID:           "01ja2z6q3y8d5v2k9n4r7t1w0x",
			FinalizedSeq: &seq1,
			Intent: Intent{
				Source:     SourceGateway,
				RequestID:  strPtr("req-export-1"),
				OccurredAt: time.Date(2026, 10, 8, 18, 30, 0, 120_000_000, time.UTC),
				RootID:     strPtr("01o"),
				Nodes:      []Node{{Kind: "organization", ID: "01o"}},
				Actor:      Actor{Type: ActorMember, MemberID: strPtr("01m"), AuthType: strPtr(AuthJWT)},
				Service:    "identity",
				Method:     strPtr("POST"),
				Route:      strPtr("/orgs/{organization}/projects"),
				IP:         strPtr("203.0.113.7"),
			},
			Outcome: Outcome{Outcome: OutcomeResponded, Status: intPtr(201)},
		}},
		exportMore: true,
	}
	app := newTestApp(s)

	code, body := do(t, app, http.MethodGet, "/internal/events?after=40&limit=5000", "")
	if code != http.StatusOK {
		t.Fatalf("export: %d %s", code, body)
	}
	if s.exportAfter != 40 || s.exportLimit != maxExportLimit {
		t.Fatalf("parsed export query: after=%d limit=%d", s.exportAfter, s.exportLimit)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	if _, hasCursor := raw["cursor"]; hasCursor {
		t.Fatalf("export response must not include redundant cursor field: %s", body)
	}
	var resp struct {
		AuditEvents []map[string]any `json:"audit_events"`
		HasMore     bool             `json:"has_more"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.HasMore || len(resp.AuditEvents) != 1 || resp.AuditEvents[0]["seq"] != "41" {
		t.Fatalf("export response: %s", body)
	}

	// Empty feed long-polls until wait expires, then answers 204 No Content.
	s.exportEvents = nil
	s.exportHead = 0
	s.exportMore = false
	code, body = do(t, app, http.MethodGet, "/internal/events", "")
	if code != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("empty export: %d %q", code, body)
	}

	// Cursor ahead -> 409 CURSOR_AHEAD.
	s.exportHead = 10
	code, body = do(t, app, http.MethodGet, "/internal/events?after=99", "")
	if code != http.StatusConflict || !strings.Contains(string(body), `"CURSOR_AHEAD"`) {
		t.Fatalf("cursor ahead: %d %s", code, body)
	}

	for name, q := range map[string]string{
		"zero after":    "?after=0",
		"leading zero":  "?after=01",
		"negative":      "?after=-1",
		"non-int after": "?after=abc",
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

func TestExportLongPollWakesOnNotify(t *testing.T) {
	seq := int64(1)
	s := &fakeStore{exportHead: 0}
	h := &Handler{store: s, head: NewHead(), wait: 2 * time.Second}
	app := fiber.New(fiber.Config{ErrorHandler: errors.FiberErrorHandler})
	app.Get(ExportPath, h.Export)

	go func() {
		time.Sleep(30 * time.Millisecond)
		s.mu.Lock()
		s.exportHead = 1
		s.exportEvents = []*Event{{
			ID:           "01ja2z6q3y8d5v2k9n4r7t1w0x",
			FinalizedSeq: &seq,
			Intent: Intent{
				Source:     SourceGateway,
				RequestID:  strPtr("req-wake"),
				OccurredAt: testNow,
				Nodes:      []Node{},
				Actor:      Actor{Type: ActorUser, UserID: strPtr("01u"), AuthType: strPtr(AuthJWT)},
				Service:    "identity",
			},
			Outcome: Outcome{Outcome: OutcomeResponded, Status: intPtr(200)},
		}}
		s.mu.Unlock()
		h.Notify(1)
	}()

	start := time.Now()
	code, body := do(t, app, http.MethodGet, "/internal/events", "")
	if code != http.StatusOK || !strings.Contains(string(body), `"seq":"1"`) {
		t.Fatalf("long-poll wake: %d %s", code, body)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("long-poll took too long to wake: %v", time.Since(start))
	}
}
