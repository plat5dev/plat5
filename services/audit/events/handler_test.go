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
func (f faultStore) ExportPage(context.Context, feedhead.Cursor, int) (ExportPageResult, error) {
	return ExportPageResult{}, f.err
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
	list, _, err := s.List(context.Background(), Filter{Log: NodeLogKey("01j9zx4k7m2p5q8r1s3t6v9w0y"), NodeRead: true, Limit: 10})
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
	list, _, err := s.List(context.Background(), Filter{Log: NodeLogKey("01j9zx4k7m2p5q8r1s3t6v9w0y"), NodeRead: true, Limit: 10})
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
	const testOrgID = "01j9zx4k7m2p5q8r1s3t6v9w0y"
	tree := &Intent{
		Source:     SourceGateway,
		RequestID:  strPtr("req-shape-1"),
		OccurredAt: now,
		RootID:     strPtr(testOrgID),
		Nodes:      []Node{{Kind: "organization", ID: testOrgID}},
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

	code, body := do(t, app, http.MethodGet, "/nodes/"+testOrgID+"/audit-events", "")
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
		Outcome: OutcomeResponded, Status: intPtr(201), NamedNodeIDs: []string{testOrgID}, NamedMemberID: strPtr("01m"),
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
	if e["root_id"] != nil || len(e["nodes"].([]any)) != 0 || e["named_node_ids"].([]any)[0] != testOrgID || e["named_member_id"] != "01m" ||
		e["actor"].(map[string]any)["user_id"] != "01u" || e["actor"].(map[string]any)["key_id"] != nil {
		t.Fatalf("user route event: %s", body)
	}

	// Valid full filter query executes cleanly against Postgres.
	q := "?limit=500&starting_after=01zz2z6q3y8d5v2k9n4r7t1w0x&source=gateway&actor_member_id=01m&service=identity&method=DELETE" +
		"&route=%2Forgs%2F%7Borganization%7D&outcome=rejected&status=403&request_id=req-shape-1" +
		"&occurred_after=" + url.QueryEscape(now.Add(-time.Hour).Format(time.RFC3339)) +
		"&occurred_before=" + url.QueryEscape(now.Add(time.Hour).Format(time.RFC3339))
	if code, body := do(t, app, http.MethodGet, "/nodes/"+testOrgID+"/audit-events"+q, ""); code != http.StatusOK || !strings.Contains(string(body), "req-shape-1") {
		t.Fatalf("filtered list: %d %s", code, body)
	}

	// Invalid filter queries must return 422 with actionable field messages.
	for name, badQ := range map[string]string{
		"unknown param":            "?actor=01m",
		"bad source":               "?source=operator",
		"bad outcome":              "?outcome=timed_out",
		"empty outcome":            "?outcome=",
		"empty action":             "?action=",
		"repeated param":           "?service=a&service=b",
		"bad status":               "?status=4xx",
		"status 0":                 "?status=0",
		"status 99":                "?status=99",
		"status 600":               "?status=600",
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
			code, body := do(t, app, http.MethodGet, "/nodes/"+testOrgID+"/audit-events"+badQ, "")
			if code != http.StatusUnprocessableEntity {
				t.Fatalf("want 422, got %d %s", code, body)
			}
			if strings.Contains(string(body), "That doesn't look right") {
				t.Fatalf("generic placeholder error message leaked: %s", body)
			}
		})
	}
}

func TestListNodeAndUserRejectNamespaceCollision(t *testing.T) {
	app, _ := newTestApp(faultStore{err: stderrors.New("should not hit store")}, 0)

	for name, path := range map[string]string{
		"user prefix in node_id": "/nodes/user:01j9zx4k7m2p5q8r1s3t6v9w0y/audit-events",
		"node prefix in node_id": "/nodes/node:01j9zx4k7m2p5q8r1s3t6v9w0y/audit-events",
		"colon in node_id":       "/nodes/a:b/audit-events",
		"uppercase ulid node_id": "/nodes/01J9ZX4K7M2P5Q8R1S3T6V9W0Y/audit-events",
		"short non-ulid node_id": "/nodes/01o/audit-events",
		"colon in user_id":       "/users/node:01j9zx4k7m2p5q8r1s3t6v9w0y/audit-events",
	} {
		t.Run(name, func(t *testing.T) {
			code, body := do(t, app, http.MethodGet, path, "")
			if code != http.StatusUnprocessableEntity {
				t.Fatalf("%s: want 422, got %d %s", path, code, body)
			}
		})
	}
}

func TestBuildEventLogKeysAndCreatedIDIsolation(t *testing.T) {
	const orgID = "01j9zx4k7m2p5q8r1s3t6v9w0y"
	const projID = "01j9zx5a7m2p5q8r1s3t6v9w0z"
	const bindID = "01j9zx6b7m2p5q8r1s3t6v9w10"
	const victimUserID = "01j9zx7c7m2p5q8r1s3t6v9w11"

	// 1. Identity node-creating POST route with canonical ULID created_id indexes NodeLogKey(created_id).
	nodeCreate := &Intent{
		Service: "identity",
		Method:  strPtr("POST"),
		Route:   strPtr("/orgs/{organization}/projects"),
		Nodes:   []Node{{Kind: "organization", ID: orgID}},
	}
	keys := buildEventLogKeys(nodeCreate, nil, strPtr(projID), nil)
	want := []string{"node:" + orgID, "node:" + projID}
	if fmt.Sprint(keys) != fmt.Sprint(want) {
		t.Fatalf("identity node create keys = %v, want %v", keys, want)
	}

	// 2. Identity NON-node POST routes (bindings, roles, keys, invites, etc.) MUST NOT index created_id.
	for _, route := range []string{
		"/orgs/{organization}/bindings",
		"/orgs/{organization}/roles",
		"/orgs/{organization}/groups",
		"/orgs/{organization}/groups/{group_id}/members",
		"/orgs/{organization}/invites",
		"/orgs/{organization}/service-accounts",
		"/orgs/{organization}/service-accounts/{service_account_id}/keys",
		"/orgs/{organization}/membership/keys",
		"/user/keys",
		"/user/invites/redeem",
	} {
		in := &Intent{Service: "identity", Method: strPtr("POST"), Route: strPtr(route), Nodes: []Node{{Kind: "organization", ID: orgID}}}
		got := buildEventLogKeys(in, nil, strPtr(bindID), nil)
		if len(got) != 1 || got[0] != "node:"+orgID {
			t.Fatalf("route %s must not index created_id: got %v", route, got)
		}
	}

	// 3. Non-identity services MUST NEVER index created_id (prevents cross-tenant WORM poisoning).
	for _, svc := range []string{"tasks", "billing", "e10s"} {
		in := &Intent{Service: svc, Method: strPtr("POST"), Route: strPtr("/orgs/{organization}/tasks"), Nodes: []Node{{Kind: "organization", ID: orgID}}}
		got := buildEventLogKeys(in, nil, strPtr(projID), nil)
		if len(got) != 1 || got[0] != "node:"+orgID {
			t.Fatalf("service %s must not index created_id: got %v", svc, got)
		}
	}

	// 4. Namespace-prefixed or non-ULID created_id (e.g. "user:<victim>") MUST NEVER index.
	for _, badCreated := range []string{"user:" + victimUserID, "node:" + projID, "01short", strings.ToUpper(projID)} {
		got := buildEventLogKeys(nodeCreate, nil, strPtr(badCreated), nil)
		if len(got) != 1 || got[0] != "node:"+orgID {
			t.Fatalf("created_id %q must not index: got %v", badCreated, got)
		}
	}

	// 5. User log keys use "user:" prefix cleanly separated from "node:".
	uIn := &Intent{
		Service: "identity",
		Method:  strPtr("POST"),
		Route:   strPtr("/orgs"),
		Actor:   Actor{Type: ActorUser, UserID: strPtr(victimUserID)},
	}
	uKeys := buildEventLogKeys(uIn, []string{orgID}, strPtr(orgID), strPtr("todo:01t"))
	wantU := []string{"user:" + victimUserID, "node:" + orgID, "node:" + orgID, "resource:todo:01t"}
	if fmt.Sprint(uKeys) != fmt.Sprint(wantU) {
		t.Fatalf("user root create keys = %v, want %v", uKeys, wantU)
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
		{"list node", http.MethodGet, "/nodes/01j9zx4k7m2p5q8r1s3t6v9w0y/audit-events", ""},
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

type fakeExportStore struct {
	faultStore
	calls int
	page  ExportPageResult
}

func (f *fakeExportStore) ExportPage(context.Context, feedhead.Cursor, int) (ExportPageResult, error) {
	f.calls++
	return f.page, nil
}

func TestExportHandlerAtomicExportPageCursorChecks(t *testing.T) {
	prunedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st := ExportStatus{
		Head:          feedhead.Cursor{Timeline: "tl1", Xid: 20, Seq: 20},
		PrunedCursor:  feedhead.Cursor{Timeline: "tl1", Xid: 10, Seq: 10},
		PrunedThrough: &prunedAt,
	}

	// Pruned cursor fails closed with 409 CURSOR_AHEAD (reason=pruned) in a single ExportPage call.
	fs := &fakeExportStore{page: ExportPageResult{Status: st}}
	app, _ := newTestApp(fs, 10*time.Millisecond)
	curPruned := feedhead.Cursor{Timeline: "tl1", Xid: 5, Seq: 5}
	code, body := do(t, app, http.MethodGet, "/internal/events?after="+url.QueryEscape(curPruned.String()), "")
	if code != http.StatusConflict || !strings.Contains(string(body), `"pruned"`) || !strings.Contains(string(body), `2026-01-01T00:00:00Z`) {
		t.Fatalf("pruned cursor: %d %s", code, body)
	}
	if fs.calls != 1 {
		t.Fatalf("expected 1 atomic ExportPage call, got %d", fs.calls)
	}

	// Timeline mismatch -> 409 CURSOR_AHEAD (reason=timeline_mismatch).
	curWrongTL := feedhead.Cursor{Timeline: "tl-old", Xid: 15, Seq: 15}
	code, body = do(t, app, http.MethodGet, "/internal/events?after="+url.QueryEscape(curWrongTL.String()), "")
	if code != http.StatusConflict || !strings.Contains(string(body), `"timeline_mismatch"`) {
		t.Fatalf("timeline mismatch: %d %s", code, body)
	}

	// Cursor ahead -> 409 CURSOR_AHEAD (reason=ahead).
	curAhead := feedhead.Cursor{Timeline: "tl1", Xid: 99, Seq: 99}
	code, body = do(t, app, http.MethodGet, "/internal/events?after="+url.QueryEscape(curAhead.String()), "")
	if code != http.StatusConflict || !strings.Contains(string(body), `"ahead"`) {
		t.Fatalf("cursor ahead: %d %s", code, body)
	}

	// Valid cursor with events returns 200 with opaque seq cursor.
	evCur := feedhead.Cursor{Timeline: "tl1", Xid: 15, Seq: 15}
	fs.page.Events = []*Event{{
		ID:           "01j9zx4k7m2p5q8r1s3t6v9w0y",
		ExportCursor: evCur,
		Intent:       Intent{Source: SourceGateway, RequestID: strPtr("req-atomic"), OccurredAt: prunedAt, Service: "identity"},
		Outcome:      Outcome{Outcome: OutcomeResponded, Status: intPtr(200)},
	}}
	curValid := feedhead.Cursor{Timeline: "tl1", Xid: 10, Seq: 10}
	code, body = do(t, app, http.MethodGet, "/internal/events?after="+url.QueryEscape(curValid.String()), "")
	if code != http.StatusOK || !strings.Contains(string(body), `"req-atomic"`) || !strings.Contains(string(body), evCur.String()) {
		t.Fatalf("valid export page: %d %s", code, body)
	}
}

type captureFilterStore struct {
	faultStore
	last Filter
}

func (c *captureFilterStore) List(_ context.Context, f Filter) ([]*Event, bool, error) {
	c.last = f
	return []*Event{}, false, nil
}

func TestReadFilterOutcomeEnumAndHTTPStatusRange(t *testing.T) {
	const testOrgID = "01j9zx4k7m2p5q8r1s3t6v9w0y"
	cs := &captureFilterStore{}
	app, _ := newTestApp(cs, 0)

	// All 5 valid outcome enum values and boundary HTTP status codes 100..599 pass validation.
	for _, outcome := range []string{OutcomePending, OutcomeRejected, OutcomeResponded, OutcomeNoResponse, OutcomeRecorded} {
		code, body := do(t, app, http.MethodGet, "/nodes/"+testOrgID+"/audit-events?outcome="+outcome, "")
		if code != http.StatusOK || cs.last.Outcome != outcome {
			t.Fatalf("valid outcome %q: code=%d got=%q body=%s", outcome, code, cs.last.Outcome, body)
		}
	}
	for _, st := range []int{100, 200, 404, 599} {
		code, body := do(t, app, http.MethodGet, fmt.Sprintf("/nodes/%s/audit-events?status=%d", testOrgID, st), "")
		if code != http.StatusOK || cs.last.Status == nil || *cs.last.Status != st {
			t.Fatalf("valid status %d: code=%d got=%v body=%s", st, code, cs.last.Status, body)
		}
	}

	// Out-of-enum outcomes and out-of-range HTTP statuses return 422 VALIDATION_ERROR.
	for name, q := range map[string]string{
		"unknown outcome": "?outcome=timed_out",
		"empty outcome":   "?outcome=",
		"uppercase":       "?outcome=REJECTED",
		"status 0":        "?status=0",
		"status -1":       "?status=-1",
		"status 99":       "?status=99",
		"status 600":      "?status=600",
		"status huge":     "?status=9999999999",
	} {
		t.Run(name, func(t *testing.T) {
			code, body := do(t, app, http.MethodGet, "/nodes/"+testOrgID+"/audit-events"+q, "")
			if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"VALIDATION_ERROR"`) {
				t.Fatalf("%s: want 422 VALIDATION_ERROR, got %d %s", q, code, body)
			}
		})
	}
}

func TestExportLongPollWakesPeerReplicaViaPGListen(t *testing.T) {
	s, pool := newTestStore(t)
	// Peer replica has its own Store + Handler with NO shared in-process notifier.
	peerStore := NewStore(pool)
	peerApp, peerHandler := newTestApp(peerStore, 3*time.Second)

	followCtx, cancelFollow := context.WithCancel(context.Background())
	doneFollow := make(chan struct{})
	go func() {
		defer close(doneFollow)
		// 10s poll interval proves PG LISTEN/NOTIFY wakes peerHandler in milliseconds.
		peerHandler.Follow(followCtx, 10*time.Second, nil)
	}()
	defer func() {
		cancelFollow()
		<-doneFollow
	}()

	time.Sleep(100 * time.Millisecond) // allow LISTEN to subscribe
	start := time.Now()
	go func() {
		time.Sleep(40 * time.Millisecond)
		// Write via `s` (NOT `peerStore`!), so only PG NOTIFY can wake `peerHandler`.
		_, _ = s.CreateIntent(context.Background(), testIntent("req-peer-wake", time.Now().UTC()), &Outcome{Outcome: OutcomeResponded, Status: intPtr(201)})
	}()

	code, body := do(t, peerApp, http.MethodGet, "/internal/events", "")
	if code != http.StatusOK || !strings.Contains(string(body), `"req-peer-wake"`) {
		t.Fatalf("peer long-poll wake: %d %s", code, body)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("peer long-poll took too long to wake via PG LISTEN/NOTIFY: %v", time.Since(start))
	}
}

func TestListResourceAndResourceFilterValidation(t *testing.T) {
	cs := &captureFilterStore{}
	app, _ := newTestApp(cs, 0)

	code, body := do(t, app, http.MethodGet, "/resources/todo/01t1/audit-events", "")
	if code != http.StatusOK || cs.last.Log != ResourceLogKey("todo:01t1") || cs.last.NodeRead {
		t.Fatalf("ListResource: code=%d filter=%+v body=%s", code, cs.last, body)
	}

	code, body = do(t, app, http.MethodGet, "/users/01u1/audit-events?resource=todo:01t1", "")
	if code != http.StatusOK || cs.last.Log != UserLogKey("01u1") || cs.last.Resource != "todo:01t1" {
		t.Fatalf("ListUser?resource=: code=%d filter=%+v body=%s", code, cs.last, body)
	}

	for name, path := range map[string]string{
		"colon in type":  "/resources/a:b/01t1/audit-events",
		"bad ?resource=": "/users/01u1/audit-events?resource=no-colon",
		"slash resource": "/users/01u1/audit-events?resource=todo:a/b",
	} {
		t.Run(name, func(t *testing.T) {
			code, body := do(t, app, http.MethodGet, path, "")
			if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"VALIDATION_ERROR"`) {
				t.Fatalf("%s: want 422 VALIDATION_ERROR, got %d %s", path, code, body)
			}
		})
	}
}

func TestResourceAuditLifecycle(t *testing.T) {
	s, _ := newTestStore(t)
	app, _ := newTestApp(s, 0)
	now := time.Now().UTC()

	// 1. Intent with resource -> outcome trying to overwrite resource keeps the intent's resource.
	i1 := strings.Replace(userIntentJSON(now), `"user_agent": null`, `"user_agent": null, "resource": "todo:01t1"`, 1)
	if code, body := do(t, app, http.MethodPut, "/internal/events/req-res-1", i1); code != http.StatusCreated {
		t.Fatalf("intent 1: %d %s", code, body)
	}
	if code, body := do(t, app, http.MethodPatch, "/internal/events/req-res-1", `{"outcome":"responded","status":200,"resource":"todo:01other"}`); code != http.StatusNoContent {
		t.Fatalf("outcome 1: %d %s", code, body)
	}

	// 2. Intent without resource -> outcome attaches resource (e.g. POST create returning X-Plat5-Audit-Resource).
	i2 := userIntentJSON(now.Add(time.Millisecond))
	if code, body := do(t, app, http.MethodPut, "/internal/events/req-res-2", i2); code != http.StatusCreated {
		t.Fatalf("intent 2: %d %s", code, body)
	}
	if code, body := do(t, app, http.MethodPatch, "/internal/events/req-res-2", `{"outcome":"responded","status":201,"resource":"todo:01t2"}`); code != http.StatusNoContent {
		t.Fatalf("outcome 2: %d %s", code, body)
	}

	// 3. Rejected intent with resource is indexed in the resource log.
	i3 := strings.Replace(userIntentJSON(now.Add(2*time.Millisecond)), `"user_agent": null`, `"user_agent": null, "resource": "todo:01t1", "outcome": "rejected", "status": 403`, 1)
	if code, body := do(t, app, http.MethodPut, "/internal/events/req-res-3", i3); code != http.StatusCreated {
		t.Fatalf("intent 3: %d %s", code, body)
	}

	// 4. Tier 2 service event with resource is indexed in the resource log.
	svcBody := fmt.Sprintf(`{
		"idempotency_key": "svc-res-1",
		"occurred_at": %q,
		"service": "api",
		"action": "todo.nudged",
		"actor": {"type": "user", "user_id": "01j9zx7u"},
		"resource": "todo:01t1"
	}`, now.Add(3*time.Millisecond).Format(time.RFC3339Nano))
	if code, body := do(t, app, http.MethodPost, "/internal/events", svcBody); code != http.StatusCreated {
		t.Fatalf("service event: %d %s", code, body)
	}

	// GET /resources/todo/01t1/audit-events sees intent 1, rejected 3, and service event 4 (3 events), all with resource=todo:01t1.
	code, body := do(t, app, http.MethodGet, "/resources/todo/01t1/audit-events", "")
	if code != http.StatusOK {
		t.Fatalf("list resource 01t1: %d %s", code, body)
	}
	var resList listResponse
	if err := json.Unmarshal(body, &resList); err != nil {
		t.Fatal(err)
	}
	if len(resList.AuditEvents) != 3 {
		t.Fatalf("expected 3 events for todo:01t1, got %d: %s", len(resList.AuditEvents), body)
	}
	for _, ev := range resList.AuditEvents {
		if ev.Resource == nil || *ev.Resource != "todo:01t1" {
			t.Fatalf("unexpected resource in todo:01t1 log: %+v", ev)
		}
	}

	// GET /resources/todo/01t2/audit-events sees outcome-attached event 2.
	code, body = do(t, app, http.MethodGet, "/resources/todo/01t2/audit-events", "")
	if code != http.StatusOK {
		t.Fatalf("list resource 01t2: %d %s", code, body)
	}
	var res2 listResponse
	if err := json.Unmarshal(body, &res2); err != nil {
		t.Fatal(err)
	}
	if len(res2.AuditEvents) != 1 || res2.AuditEvents[0].Resource == nil || *res2.AuditEvents[0].Resource != "todo:01t2" {
		t.Fatalf("expected 1 event for todo:01t2, got %s", body)
	}

	// GET /users/01j9zx7u/audit-events?resource=todo:01t2 returns only event 2.
	code, body = do(t, app, http.MethodGet, "/users/01j9zx7u/audit-events?resource=todo:01t2", "")
	if code != http.StatusOK {
		t.Fatalf("list user filtered: %d %s", code, body)
	}
	var userFiltered listResponse
	if err := json.Unmarshal(body, &userFiltered); err != nil {
		t.Fatal(err)
	}
	if len(userFiltered.AuditEvents) != 1 || userFiltered.AuditEvents[0].RequestID == nil || *userFiltered.AuditEvents[0].RequestID != "req-res-2" {
		t.Fatalf("expected only req-res-2, got %s", body)
	}
}
