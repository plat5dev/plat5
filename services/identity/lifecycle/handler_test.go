package lifecycle

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/pgxpool"

	apierrors "github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/internal/testdb"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

func testApp(h *Handler) *fiber.App {
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	app.Get(Path, h.List)
	return app
}

func following(t *testing.T, pool *pgxpool.Pool, wait time.Duration) (*Handler, *fiber.App) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h := NewHandler(NewStore(pool), wait)
	go h.Follow(ctx, 5*time.Millisecond, nopLogger())
	return h, testApp(h)
}

func do(t *testing.T, app *fiber.App, path string) (int, http.Header, []byte) {
	t.Helper()
	resp, err := app.Test(httptest.NewRequest("GET", path, nil), fiber.TestConfig{Timeout: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, raw
}

func getWait(t *testing.T, app *fiber.App, path string) (int, map[string]any) {
	t.Helper()
	status, _, raw := do(t, app, path)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("%s: %s: %v", path, raw, err)
	}
	return status, body
}

func get(t *testing.T, app *fiber.App, query string) (int, map[string]any) {
	t.Helper()
	return getWait(t, app, Path+query)
}

func fields(e map[string]any) []string {
	return slices.Sorted(maps.Keys(e))
}

func eventIDs(body map[string]any) []string {
	var out []string
	for _, e := range body["events"].([]any) {
		out = append(out, e.(map[string]any)["id"].(string))
	}
	return out
}

func eventTypes(body map[string]any) []string {
	var out []string
	for _, e := range body["events"].([]any) {
		out = append(out, e.(map[string]any)["type"].(string))
	}
	return out
}

func seedSample(t *testing.T, pool *pgxpool.Pool) feedhead.Cursor {
	t.Helper()
	record(t, pool,
		NodeEvent(TypeNodeDeleted, "project", n1, n2, nil),
		MemberEvent(TypeMemberRemoved, m1, "user", n2),
		UserDeleted(u1),
	)
	return waitHeadSeq(t, NewStore(pool), 3)
}

// Each event carries its type's fields and no others, with opaque cursor IDs and Cache-Control: no-store.
func TestEventsShape(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	seedSample(t, pool)
	app := testApp(NewHandler(NewStore(pool), time.Second))

	status, hdr, raw := do(t, app, Path)
	if status != 200 {
		t.Fatalf("status %d: %s", status, raw)
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body["has_more"] != false || !slices.Equal(fields(body), []string{"events", "has_more"}) {
		t.Fatalf("body: %v", body)
	}
	events := body["events"].([]any)
	if len(events) != 3 {
		t.Fatalf("got %d events, want 3", len(events))
	}
	for i, ev := range events {
		m := ev.(map[string]any)
		cur, err := feedhead.ParseCursor(m["id"].(string))
		if err != nil {
			t.Fatalf("event %d id %q invalid cursor: %v", i, m["id"], err)
		}
		if cur.Seq != int64(i+1) {
			t.Fatalf("event %d seq = %d, want %d", i, cur.Seq, i+1)
		}
	}
	e0 := events[0].(map[string]any)
	if e0["type"] != "node.deleted" || e0["kind"] != "project" || e0["node_id"] != n1 || e0["root_id"] != n2 {
		t.Fatalf("event 0: %v", e0)
	}
	if _, has := e0["member_id"]; has {
		t.Fatalf("node event must omit member_id: %v", e0)
	}
	e1 := events[1].(map[string]any)
	if e1["type"] != "member.removed" || e1["member_id"] != m1 || e1["member_type"] != "user" || e1["root_id"] != n2 {
		t.Fatalf("event 1: %v", e1)
	}
	e2 := events[2].(map[string]any)
	if e2["type"] != "user.deleted" || e2["user_id"] != u1 {
		t.Fatalf("event 2: %v", e2)
	}
	if _, has := e2["root_id"]; has {
		t.Fatalf("user event must omit root_id: %v", e2)
	}
}

func TestEmptyLogWaits(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	start := time.Now()
	status, _, raw := do(t, testApp(NewHandler(NewStore(pool), 80*time.Millisecond)), Path)
	if status != 204 || len(raw) != 0 || time.Since(start) < 70*time.Millisecond {
		t.Fatalf("status %d after %v: %q", status, time.Since(start), raw)
	}
}

func TestPagesAndLimit(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	seedSample(t, pool)
	app := testApp(NewHandler(NewStore(pool), time.Second))

	_, body := get(t, app, "?limit=2")
	ids1 := eventIDs(body)
	if body["has_more"] != true || len(ids1) != 2 {
		t.Fatalf("page 1: %v", body)
	}
	_, body = get(t, app, "?limit=2&after="+ids1[1])
	ids2 := eventIDs(body)
	if body["has_more"] != false || len(ids2) != 1 {
		t.Fatalf("page 2: %v", body)
	}
	// limit > 100 clamps cleanly.
	status, body := get(t, app, "?limit=500")
	if status != 200 || len(eventIDs(body)) != 3 {
		t.Fatalf("limit=500: status=%d body=%v", status, body)
	}
}

func TestTypes(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	seedSample(t, pool)
	app := testApp(NewHandler(NewStore(pool), 50*time.Millisecond))

	_, body := get(t, app, "?types=user.deleted,node.deleted")
	if !slices.Equal(eventTypes(body), []string{"node.deleted", "user.deleted"}) {
		t.Fatalf("types: %v", body)
	}
	_, body = get(t, app, "?types=node.deleted,member.removed&limit=1")
	if !slices.Equal(eventTypes(body), []string{"node.deleted"}) || body["has_more"] != true {
		t.Fatalf("has_more counts only requested types: %v", body)
	}
	// None left of those types after event 2 -> 204.
	_, allBody := get(t, app, "")
	allIDs := eventIDs(allBody)
	if status, _, raw := do(t, app, Path+"?types=node.deleted,member.removed&after="+allIDs[1]); status != 204 {
		t.Fatalf("none left of those types: %d %s", status, raw)
	}
	for _, typ := range Types {
		if status, _, raw := do(t, app, Path+"?types="+typ); status != 200 && status != 204 {
			t.Fatalf("%s: %d %s", typ, status, raw)
		}
	}
}

// Every 422 is VALIDATION_ERROR, naming the param (including legacy integer cursors).
func TestValidation(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	app := testApp(NewHandler(NewStore(pool), time.Hour))
	cases := map[string][]string{
		"after": {"", "abc", "0", "1", "-1", "01", "+1", "1.5", "tl:notnum:1", "tl:1:-1", ":1:1"},
		"limit": {"0", "-1", "x", "1.5"},
		"types": {"", "node.moved", "node.purged,", ",node.purged", "node.purged,,user.deleted", "Node.Purged", "node.*", " node.purged"},
	}
	for param, values := range cases {
		for _, v := range values {
			status, body := get(t, app, "?"+param+"="+urlEscape(v))
			apiErr, _ := body["error"].(map[string]any)
			if status != 422 || apiErr["code"] != "VALIDATION_ERROR" {
				t.Fatalf("%s=%q: status %d %v", param, v, status, body)
			}
			details, _ := apiErr["details"].(map[string]any)
			flds, _ := details["fields"].([]any)
			if len(flds) != 1 || flds[0].(map[string]any)["path"] != param {
				t.Fatalf("%s=%q: names %v", param, v, body)
			}
		}
	}
}

func urlEscape(v string) string {
	out := ""
	for _, r := range v {
		switch r {
		case ' ':
			out += "%20"
		case '+':
			out += "%2B"
		default:
			out += string(r)
		}
	}
	return out
}

// An after past the head OR on a different DB timeline returns 409 CURSOR_AHEAD immediately.
func TestAfterPastHeadAndTimelineMismatch(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	seedSample(t, pool)
	store := NewStore(pool)
	head, err := store.Head(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	app := testApp(NewHandler(store, time.Hour))

	// Same timeline, ahead of head -> 409 CURSOR_AHEAD with reason=ahead details.
	ahead := feedhead.Cursor{Timeline: head.Timeline, Xid: head.Xid + 100, Seq: head.Seq + 1}
	start := time.Now()
	status, body := get(t, app, "?after="+ahead.String())
	e, _ := body["error"].(map[string]any)
	aheadDetails, _ := e["details"].(map[string]any)
	if status != 409 || e["code"] != "CURSOR_AHEAD" || aheadDetails["reason"] != "ahead" || time.Since(start) > time.Second {
		t.Fatalf("ahead: status %d after %v: %v", status, time.Since(start), body)
	}

	// Different timeline (e.g. PITR fork / DB restore) -> 409 CURSOR_AHEAD with timeline_mismatch details.
	otherTL := feedhead.Cursor{Timeline: "differenttimeline0000", Xid: 1, Seq: 1}
	start = time.Now()
	status, body = get(t, app, "?after="+otherTL.String())
	e, _ = body["error"].(map[string]any)
	details, _ := e["details"].(map[string]any)
	if status != 409 || e["code"] != "CURSOR_AHEAD" || details["reason"] != "timeline_mismatch" || time.Since(start) > time.Second {
		t.Fatalf("timeline mismatch: status %d after %v: %v", status, time.Since(start), body)
	}
}

func TestWaitEndsIn204(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	seedSample(t, pool)
	head, err := NewStore(pool).Head(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, app := following(t, pool, 80*time.Millisecond)
	start := time.Now()
	status, _, raw := do(t, app, Path+"?after="+head.String())
	if status != 204 || len(raw) != 0 {
		t.Fatalf("status %d: %s", status, raw)
	}
	if waited := time.Since(start); waited < 70*time.Millisecond || waited > 2*time.Second {
		t.Fatalf("waited %v", waited)
	}
}

func TestWaitReturnsOnNotifyAndFollow(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	seedSample(t, pool)
	head, err := NewStore(pool).Head(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h, app := following(t, pool, 10*time.Second)

	go func() {
		time.Sleep(30 * time.Millisecond)
		if err := write(pool, NodeEvent(TypeNodePurged, "project", n1, n2, nil)); err != nil {
			t.Error(err)
			return
		}
		h.Notify()
	}()
	start := time.Now()
	status, body := get(t, app, "?after="+head.String())
	if status != 200 || !slices.Equal(eventTypes(body), []string{"node.purged"}) || time.Since(start) > 5*time.Second {
		t.Fatalf("status %d after %v: %v", status, time.Since(start), body)
	}
}

func TestTypesFilterWaits(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	seedSample(t, pool)
	head, err := NewStore(pool).Head(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h, app := following(t, pool, 10*time.Second)
	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = write(pool, NodeEvent(TypeNodeCreated, "project", n1, n2, nil))
		h.Notify()
		time.Sleep(50 * time.Millisecond)
		_ = write(pool, UserDeleted(u2))
		h.Notify()
	}()
	status, body := get(t, app, "?after="+head.String()+"&types=user.deleted")
	if status != 200 || !slices.Equal(eventTypes(body), []string{"user.deleted"}) {
		t.Fatalf("status %d: %v", status, body)
	}
}

// When Close() is called (shutdown), waiting reads end immediately with 204.
func TestShutdownEndsWaits(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	seedSample(t, pool)
	head, err := NewStore(pool).Head(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h, app := following(t, pool, time.Hour)
	go func() {
		time.Sleep(40 * time.Millisecond)
		h.Close()
	}()
	start := time.Now()
	if status, _, _ := do(t, app, Path+"?after="+head.String()); status != 204 || time.Since(start) > 2*time.Second {
		t.Fatalf("status %d after %v", status, time.Since(start))
	}
}

// Postgres unavailable is 503 SERVICE_UNAVAILABLE, with or without after.
func TestPostgresDownIs503(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://plat5:plat5@127.0.0.1:1/plat5?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	app := testApp(NewHandler(NewStore(pool), time.Second))
	for _, query := range []string{"", "?after=tl:1:1"} {
		status, body := get(t, app, query)
		e, _ := body["error"].(map[string]any)
		if status != 503 || e["code"] != "SERVICE_UNAVAILABLE" {
			t.Fatalf("%q: %d %v", query, status, body)
		}
	}
}

func TestResponseSerializesCreatorMemberID(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	parent := n1
	evWithCreator := NodeCreatedEvent("organization", n1, n1, nil, m1)
	evWithCreator.Cursor = feedhead.Cursor{Timeline: "tl", Xid: 1, Seq: 1}
	evWithCreator.OccurredAt = now

	evWithoutCreator := NodeCreatedEvent("project", n2, n1, &parent, "")
	evWithoutCreator.Cursor = feedhead.Cursor{Timeline: "tl", Xid: 1, Seq: 2}
	evWithoutCreator.OccurredAt = now

	evDeleted := NodeEvent(TypeNodeDeleted, "project", n2, n1, &parent)
	evDeleted.Cursor = feedhead.Cursor{Timeline: "tl", Xid: 1, Seq: 3}
	evDeleted.OccurredAt = now

	raw, err := json.Marshal(response([]*Event{&evWithCreator, &evWithoutCreator, &evDeleted}, false))
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	events := body["events"].([]any)
	e0 := events[0].(map[string]any)
	if e0["creator_member_id"] != m1 {
		t.Fatalf("expected creator_member_id=%q on node.created, got %v", m1, e0)
	}
	e1 := events[1].(map[string]any)
	if _, has := e1["creator_member_id"]; has {
		t.Fatalf("empty creator_member_id should be omitted, got %v", e1)
	}
	e2 := events[2].(map[string]any)
	if _, has := e2["creator_member_id"]; has {
		t.Fatalf("node.deleted should omit creator_member_id, got %v", e2)
	}
}

func TestResponseSerializesRequestID(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	reqID := "req-corr-42"
	emptyReqID := ""

	evWithReq := UserCreated(u1)
	evWithReq.Cursor = feedhead.Cursor{Timeline: "tl", Xid: 1, Seq: 1}
	evWithReq.OccurredAt = now
	evWithReq.RequestID = &reqID

	evEmptyReq := UserSuspended(u1)
	evEmptyReq.Cursor = feedhead.Cursor{Timeline: "tl", Xid: 1, Seq: 2}
	evEmptyReq.OccurredAt = now
	evEmptyReq.RequestID = &emptyReqID

	evNilReq := UserDeleted(u1)
	evNilReq.Cursor = feedhead.Cursor{Timeline: "tl", Xid: 1, Seq: 3}
	evNilReq.OccurredAt = now

	raw, err := json.Marshal(response([]*Event{&evWithReq, &evEmptyReq, &evNilReq}, false))
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	events := body["events"].([]any)
	if events[0].(map[string]any)["request_id"] != "req-corr-42" {
		t.Fatalf("expected request_id=req-corr-42, got %v", events[0])
	}
	if _, has := events[1].(map[string]any)["request_id"]; has {
		t.Fatalf("empty request_id should be omitted, got %v", events[1])
	}
	if _, has := events[2].(map[string]any)["request_id"]; has {
		t.Fatalf("nil request_id should be omitted, got %v", events[2])
	}
}

func TestRecordCommitCapturesContextRequestID(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	ctx := httpx.WithRequestID(context.Background(), "req-ctx-99")

	// Single-event commit captures context request_id.
	tx1, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RecordCommit(ctx, tx1, []Event{UserCreated(u1)}, nil); err != nil {
		_ = tx1.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// Multi-event batch commit captures context request_id, while background commit leaves it NULL.
	tx2, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RecordCommit(ctx, tx2, []Event{UserSuspended(u1), UserReactivated(u1)}, nil); err != nil {
		_ = tx2.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx2.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	record(t, pool, UserDeleted(u1))

	store := NewStore(pool)
	waitHeadSeq(t, store, 4)
	app := testApp(NewHandler(store, time.Second))
	status, body := get(t, app, "")
	if status != 200 {
		t.Fatalf("status=%d body=%v", status, body)
	}
	events := body["events"].([]any)
	if len(events) != 4 {
		t.Fatalf("got %d events, want 4", len(events))
	}
	for i := range 3 {
		if got := events[i].(map[string]any)["request_id"]; got != "req-ctx-99" {
			t.Fatalf("event %d request_id = %v, want req-ctx-99", i, got)
		}
	}
	if _, has := events[3].(map[string]any)["request_id"]; has {
		t.Fatalf("background event without request_id should omit field, got %v", events[3])
	}
}
