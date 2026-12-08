package lifecycle

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	apierrors "github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/testdb"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

type fakeConfigRev struct {
	rev     atomic.Int64
	mu      sync.Mutex
	changed chan struct{}
}

func newFakeConfigRev(initial int64) *fakeConfigRev {
	f := &fakeConfigRev{}
	f.rev.Store(initial)
	return f
}

func (f *fakeConfigRev) Revision() int64 { return f.rev.Load() }

func (f *fakeConfigRev) Set(rev int64) {
	f.rev.Store(rev)
	f.mu.Lock()
	if f.changed != nil {
		close(f.changed)
		f.changed = nil
	}
	f.mu.Unlock()
}

func (f *fakeConfigRev) Changed() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.changed == nil {
		f.changed = make(chan struct{})
	}
	return f.changed
}

func waitInvSeq(t *testing.T, store *InvalidationStore, wantSeq int64) (feedhead.Cursor, feedhead.Cursor) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		head, pruned, err := store.State(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if head.Seq >= wantSeq {
			return head, pruned
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for visible invalidation seq >= %d (got %+v)", wantSeq, head)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestInvalidationsStoreAndWatermark(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	ctx := context.Background()
	store := NewInvalidationStore(pool)

	head, pruned, err := store.State(ctx)
	if err != nil || head.Timeline == "" || head.Xid != 0 || head.Seq != 0 || !pruned.IsZero() {
		t.Fatalf("empty state: head=%+v pruned=%+v err=%v", head, pruned, err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	res, err := RecordCommit(ctx, tx, nil, []Invalidation{
		InvalidateKey("01k1"),
		InvalidateMember("01m1"),
		InvalidateRoot("01r1"),
	})
	if err != nil || !res.WroteInvalidations {
		_ = tx.Rollback(ctx)
		t.Fatalf("RecordCommit: res=%+v err=%v", res, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	head, pruned = waitInvSeq(t, store, 3)
	if head.Seq != 3 || !pruned.IsZero() {
		t.Fatalf("after insert: head=%+v pruned=%+v", head, pruned)
	}

	// Verify InvalidationHeadExpr matches store.State().
	var exprRaw string
	if err := pool.QueryRow(ctx, `SELECT `+InvalidationHeadExpr).Scan(&exprRaw); err != nil {
		t.Fatal(err)
	}
	exprCur, err := ParseInvalidationCursor(exprRaw)
	if err != nil || exprCur != head {
		t.Fatalf("InvalidationHeadExpr = %q (%+v), want %+v (err=%v)", exprRaw, exprCur, head, err)
	}

	all, err := store.List(ctx, feedhead.Cursor{}, 10)
	if err != nil || len(all) != 3 {
		t.Fatalf("list all: %+v %v", all, err)
	}
	list, err := store.List(ctx, all[0].Cursor, 10)
	if err != nil || len(list) != 2 || list[0].Scope != ScopeMember || list[1].Scope != ScopeRoot {
		t.Fatalf("list after first: %+v %v", list, err)
	}

	// Prune everything and verify watermark advances to head and effective head stays unchanged.
	if _, err := pool.Exec(ctx, `UPDATE admit_invalidations SET created_at = now() - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	removed, err := store.PruneOlderThan(ctx, time.Hour)
	if err != nil || removed != 3 {
		t.Fatalf("prune: removed=%d err=%v", removed, err)
	}
	head2, pruned2, err := store.State(ctx)
	if err != nil || head2 != head || pruned2 != head {
		t.Fatalf("after prune: head=%+v pruned=%+v want=%+v err=%v", head2, pruned2, head, err)
	}
}

func TestInvalidationHandlerLongPollAndReset(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store := NewInvalidationStore(pool)
	cfgRev := newFakeConfigRev(5)
	h := NewInvalidationHandler(store, cfgRev, 200*time.Millisecond)
	go h.Follow(ctx, 10*time.Millisecond, nopLogger())

	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	app.Get(InvalidationsPath, h.List)

	get := func(path string) *http.Response {
		t.Helper()
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, path, nil), fiber.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Initial sync (no after) returns immediately with opaque head="<tl>:0:0", config_revision=5.
	resp := get(InvalidationsPath)
	if resp.StatusCode != 200 {
		t.Fatalf("initial sync status=%d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var body InvalidationResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	initCur, err := feedhead.ParseCursor(body.Head)
	if err != nil || initCur.Xid != 0 || initCur.Seq != 0 || body.ConfigRevision != 5 || body.Reset || len(body.Events) != 0 {
		t.Fatalf("initial sync body=%+v err=%v", body, err)
	}

	// 2. Idle poll times out with 204.
	resp = get(InvalidationsPath + "?after=" + body.Head + "&config_revision=5")
	_ = resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("idle poll status=%d, want 204", resp.StatusCode)
	}

	// 3. Long poll wakes on config_revision change (and also on revision rewind).
	done := make(chan InvalidationResponse, 1)
	go func() {
		r := get(InvalidationsPath + "?after=" + initCur.String() + "&config_revision=5")
		var out InvalidationResponse
		_ = json.NewDecoder(r.Body).Decode(&out)
		_ = r.Body.Close()
		done <- out
	}()
	time.Sleep(25 * time.Millisecond)
	cfgRev.Set(6)
	got := <-done
	if got.ConfigRevision != 6 || got.Reset {
		t.Fatalf("config rev wake: %+v", got)
	}

	// Lagging replica (client has 6, server still on 4) MUST NOT spin-loop with immediate 200:
	// it long-polls until wait expires and returns 204.
	cfgRev.Set(4)
	lagStart := time.Now()
	resp = get(InvalidationsPath + "?after=" + initCur.String() + "&config_revision=6")
	_ = resp.Body.Close()
	if resp.StatusCode != 204 || time.Since(lagStart) < 150*time.Millisecond {
		t.Fatalf("lagging replica must long-poll to 204 (not spin 200): status=%d elapsed=%v", resp.StatusCode, time.Since(lagStart))
	}
	cfgRev.Set(6)

	// 4. Cursor ahead of head OR on a different timeline returns reset: true immediately.
	ahead := feedhead.Cursor{Timeline: initCur.Timeline, Xid: 999, Seq: 99}
	resp = get(InvalidationsPath + "?after=" + ahead.String() + "&config_revision=6")
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !body.Reset || body.Head != initCur.String() {
		t.Fatalf("cursor ahead: status=%d body=%+v", resp.StatusCode, body)
	}

	otherTL := feedhead.Cursor{Timeline: "otherpitr0000", Xid: 0, Seq: 0}
	resp = get(InvalidationsPath + "?after=" + otherTL.String() + "&config_revision=6")
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !body.Reset || body.Head != initCur.String() {
		t.Fatalf("timeline mismatch: status=%d body=%+v", resp.StatusCode, body)
	}

	// 5. Long poll wakes when a new invalidation commits and Notify is called.
	go func() {
		r := get(InvalidationsPath + "?after=" + initCur.String() + "&config_revision=6")
		var out InvalidationResponse
		_ = json.NewDecoder(r.Body).Decode(&out)
		_ = r.Body.Close()
		done <- out
	}()
	time.Sleep(25 * time.Millisecond)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RecordCommit(ctx, tx, nil, []Invalidation{InvalidateUser("01u1")}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	h.Notify()
	got = <-done
	if got.Reset || len(got.Events) != 1 || got.Events[0].Scope != ScopeUser || got.Events[0].Target != "01u1" || got.Head != got.Events[0].ID {
		t.Fatalf("event wake: %+v", got)
	}
	afterFirst := got.Head

	// 6. After pruning all rows, polling at the watermark stays idle (204),
	// while stale cursors behind the pruned watermark reset cleanly.
	if _, err := pool.Exec(ctx, `UPDATE admit_invalidations SET created_at = now() - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PruneOlderThan(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	resp = get(InvalidationsPath + "?after=" + afterFirst + "&config_revision=6")
	_ = resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("post-prune idle poll status=%d, want 204", resp.StatusCode)
	}
	resp = get(InvalidationsPath + "?after=" + initCur.String() + "&config_revision=6")
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !body.Reset || body.Head != afterFirst {
		t.Fatalf("post-prune stale cursor: status=%d body=%+v, want reset=true head=%q", resp.StatusCode, body, afterFirst)
	}
}

type fakeInvStore struct {
	head   feedhead.Cursor
	pruned feedhead.Cursor
}

func (f *fakeInvStore) Head(context.Context) (feedhead.Cursor, error) {
	return f.head, nil
}
func (f *fakeInvStore) State(context.Context) (feedhead.Cursor, feedhead.Cursor, error) {
	return f.head, f.pruned, nil
}
func (f *fakeInvStore) Poll(context.Context, feedhead.Cursor, int) (feedhead.Cursor, feedhead.Cursor, []Invalidation, error) {
	return f.head, f.pruned, nil, nil
}

func TestInvalidationHandlerLaggingReplicaNoSpinLoop(t *testing.T) {
	cur := feedhead.Cursor{Timeline: "tl-unit", Xid: 10, Seq: 5}
	cfgRev := newFakeConfigRev(4) // lagging behind client's config_revision=6
	h := &InvalidationHandler{
		store:  &fakeInvStore{head: cur},
		config: cfgRev,
		head:   feedhead.New(),
		wait:   80 * time.Millisecond,
	}
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	app.Get(InvalidationsPath, h.List)

	// 1. Server rev (4) < client rev (6): must wait full long-poll and return 204 (no spin loop!).
	start := time.Now()
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, InvalidationsPath+"?after="+cur.String()+"&config_revision=6", nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 204 || time.Since(start) < 60*time.Millisecond {
		t.Fatalf("lagging replica: status=%d elapsed=%v, want 204 after wait", resp.StatusCode, time.Since(start))
	}

	// 2. Server catches up mid-poll: 4 -> 5 (still <= 6, keeps waiting) -> 7 (> 6, wakes with 200!).
	done := make(chan InvalidationResponse, 1)
	statusCh := make(chan int, 1)
	go func() {
		r, err := app.Test(httptest.NewRequest(http.MethodGet, InvalidationsPath+"?after="+cur.String()+"&config_revision=6", nil), fiber.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			statusCh <- 0
			return
		}
		statusCh <- r.StatusCode
		var out InvalidationResponse
		_ = json.NewDecoder(r.Body).Decode(&out)
		_ = r.Body.Close()
		done <- out
	}()
	time.Sleep(15 * time.Millisecond)
	cfgRev.Set(5) // still <= 6: must NOT wake with 200
	time.Sleep(15 * time.Millisecond)
	cfgRev.Set(7) // strictly > 6: wakes immediately with 200
	if st := <-statusCh; st != 200 {
		t.Fatalf("expected 200 when server rev advanced past client rev, got %d", st)
	}
	if out := <-done; out.ConfigRevision != 7 || out.Reset {
		t.Fatalf("unexpected response on rev advance: %+v", out)
	}
}

func TestInvalidationHandlerCrossReplicaPGListenWakeup(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	ctx, cancel := context.WithCancel(context.Background())

	store := NewInvalidationStore(pool)
	head, _, err := store.State(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cfgRev := newFakeConfigRev(1)
	peerHandler := NewInvalidationHandler(store, cfgRev, 3*time.Second)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// 10s poll interval proves PG LISTEN/NOTIFY wakes peerHandler in milliseconds.
		peerHandler.Follow(ctx, 10*time.Second, nopLogger())
	}()
	defer func() {
		cancel()
		wg.Wait()
	}()

	time.Sleep(100 * time.Millisecond) // allow LISTEN to subscribe
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	app.Get(InvalidationsPath, peerHandler.List)

	type pollRes struct {
		status int
		body   InvalidationResponse
	}
	resCh := make(chan pollRes, 1)
	go func() {
		r, err := app.Test(httptest.NewRequest(http.MethodGet, InvalidationsPath+"?after="+head.String()+"&config_revision=1", nil), fiber.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			resCh <- pollRes{}
			return
		}
		var out InvalidationResponse
		_ = json.NewDecoder(r.Body).Decode(&out)
		_ = r.Body.Close()
		resCh <- pollRes{status: r.StatusCode, body: out}
	}()

	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	commitRes, err := RecordCommit(ctx, tx, nil, []Invalidation{InvalidateRoot("01peerroot")})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// Announce solely via Postgres NOTIFY (NOT peerHandler.Notify()!).
	NotifyCommit(ctx, pool, commitRes)

	res := <-resCh
	elapsed := time.Since(start)
	if res.status != 200 || len(res.body.Events) != 1 || res.body.Events[0].Target != "01peerroot" {
		t.Fatalf("peer wakeup: status=%d body=%+v", res.status, res.body)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("peer wakeup via PG LISTEN took too long: %v", elapsed)
	}
}
