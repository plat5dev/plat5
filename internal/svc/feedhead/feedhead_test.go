package feedhead_test

import (
	"context"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

func TestCursorParseCompareAndString(t *testing.T) {
	c := feedhead.Cursor{Timeline: "tl-1", Xid: 1042, Seq: 17}
	s := c.String()
	if s != "tl-1:1042:17" {
		t.Fatalf("String() = %q", s)
	}
	parsed, err := feedhead.ParseCursor(s)
	if err != nil || parsed != c {
		t.Fatalf("ParseCursor = (%+v, %v), want %+v", parsed, err, c)
	}
	for _, bad := range []string{"", "123", "tl:1", "bad!tl:1:1", "tl:-1:1", "tl:1:-5", "tl:1:2:3"} {
		if _, err := feedhead.ParseCursor(bad); err == nil {
			t.Fatalf("ParseCursor(%q) should fail", bad)
		}
	}
	a := feedhead.Cursor{Timeline: "tl-1", Xid: 10, Seq: 5}
	b := feedhead.Cursor{Timeline: "tl-1", Xid: 10, Seq: 6}
	d := feedhead.Cursor{Timeline: "tl-1", Xid: 11, Seq: 1}
	if a.Compare(b) >= 0 || b.Compare(d) >= 0 || d.Compare(a) <= 0 || a.Compare(a) != 0 {
		t.Fatal("Cursor.Compare ordering failed")
	}
}

func TestHeadSyncIfEpochPreventsStaleOverwriteAndWakesOnTimelineFork(t *testing.T) {
	h := feedhead.New()
	h.Sync(feedhead.Cursor{Timeline: "tl-a", Xid: 100, Seq: 10})

	// Simulate Follow reading stale cursor (100:10) before an Advance to (100:20).
	epoch := h.AdvanceEpoch()
	h.Advance(feedhead.Cursor{Timeline: "tl-a", Xid: 100, Seq: 20})
	// Stale SyncIfEpoch with old epoch must NOT roll back head or spuriously wake waiters at 100:20.
	h.SyncIfEpoch(feedhead.Cursor{Timeline: "tl-a", Xid: 100, Seq: 10}, epoch)
	if got := h.Current(); got.Seq != 20 {
		t.Fatalf("stale SyncIfEpoch overwrote head: got %+v", got)
	}

	// Waiter at current cursor sleeps until timeline changes (PITR fork) even if xid/seq matches!
	waitDone := make(chan bool, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		waitDone <- h.WaitPast(ctx, feedhead.Cursor{Timeline: "tl-a", Xid: 100, Seq: 20})
	}()

	time.Sleep(10 * time.Millisecond)
	h.SyncIfEpoch(feedhead.Cursor{Timeline: "tl-b", Xid: 100, Seq: 20}, h.AdvanceEpoch())
	if !<-waitDone {
		t.Fatal("WaitPast must wake immediately on timeline change")
	}
}

func TestHeadConcurrentFollowAdvanceResetRace(t *testing.T) {
	h := feedhead.New()
	var (
		mu       sync.Mutex
		timeline = "tl-1"
		xid      = uint64(1)
		seq      = int64(0)
	)
	read := func(context.Context) (feedhead.Cursor, error) {
		mu.Lock()
		c := feedhead.Cursor{Timeline: timeline, Xid: xid, Seq: seq}
		mu.Unlock()
		return c, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	var followWG sync.WaitGroup
	followWG.Add(1)
	go func() {
		defer followWG.Done()
		h.Follow(ctx, read, 2*time.Millisecond, nil)
	}()

	var woken atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			after := feedhead.Cursor{}
			for step := 0; step < 30; step++ {
				if !h.WaitPast(ctx, after) {
					return
				}
				woken.Add(1)
				after = h.Current()
			}
		}()
	}

	// Concurrent writers advancing, notifying, and triggering a mid-run timeline reset.
	for i := 1; i <= 40; i++ {
		mu.Lock()
		if i == 20 {
			timeline = "tl-2"
			xid = 1
			seq = 1
		} else {
			xid++
			seq += 2
		}
		cur := feedhead.Cursor{Timeline: timeline, Xid: xid, Seq: seq}
		mu.Unlock()
		if i%2 == 0 {
			h.Advance(cur)
		}
		h.Notify()
		time.Sleep(time.Millisecond)
	}

	cancel()
	followWG.Wait()
	wg.Wait()
	if woken.Load() == 0 {
		t.Fatal("expected readers to wake during concurrent Follow/Advance/reset")
	}
}

type fakeExecer struct {
	sql  string
	args []any
	err  error
}

func (f *fakeExecer) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.sql = sql
	f.args = args
	return pgconn.CommandTag{}, f.err
}

func TestValidChannelAndPGNotify(t *testing.T) {
	for _, good := range []string{"plat5_config_head", "plat5_identity_events", "a", "a_1_b", strings.Repeat("a", 63)} {
		if !feedhead.ValidChannel(good) {
			t.Fatalf("ValidChannel(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"", "1abc", "Upper", "a-b", "a;DROP TABLE x", strings.Repeat("a", 64)} {
		if feedhead.ValidChannel(bad) {
			t.Fatalf("ValidChannel(%q) = true, want false", bad)
		}
	}

	// Nil and typed-nil pools are no-ops.
	if err := feedhead.PGNotify(context.Background(), nil, "plat5_config_head", "1"); err != nil {
		t.Fatalf("nil execer: %v", err)
	}
	var nilPool *pgxpool.Pool
	if err := feedhead.PGNotify(context.Background(), nilPool, "plat5_config_head", "1"); err != nil {
		t.Fatalf("typed-nil pool: %v", err)
	}

	fe := &fakeExecer{}
	if err := feedhead.PGNotify(context.Background(), fe, "bad-channel", "1"); err == nil {
		t.Fatal("expected invalid channel error")
	}
	if err := feedhead.PGNotify(context.Background(), fe, "plat5_config_head", "42"); err != nil {
		t.Fatalf("PGNotify: %v", err)
	}
	if fe.sql != "SELECT pg_notify($1, $2)" || len(fe.args) != 2 || fe.args[0] != "plat5_config_head" || fe.args[1] != "42" {
		t.Fatalf("unexpected exec call: sql=%q args=%v", fe.sql, fe.args)
	}
}

func TestHeadFollowWithPostgresListenAndFallback(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()

	var curSeq atomic.Int64
	read := func(context.Context) (feedhead.Cursor, error) {
		return feedhead.Cursor{Timeline: "tl-pg", Xid: 1, Seq: curSeq.Load()}, nil
	}

	ch := "plat5_feedhead_test_ch"
	h := feedhead.NewWithOptions(feedhead.Options{Pool: pool, ListenChannel: ch})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Long poll interval proves LISTEN/NOTIFY wakes Follow in milliseconds.
		h.Follow(ctx, read, 10*time.Second, nil)
	}()

	time.Sleep(100 * time.Millisecond) // allow LISTEN to subscribe
	waitDone := make(chan bool, 1)
	go func() {
		waitDone <- h.WaitPast(ctx, feedhead.Cursor{Timeline: "tl-pg", Xid: 1, Seq: 0})
	}()

	time.Sleep(25 * time.Millisecond)
	curSeq.Store(5)
	start := time.Now()
	if err := feedhead.PGNotify(ctx, pool, ch, "5"); err != nil {
		t.Fatalf("PGNotify: %v", err)
	}
	select {
	case woke := <-waitDone:
		if !woke {
			t.Fatal("WaitPast returned false")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("LISTEN wakeup took too long: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for PG LISTEN/NOTIFY wakeup")
	}

	cancel()
	wg.Wait()
}
