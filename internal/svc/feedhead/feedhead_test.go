package feedhead_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
