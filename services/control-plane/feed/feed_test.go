package feed_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plat5dev/plat5/control-plane/feed"
)

func TestFeedObserveCloseAndOnChange(t *testing.T) {
	f := feed.New(0)
	var observed int64
	f.SetOnChange(func(rev int64) { observed = rev })

	done := make(chan bool, 1)
	go func() {
		done <- f.WaitPast(context.Background(), 0, 2*time.Second)
	}()
	time.Sleep(10 * time.Millisecond)
	f.Observe(3)
	if !<-done {
		t.Fatal("Observe must wake waiters")
	}
	if f.Head() != 3 || observed != 3 {
		t.Fatalf("head=%d observed=%d, want 3", f.Head(), observed)
	}

	// Close immediately unblocks waiters returning false.
	done2 := make(chan bool, 1)
	go func() {
		done2 <- f.WaitPast(context.Background(), 3, 5*time.Second)
	}()
	time.Sleep(10 * time.Millisecond)
	f.Close()
	select {
	case woke := <-done2:
		if woke {
			t.Fatal("Close must return false from WaitPast")
		}
	case <-time.After(time.Second):
		t.Fatal("WaitPast did not unblock on Close")
	}
}

type fakeHeadReader struct {
	rev atomic.Int64
}

func (r *fakeHeadReader) Head(context.Context) (int64, error) {
	return r.rev.Load(), nil
}

func TestFeedNotifyWakesFollowImmediately(t *testing.T) {
	reader := &fakeHeadReader{}
	f := feed.New(0)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		f.Follow(ctx, reader, nil)
	}()

	waitDone := make(chan bool, 1)
	go func() {
		waitDone <- f.WaitPast(ctx, 0, 2*time.Second)
	}()

	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	reader.rev.Store(4)
	f.Notify()

	select {
	case woke := <-waitDone:
		if !woke || f.Head() != 4 {
			t.Fatalf("woke=%v head=%d, want true / 4", woke, f.Head())
		}
		if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
			t.Fatalf("Notify wakeup took too long (expected <PollInterval): %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("WaitPast did not wake after Notify")
	}

	cancel()
	wg.Wait()
}
