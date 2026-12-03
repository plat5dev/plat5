package feed_test

import (
	"context"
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
