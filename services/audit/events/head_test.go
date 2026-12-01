package events

import (
	"context"
	"testing"
	"time"
)

func TestHeadSyncIgnoresStaleLowerSeqAfterConcurrentAdvance(t *testing.T) {
	h := NewHead()
	h.Advance(10)

	// Capture epoch before a store read returns 10, while another goroutine
	// concurrently advances the head to 11.
	epoch := h.Epoch()
	h.Advance(11)
	if h.Epoch() != epoch+1 {
		t.Fatalf("expected advanceEpoch to increment on forward Advance: got %d, want %d", h.Epoch(), epoch+1)
	}

	// Sync with the stale read (10) from the earlier epoch must be ignored:
	// h.seq stays 11 and h.gen stays 0.
	h.Sync(10, epoch)

	h.mu.Lock()
	gotSeq, gotGen := h.seq, h.gen
	h.mu.Unlock()
	if gotSeq != 11 {
		t.Fatalf("stale Sync rewound seq: got %d, want 11", gotSeq)
	}
	if gotGen != 0 {
		t.Fatalf("stale Sync bumped gen: got %d, want 0", gotGen)
	}

	// A non-advancing Advance(11) must not bump advanceEpoch.
	curEpoch := h.Epoch()
	h.Advance(11)
	if h.Epoch() != curEpoch {
		t.Fatalf("non-forward Advance bumped advanceEpoch: got %d, want %d", h.Epoch(), curEpoch)
	}
}

func TestHeadSyncDBResetStillRewindsAndWakesWaiters(t *testing.T) {
	h := NewHead()
	h.Advance(10)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	woke := make(chan bool, 1)
	go func() {
		woke <- h.WaitPast(ctx, 10)
	}()

	// Let WaitPast park on h.changed.
	time.Sleep(20 * time.Millisecond)

	// Real DB reset: epoch captured before store read matches current epoch,
	// and store reports a lower head (0).
	epoch := h.Epoch()
	h.Sync(0, epoch)

	h.mu.Lock()
	gotSeq, gotGen := h.seq, h.gen
	h.mu.Unlock()
	if gotSeq != 0 {
		t.Fatalf("DB reset Sync did not rewind seq: got %d, want 0", gotSeq)
	}
	if gotGen != 1 {
		t.Fatalf("DB reset Sync did not bump gen: got %d, want 1", gotGen)
	}

	select {
	case ok := <-woke:
		if !ok {
			t.Fatal("WaitPast returned false on DB reset, want true")
		}
	case <-time.After(time.Second):
		t.Fatal("WaitPast did not wake on DB reset")
	}
}
