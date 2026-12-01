package events

import (
	"context"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// LongPollWait is how long GET /internal/events waits for a newly finalized
// event before answering 204.
const LongPollWait = 25 * time.Second

// PollInterval is how often each audit process reads export_seq's head, so an
// event finalized through any replica reaches waiting readers of every replica
// within about that long.
const PollInterval = time.Second

// ExportPath is the deployment-wide export feed path on the internal port.
// Mounted on its own, off traces and request metrics.
const ExportPath = "/internal/events"

// Head tracks the newest finalized_seq this process has seen, for waiting
// long-poll readers.
type Head struct {
	mu           sync.Mutex
	seq          int64
	gen          uint64        // bumped when seq moves downward (DB reset)
	advanceEpoch uint64        // bumped on each forward Advance, to ignore stale Sync reads
	changed      chan struct{} // closed when seq changes
	stopped      chan struct{} // closed when Follow returns
}

func NewHead() *Head {
	return &Head{changed: make(chan struct{}), stopped: make(chan struct{})}
}

// Epoch returns the current advance epoch. Callers must capture it before
// reading the export head from the store and pass it to Sync so a concurrent
// Advance is never mistaken for a DB reset.
func (h *Head) Epoch() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.advanceEpoch
}

// Advance moves the head forward and wakes waiting readers. Never backward.
func (h *Head) Advance(seq int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if seq > h.seq {
		h.seq = seq
		h.advanceEpoch++
		close(h.changed)
		h.changed = make(chan struct{})
	}
}

// Sync updates the head from a fresh store read and wakes waiting readers on
// any change. Moving downward (after a DB reset) bumps the generation so
// waiters past the new head wake promptly for CURSOR_AHEAD, unless an Advance
// raced with the store read (readEpoch != h.advanceEpoch), in which case the
// stale lower value is ignored.
func (h *Head) Sync(seq int64, readEpoch uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if seq == h.seq {
		return
	}
	if seq < h.seq {
		if readEpoch != h.advanceEpoch {
			return
		}
		h.gen++
	}
	h.seq = seq
	close(h.changed)
	h.changed = make(chan struct{})
}

// WaitPast waits until the head is past after (or resets below it), ctx ends,
// or Follow stops. True if the caller should re-read the feed.
func (h *Head) WaitPast(ctx context.Context, after int64) bool {
	h.mu.Lock()
	startGen := h.gen
	h.mu.Unlock()
	for {
		if ctx.Err() != nil {
			return false
		}
		select {
		case <-h.stopped:
			return false
		default:
		}
		h.mu.Lock()
		seq, gen, changed := h.seq, h.gen, h.changed
		h.mu.Unlock()
		if seq > after || gen != startGen || (gen > 0 && seq < after) {
			return true
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return false
		case <-h.stopped:
			return false
		}
	}
}

// Follow reads the export head every interval until ctx ends. When it returns,
// waiting readers stop waiting, so shutdown isn't held up by long-polls.
func (h *Head) Follow(ctx context.Context, read func(context.Context) (int64, error), interval time.Duration, log zerolog.Logger) {
	defer close(h.stopped)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		epoch := h.Epoch()
		if seq, err := read(ctx); err == nil {
			h.Sync(seq, epoch)
		} else if ctx.Err() == nil {
			log.Warn().Err(err).Msg("audit export head poll failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
