package feed

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const PollInterval = time.Second

// HeadReader reads the current revision head from Postgres.
type HeadReader interface {
	Head(ctx context.Context) (int64, error)
}

// Feed tracks the current revision head and wakes long-polling readers when
// the head advances (local write or cross-replica poll) or resets.
type Feed struct {
	mu         sync.Mutex
	head       int64
	writeEpoch uint64
	notify     chan struct{}
}

// New creates a Feed initialized at initialRevision.
func New(initialRevision int64) *Feed {
	return &Feed{
		head:   initialRevision,
		notify: make(chan struct{}),
	}
}

// StartPoller spawns a background Postgres head poller until ctx is cancelled.
func (f *Feed) StartPoller(ctx context.Context, reader HeadReader, logger *slog.Logger) {
	go func() {
		ticker := time.NewTicker(PollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				epoch := f.epoch()
				pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				rev, err := reader.Head(pollCtx)
				cancel()
				if err != nil {
					if ctx.Err() == nil && logger != nil {
						logger.Warn("control-plane head poll failed", "error", err)
					}
					continue
				}
				f.Sync(rev, epoch)
			}
		}
	}()
}

func (f *Feed) epoch() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writeEpoch
}

// Head returns the current tracked revision.
func (f *Feed) Head() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.head
}

// Advance moves head forward after a local write (never backward).
func (f *Feed) Advance(revision int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writeEpoch++
	if revision > f.head {
		f.head = revision
		close(f.notify)
		f.notify = make(chan struct{})
	}
}

// Sync reconciles head with a Postgres poll result (including downward resets),
// ignoring stale reads superseded by a local write.
func (f *Feed) Sync(revision int64, observedEpoch uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeEpoch != observedEpoch {
		return
	}
	if revision != f.head {
		f.head = revision
		close(f.notify)
		f.notify = make(chan struct{})
	}
}

// WaitPast blocks until head differs from after, wait expires, or ctx is done.
// Returns true iff head != after.
func (f *Feed) WaitPast(ctx context.Context, after int64, wait time.Duration) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		f.mu.Lock()
		if f.head != after {
			f.mu.Unlock()
			return true
		}
		ch := f.notify
		f.mu.Unlock()

		select {
		case <-ch:
		case <-timer.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}
