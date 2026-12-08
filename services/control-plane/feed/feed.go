package feed

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

const PollInterval = time.Second

// HeadReader reads the current revision head from Postgres.
type HeadReader interface {
	Head(ctx context.Context) (int64, error)
}

// Feed tracks the current revision head and wakes long-polling readers when
// the head advances (local write or cross-replica poll/LISTEN) or resets.
type Feed struct {
	mu            sync.Mutex
	head          int64
	writeEpoch    uint64
	notify        chan struct{}
	closed        chan struct{}
	closeOnce     sync.Once
	wake          chan struct{}
	pool          *pgxpool.Pool
	listenChannel string
	onChange      func(int64)
}

// New creates a Feed initialized at initialRevision.
func New(initialRevision int64) *Feed {
	return &Feed{
		head:   initialRevision,
		notify: make(chan struct{}),
		closed: make(chan struct{}),
		wake:   make(chan struct{}, 1),
	}
}

// WithListen configures optional Postgres LISTEN/NOTIFY wakeups for Follow.
// When pool is nil or LISTEN fails/disconnects, Follow falls back to PollInterval.
func (f *Feed) WithListen(pool *pgxpool.Pool, channel string) *Feed {
	f.mu.Lock()
	f.pool = pool
	f.listenChannel = channel
	f.mu.Unlock()
	return f
}

// Notify coalesces an immediate head poll inside Follow.
func (f *Feed) Notify() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// SetOnChange registers an optional callback invoked whenever head changes (e.g. metrics gauge).
func (f *Feed) SetOnChange(fn func(int64)) {
	f.mu.Lock()
	f.onChange = fn
	head := f.head
	f.mu.Unlock()
	if fn != nil {
		fn(head)
	}
}

// Close unblocks all waiting long-pollers immediately during graceful shutdown.
func (f *Feed) Close() {
	f.closeOnce.Do(func() {
		close(f.closed)
	})
}

// Follow polls Postgres on PollInterval (and immediately on Notify or a
// configured Postgres LISTEN notification) until ctx is cancelled, then closes
// the feed. Run inside a WaitGroup-tracked goroutine.
func (f *Feed) Follow(ctx context.Context, reader HeadReader, logger *slog.Logger) {
	f.mu.Lock()
	pool := f.pool
	channel := f.listenChannel
	f.mu.Unlock()

	var listenWG sync.WaitGroup
	if pool != nil && feedhead.ValidChannel(channel) {
		listenWG.Add(1)
		go func() {
			defer listenWG.Done()
			feedhead.Listen(ctx, pool, channel, func(string) { f.Notify() }, logger)
		}()
	}
	defer listenWG.Wait()
	defer f.Close()

	ticker := time.NewTicker(PollInterval)
	defer ticker.Stop()
	poll := func() {
		epoch := f.epoch()
		pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		rev, err := reader.Head(pollCtx)
		cancel()
		if err != nil {
			if ctx.Err() == nil && logger != nil {
				logger.Warn("control-plane head poll failed", "error", err)
			}
			return
		}
		f.Sync(rev, epoch)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.wake:
			poll()
		case <-ticker.C:
			poll()
		}
	}
}

// StartPoller spawns Follow in a background goroutine (for simple callers/tests).
func (f *Feed) StartPoller(ctx context.Context, reader HeadReader, logger *slog.Logger) {
	go f.Follow(ctx, reader, logger)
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
	f.writeEpoch++
	var cb func(int64)
	if revision > f.head {
		f.head = revision
		close(f.notify)
		f.notify = make(chan struct{})
		cb = f.onChange
	}
	f.mu.Unlock()
	if cb != nil {
		cb(revision)
	}
}

// Observe advances head forward when a fresh Postgres read observes a newer
// revision written by another control-plane replica, preventing multi-replica
// long-poll spin storms without bumping writeEpoch.
func (f *Feed) Observe(revision int64) {
	f.mu.Lock()
	var cb func(int64)
	if revision > f.head {
		f.head = revision
		close(f.notify)
		f.notify = make(chan struct{})
		cb = f.onChange
	}
	f.mu.Unlock()
	if cb != nil {
		cb(revision)
	}
}

// Sync reconciles head with a Postgres poll result (including downward resets),
// ignoring stale reads superseded by a local write.
func (f *Feed) Sync(revision int64, observedEpoch uint64) {
	f.mu.Lock()
	if f.writeEpoch != observedEpoch {
		f.mu.Unlock()
		return
	}
	var cb func(int64)
	if revision != f.head {
		f.head = revision
		close(f.notify)
		f.notify = make(chan struct{})
		cb = f.onChange
	}
	f.mu.Unlock()
	if cb != nil {
		cb(revision)
	}
}

// WaitPast blocks until head differs from after, wait expires, ctx is done,
// or Close is called. Returns true iff head != after and the feed is not closed.
func (f *Feed) WaitPast(ctx context.Context, after int64, wait time.Duration) bool {
	if wait <= 0 {
		f.mu.Lock()
		diff := f.head != after
		f.mu.Unlock()
		return diff
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-f.closed:
			return false
		case <-ctx.Done():
			return false
		default:
		}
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
		case <-f.closed:
			return false
		}
	}
}
