// Package feedhead tracks the visible head cursor of an append-only Postgres 17
// event log (`<timeline>:<xid8>:<seq>`) and wakes long-polling readers safely
// across commits, DB resets, and PITR timeline forks (P4-1, B-2).
package feedhead

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultPollInterval is how often Follow polls the store when no wakeup arrives.
const DefaultPollInterval = time.Second

// ErrInvalidCursor reports a malformed opaque cursor string.
var ErrInvalidCursor = errors.New("invalid cursor")

// Cursor is an opaque Postgres 17 visibility cursor combining the DB timeline ID,
// commit transaction ID (xid8), and sequence number within/across transactions.
// Wire representation: "<timeline>:<xid8>:<seq>".
type Cursor struct {
	Timeline string
	Xid      uint64
	Seq      int64
}

// IsZero reports whether the cursor represents "before the first event".
func (c Cursor) IsZero() bool {
	return c.Timeline == "" && c.Xid == 0 && c.Seq == 0
}

// String formats c as "<timeline>:<xid8>:<seq>" (or "" when zero).
func (c Cursor) String() string {
	if c.IsZero() {
		return ""
	}
	return fmt.Sprintf("%s:%d:%d", c.Timeline, c.Xid, c.Seq)
}

// ParseCursor strictly decodes "<timeline>:<xid8>:<seq>".
func ParseCursor(raw string) (Cursor, error) {
	if raw == "" {
		return Cursor{}, ErrInvalidCursor
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 3 {
		return Cursor{}, fmt.Errorf("%w: expected <timeline>:<xid8>:<seq>", ErrInvalidCursor)
	}
	tl := parts[0]
	if !validTimeline(tl) {
		return Cursor{}, fmt.Errorf("%w: invalid timeline segment", ErrInvalidCursor)
	}
	xid, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return Cursor{}, fmt.Errorf("%w: invalid xid8", ErrInvalidCursor)
	}
	seq, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || seq < 0 {
		return Cursor{}, fmt.Errorf("%w: invalid seq", ErrInvalidCursor)
	}
	return Cursor{Timeline: tl, Xid: xid, Seq: seq}, nil
}

func validTimeline(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
		if !ok {
			return false
		}
	}
	return true
}

// Compare compares two cursors on the same timeline. Returns:
//
//	-1 if c < other, 0 if c == other, +1 if c > other.
//
// Callers must check c.Timeline == other.Timeline first when timeline forks matter.
func (c Cursor) Compare(other Cursor) int {
	if c.Xid != other.Xid {
		if c.Xid < other.Xid {
			return -1
		}
		return 1
	}
	if c.Seq != other.Seq {
		if c.Seq < other.Seq {
			return -1
		}
		return 1
	}
	return 0
}

// Options configures optional Head behavior such as Postgres LISTEN/NOTIFY wakeups.
type Options struct {
	// Pool and ListenChannel enable optional cross-replica Postgres LISTEN/NOTIFY
	// wakeups during Follow. When unset or unavailable, Follow continues polling
	// on interval without failing.
	Pool          *pgxpool.Pool
	ListenChannel string
}

// Head tracks the latest committed, visible cursor observed by this process.
type Head struct {
	mu            sync.Mutex
	cur           Cursor
	gen           uint64 // bumped on timeline fork or backward reset
	advanceEpoch  uint64 // bumped by Advance to prevent stale Sync overwrites
	changed       chan struct{}
	stopped       chan struct{}
	stopOnce      sync.Once
	wake          chan struct{}
	pool          *pgxpool.Pool
	listenChannel string
}

// New constructs an initialized Head ready for Follow and WaitPast calls.
func New() *Head {
	return NewWithOptions(Options{})
}

// NewWithOptions constructs an initialized Head with optional Postgres LISTEN/NOTIFY.
func NewWithOptions(opts Options) *Head {
	return &Head{
		changed:       make(chan struct{}),
		stopped:       make(chan struct{}),
		wake:          make(chan struct{}, 1),
		pool:          opts.Pool,
		listenChannel: opts.ListenChannel,
	}
}

// WithListen configures optional Postgres LISTEN/NOTIFY wakeups on h before
// Follow starts. Returns h for fluent wiring.
func (h *Head) WithListen(pool *pgxpool.Pool, channel string) *Head {
	h.mu.Lock()
	h.pool = pool
	h.listenChannel = channel
	h.mu.Unlock()
	return h
}

// Current returns the latest visible cursor and reset generation.
func (h *Head) Current() Cursor {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cur
}

// AdvanceEpoch returns the monotonic epoch bumped by Advance.
func (h *Head) AdvanceEpoch() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.advanceEpoch
}

// Notify coalesces an immediate wakeup for Follow (for local commits or LISTEN/NOTIFY).
func (h *Head) Notify() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// Advance moves the head forward on the same timeline (or initializes from zero)
// and wakes waiting readers. Never moves backward or switches a non-empty timeline;
// timeline switches and resets must come through Sync/SyncIfEpoch.
func (h *Head) Advance(next Cursor) {
	if next.IsZero() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cur.IsZero() {
		h.cur = next
		h.advanceEpoch++
		h.broadcastLocked()
		return
	}
	if next.Timeline != h.cur.Timeline {
		return
	}
	if next.Compare(h.cur) > 0 {
		h.cur = next
		h.advanceEpoch++
		h.broadcastLocked()
	}
}

// Sync updates the head from a fresh store read unconditionally.
func (h *Head) Sync(next Cursor) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncLocked(next)
}

// SyncIfEpoch applies a store read taken after sampling epoch via AdvanceEpoch.
// If Advance raced ahead while the read was in flight on the same timeline,
// a stale backward cursor is discarded instead of triggering a spurious reset.
func (h *Head) SyncIfEpoch(next Cursor, epoch uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.advanceEpoch != epoch && !h.cur.IsZero() && next.Timeline == h.cur.Timeline && next.Compare(h.cur) < 0 {
		return
	}
	h.syncLocked(next)
}

func (h *Head) syncLocked(next Cursor) {
	if next == h.cur {
		return
	}
	timelineChanged := !h.cur.IsZero() && next.Timeline != h.cur.Timeline
	movedBackward := !h.cur.IsZero() && next.Timeline == h.cur.Timeline && next.Compare(h.cur) < 0
	if timelineChanged || movedBackward {
		h.gen++
	}
	h.cur = next
	h.broadcastLocked()
}

func (h *Head) broadcastLocked() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// Close marks the head stopped and unblocks all waiting readers. Safe to call multiple times.
func (h *Head) Close() {
	h.stopOnce.Do(func() {
		close(h.stopped)
	})
}

// WaitPast blocks until the head advances past after, resets/switches timeline,
// ctx ends, or Head stops. Returns true if the caller should re-read the log.
func (h *Head) WaitPast(ctx context.Context, after Cursor) bool {
	return h.WaitPastWith(ctx, after, nil)
}

// WaitPastWith is WaitPast that also wakes and returns true when extraWake closes.
func (h *Head) WaitPastWith(ctx context.Context, after Cursor, extraWake <-chan struct{}) bool {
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
		case <-extraWake:
			return true
		default:
		}
		h.mu.Lock()
		cur, gen, changed := h.cur, h.gen, h.changed
		h.mu.Unlock()

		if shouldWake(cur, after, gen, startGen) {
			return true
		}

		select {
		case <-changed:
		case <-extraWake:
			return true
		case <-ctx.Done():
			return false
		case <-h.stopped:
			return false
		}
	}
}

func shouldWake(cur, after Cursor, gen, startGen uint64) bool {
	if gen != startGen {
		return true
	}
	if cur.IsZero() {
		return false
	}
	if after.IsZero() {
		return cur.Xid > 0 || cur.Seq > 0
	}
	if cur.Timeline != after.Timeline {
		return true
	}
	cmp := cur.Compare(after)
	if cmp > 0 {
		return true
	}
	// If a reset already occurred before WaitPast started and head is below after,
	// wake immediately so the reader observes CURSOR_AHEAD / reset.
	if cmp < 0 {
		return true
	}
	return false
}

// Follow polls read on interval (and immediately whenever Notify is called or a
// configured Postgres LISTEN notification arrives) until ctx ends, updating h
// atomically via SyncIfEpoch. Closing ctx closes h.stopped so waiting
// long-pollers exit promptly during shutdown.
func (h *Head) Follow(ctx context.Context, read func(context.Context) (Cursor, error), interval time.Duration, log *slog.Logger) {
	if interval <= 0 {
		interval = DefaultPollInterval
	}

	h.mu.Lock()
	pool := h.pool
	channel := h.listenChannel
	h.mu.Unlock()

	var listenWG sync.WaitGroup
	if pool != nil && ValidChannel(channel) {
		listenWG.Add(1)
		go func() {
			defer listenWG.Done()
			Listen(ctx, pool, channel, func(string) { h.Notify() }, log)
		}()
	}
	// Run h.Close() before waiting for the LISTEN goroutine so HTTP long-pollers
	// unblock immediately on shutdown without waiting for DB connection teardown.
	defer listenWG.Wait()
	defer h.Close()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	poll := func() {
		epoch := h.AdvanceEpoch()
		cur, err := read(ctx)
		if err == nil {
			h.SyncIfEpoch(cur, epoch)
		} else if ctx.Err() == nil && log != nil {
			log.Warn("event log head poll failed", "error_message", err.Error())
		}
	}
	for {
		poll()
		select {
		case <-ctx.Done():
			return
		case <-h.wake:
		case <-ticker.C:
		}
	}
}
