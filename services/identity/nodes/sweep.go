package nodes

import (
	"context"
	stderrors "errors"
	"log/slog"
	"time"
)

// SweepInterval is how often the sweeper runs.
const SweepInterval = time.Minute

// Sweeper is the tree's background work: the purge of nodes past
// purge_after, then any work added with Also (invite expiry, invalidations prune).
type Sweeper struct {
	store *Store
	log   *slog.Logger
	also  []sweepTask
}

type sweepTask struct {
	name string
	run  func(context.Context) (int, error)
}

// Also adds work to each sweep, after the purge. run returns how many things
// it changed, for the log.
func (w *Sweeper) Also(name string, run func(context.Context) (int, error)) {
	w.also = append(w.also, sweepTask{name: name, run: run})
}

func NewSweeper(store *Store, log *slog.Logger) *Sweeper {
	if log == nil {
		log = slog.Default()
	}
	return &Sweeper{store: store, log: log}
}

// Run sweeps until ctx ends, starting with one sweep at once.
func (w *Sweeper) Run(ctx context.Context) {
	ticker := time.NewTicker(SweepInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		w.Sweep(ctx)
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Sweep runs once. A failure is logged and retried on the next run.
func (w *Sweeper) Sweep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	n, err := w.store.PurgeDue(ctx)
	if err != nil && ctx.Err() == nil && !stderrors.Is(err, context.Canceled) {
		w.log.ErrorContext(ctx, "purge sweep failed", "error", err)
	}
	if n > 0 {
		w.log.InfoContext(ctx, "purged nodes", "nodes", n)
	}
	if ctx.Err() != nil {
		return
	}
	for _, t := range w.also {
		if ctx.Err() != nil {
			return
		}
		n, err := t.run(ctx)
		if err != nil && ctx.Err() == nil && !stderrors.Is(err, context.Canceled) {
			w.log.ErrorContext(ctx, "sweep failed", "task", t.name, "error", err)
		}
		if n > 0 {
			w.log.InfoContext(ctx, "swept", "task", t.name, "count", n)
		}
	}
}
