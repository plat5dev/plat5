package nodes

import (
	"context"
	stderrors "errors"
	"log/slog"
	"time"

	"github.com/plat5dev/plat5/identity/internal/dbx"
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

// Sweep runs once under a per-schema non-blocking Postgres session advisory
// lock so only one identity replica sweeps at a time across a multi-replica
// fleet. A failure is logged and retried on the next run.
func (w *Sweeper) Sweep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	if w.store != nil && w.store.pool != nil {
		acqCtx, acqCancel := context.WithTimeout(ctx, dbx.DefaultTimeout)
		conn, err := w.store.pool.Acquire(acqCtx)
		acqCancel()
		if err != nil {
			if ctx.Err() == nil && !stderrors.Is(err, context.Canceled) {
				w.log.ErrorContext(ctx, "sweeper lock connection failed", "error", err)
			}
			return
		}
		defer conn.Release()

		lockCtx, lockCancel := context.WithTimeout(ctx, dbx.DefaultTimeout)
		var locked bool
		err = conn.QueryRow(lockCtx, `SELECT pg_try_advisory_lock($1, hashtext(current_schema() || '.sweeper'))`, sweeperLockSpace).Scan(&locked)
		lockCancel()
		if err != nil {
			if ctx.Err() == nil && !stderrors.Is(err, context.Canceled) {
				w.log.ErrorContext(ctx, "sweeper advisory lock failed", "error", err)
			}
			return
		}
		if !locked {
			return
		}
		defer func() {
			unlockCtx, unlockCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer unlockCancel()
			if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, hashtext(current_schema() || '.sweeper'))`, sweeperLockSpace); err != nil {
				_ = conn.Conn().Close(unlockCtx)
			}
		}()
	}

	if w.store != nil {
		n, err := w.store.PurgeDue(ctx)
		if err != nil && ctx.Err() == nil && !stderrors.Is(err, context.Canceled) {
			w.log.ErrorContext(ctx, "purge sweep failed", "error", err)
		}
		if n > 0 {
			w.log.InfoContext(ctx, "purged nodes", "nodes", n)
		}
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
