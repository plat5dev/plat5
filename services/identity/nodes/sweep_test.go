package nodes

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/plat5dev/plat5/identity/internal/testdb"
)

func TestSweeperReturnsEarlyOnCanceledContext(t *testing.T) {
	var logs bytes.Buffer
	w := NewSweeper(nil, slog.New(slog.NewJSONHandler(&logs, nil)))
	called := false
	w.Also("expire invites", func(context.Context) (int, error) {
		called = true
		return 0, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.Sweep(ctx)
	if called {
		t.Fatal("Also task ran despite canceled context")
	}
	if logs.Len() != 0 {
		t.Fatalf("unexpected logs on canceled sweep: %s", logs.String())
	}
}

func TestSweeperSkipsWhenAdvisoryLockHeld(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_nodes")
	ctx := context.Background()

	// Hold the per-schema sweeper session advisory lock on another connection.
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var locked bool
	if err := holder.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, hashtext(current_schema() || '.sweeper'))`, sweeperLockSpace).Scan(&locked); err != nil || !locked {
		holder.Release()
		t.Fatalf("acquire test lock: locked=%v err=%v", locked, err)
	}

	var ran int
	w := NewSweeper(NewStore(pool), slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	w.Also("extra", func(context.Context) (int, error) {
		ran++
		return 0, nil
	})

	// While held, Sweep must skip without running Also tasks.
	w.Sweep(ctx)
	if ran != 0 {
		_, _ = holder.Exec(ctx, `SELECT pg_advisory_unlock($1, hashtext(current_schema() || '.sweeper'))`, sweeperLockSpace)
		holder.Release()
		t.Fatalf("sweeper ran despite advisory lock being held (ran=%d)", ran)
	}

	// After releasing the lock, Sweep acquires it and runs tasks.
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_unlock($1, hashtext(current_schema() || '.sweeper'))`, sweeperLockSpace); err != nil {
		holder.Release()
		t.Fatal(err)
	}
	holder.Release()

	w.Sweep(ctx)
	if ran != 1 {
		t.Fatalf("sweeper did not run after lock release (ran=%d)", ran)
	}
}
