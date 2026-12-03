package nodes

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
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
