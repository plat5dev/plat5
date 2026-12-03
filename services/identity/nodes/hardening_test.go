package nodes

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/plat5dev/plat5/identity/internal/testdb"
)

func TestConcurrentRootSlugCreationNoCollisionExhaustion(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_nodes")
	store := NewStore(pool)
	snap := snapshot(t, "30d", baseKinds)
	ctx := context.Background()

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	slugs := make(chan string, workers)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := store.Create(ctx, snap, CreateInput{Kind: "organization", DisplayName: "Acme Corp"})
			if err != nil {
				errs <- err
				return
			}
			slugs <- *n.Slug
		}()
	}
	wg.Wait()
	close(errs)
	close(slugs)

	for err := range errs {
		t.Fatalf("concurrent root create failed: %v", err)
	}
	seen := map[string]bool{}
	for s := range slugs {
		if seen[s] {
			t.Fatalf("duplicate slug %q", s)
		}
		seen[s] = true
	}
	if len(seen) != workers {
		t.Fatalf("got %d unique slugs, want %d: %v", len(seen), workers, seen)
	}
}

func TestPurgeTreeChunkedLeavesRootForFinalChunk(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_nodes")
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	store := NewStore(pool).WithClock(func() time.Time { return now })
	snap := snapshot(t, "30d", baseKinds)
	ctx := context.Background()

	org, err := store.Create(ctx, snap, CreateInput{Kind: "organization", DisplayName: "Chunked"})
	if err != nil {
		t.Fatal(err)
	}
	folder, err := store.Create(ctx, snap, CreateInput{ParentID: org.ID, Kind: "folder", DisplayName: "Apps"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		if _, err := store.Create(ctx, snap, CreateInput{
			ParentID:    folder.ID,
			Kind:        "project",
			DisplayName: fmt.Sprintf("Proj %d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	if changed, err := store.Delete(ctx, snap, org.ID); err != nil || !changed {
		t.Fatalf("delete: changed=%v err=%v", changed, err)
	}

	// Advance past grace and purge in small chunks of 3 (total 10 nodes: 3 + 3 + 3 + 1).
	now = now.Add(31 * 24 * time.Hour)
	total := 0
	chunks := 0
	for {
		n, err := store.purgeTreeChunk(ctx, org.ID, now, 3)
		if err != nil {
			t.Fatalf("chunk %d: %v", chunks, err)
		}
		if n == 0 {
			break
		}
		total += n
		chunks++
		if chunks < 4 {
			// Root must remain deleted until the final chunk so deeper nodes stay eligible.
			got, err := store.Get(ctx, org.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != StatusDeleted {
				t.Fatalf("chunk %d: root status = %q prematurely (want deleted until final chunk)", chunks, got.Status)
			}
		}
	}
	if total != 10 || chunks != 4 {
		t.Fatalf("chunked purge: total=%d chunks=%d, want 10 nodes in 4 chunks", total, chunks)
	}
	got, err := store.Get(ctx, org.ID)
	if err != nil || got.Status != StatusPurged {
		t.Fatalf("final root status = %+v err=%v, want purged", got, err)
	}
}
