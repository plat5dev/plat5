package nodes

import (
	"context"
	stderrors "errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/id"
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

func TestPurgeTreeChunkedParentsBeforeChildrenAndDeferredRootCleanup(t *testing.T) {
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
	projects := make([]*Node, 8)
	for i := range 8 {
		p, err := store.Create(ctx, snap, CreateInput{
			ParentID:    folder.ID,
			Kind:        "project",
			DisplayName: fmt.Sprintf("Proj %d", i),
		})
		if err != nil {
			t.Fatal(err)
		}
		projects[i] = p
	}

	// Add a root user member AND a service account owned by the last project.
	userPrincipalID := id.New()
	userID := id.New()
	userMemberID := id.New()
	if _, err := pool.Exec(ctx, `INSERT INTO principals (id, kind, user_id) VALUES ($1, 'user', $2)`, userPrincipalID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO members (id, principal_id, member_type, root_id) VALUES ($1, $2, 'user', $3)`, userMemberID, userPrincipalID, org.ID); err != nil {
		t.Fatal(err)
	}
	saPrincipalID := id.New()
	saMemberID := id.New()
	lastProj := projects[len(projects)-1]
	if _, err := pool.Exec(ctx, `INSERT INTO principals (id, kind, node_id) VALUES ($1, 'service_account', $2)`, saPrincipalID, lastProj.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO members (id, principal_id, member_type, root_id) VALUES ($1, $2, 'service_account', $3)`, saMemberID, saPrincipalID, org.ID); err != nil {
		t.Fatal(err)
	}

	if changed, err := store.Delete(ctx, snap, org.ID); err != nil || !changed {
		t.Fatalf("delete: changed=%v err=%v", changed, err)
	}

	var mark int64
	if err := pool.QueryRow(ctx, `SELECT COALESCE(max(id), 0) FROM events`).Scan(&mark); err != nil {
		t.Fatal(err)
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
		if chunks == 1 {
			// Chunk 1 purges org + folder + 1 project (parents first), blocking any Restore immediately.
			got, err := store.Get(ctx, org.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != StatusPurged {
				t.Fatalf("chunk 1: root status = %q, want purged (parents before children)", got.Status)
			}
			if _, _, err := store.Restore(ctx, org.ID); err == nil {
				t.Fatal("Restore must fail once chunk 1 purged the root")
			}
		}
		if chunks < 4 {
			// Root user member teardown is deferred until the final chunk when all nodes are purged.
			var activeUserMembers int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM members WHERE id = $1 AND removed_at IS NULL`, userMemberID).Scan(&activeUserMembers); err != nil {
				t.Fatal(err)
			}
			if activeUserMembers != 1 {
				t.Fatalf("chunk %d: root user member removed prematurely before final chunk", chunks)
			}
		}
	}
	if total != 10 || chunks != 4 {
		t.Fatalf("chunked purge: total=%d chunks=%d, want 10 nodes in 4 chunks", total, chunks)
	}

	// All nodes and members are now finalized.
	var remaining int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM members WHERE root_id = $1 AND removed_at IS NULL`, org.ID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("expected 0 active members after final chunk, got %d", remaining)
	}

	// Verify node.purged events are strictly parents-before-children across all chunks!
	rows, err := pool.Query(ctx, `SELECT type, COALESCE(kind, ''), COALESCE(node_id, member_id) FROM events WHERE id > $1 ORDER BY id`, mark)
	if err != nil {
		t.Fatal(err)
	}
	type evRow struct{ typ, kind, ref string }
	evs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (evRow, error) {
		var e evRow
		return e, r.Scan(&e.typ, &e.kind, &e.ref)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 12 {
		t.Fatalf("got %d events, want 12 (10 node.purged + 2 member.removed): %+v", len(evs), evs)
	}
	if evs[0].typ != "node.purged" || evs[0].ref != org.ID || evs[1].typ != "node.purged" || evs[1].ref != folder.ID {
		t.Fatalf("expected org then folder first in node.purged events, got %+v", evs[:3])
	}
	for i := 2; i < 10; i++ {
		if evs[i].typ != "node.purged" || evs[i].kind != "project" {
			t.Fatalf("event %d = %+v, want project node.purged after org and folder", i, evs[i])
		}
	}
}

func TestRestoreRefusedWhenDescendantAlreadyPurgedUnderSameDeletionID(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_nodes")
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	store := NewStore(pool).WithClock(func() time.Time { return now })
	snap := snapshot(t, "30d", baseKinds)
	ctx := context.Background()

	org, err := store.Create(ctx, snap, CreateInput{Kind: "organization", DisplayName: "SplitBrain"})
	if err != nil {
		t.Fatal(err)
	}
	folder, err := store.Create(ctx, snap, CreateInput{ParentID: org.ID, Kind: "folder", DisplayName: "Apps"})
	if err != nil {
		t.Fatal(err)
	}
	pSame, err := store.Create(ctx, snap, CreateInput{ParentID: folder.ID, Kind: "project", DisplayName: "SameDel"})
	if err != nil {
		t.Fatal(err)
	}
	pEarlier, err := store.Create(ctx, snap, CreateInput{ParentID: folder.ID, Kind: "project", DisplayName: "EarlierDel"})
	if err != nil {
		t.Fatal(err)
	}

	// Earlier separate delete + purge of pEarlier (different deletion_id) must NOT block restoring org.
	if _, err := store.Delete(ctx, snap, pEarlier.ID); err != nil {
		t.Fatal(err)
	}
	now = now.Add(31 * 24 * time.Hour)
	if n, err := store.PurgeDue(ctx); err != nil || n != 1 {
		t.Fatalf("purge earlier child: n=%d err=%v", n, err)
	}

	// Delete org (cascades to folder and pSame under one deletion_id).
	if _, err := store.Delete(ctx, snap, org.ID); err != nil {
		t.Fatal(err)
	}
	// While no same-deletion descendant is purged, Restore succeeds cleanly even with pEarlier purged.
	if _, changed, err := store.Restore(ctx, org.ID); err != nil || !changed {
		t.Fatalf("restore with unrelated purged child failed: changed=%v err=%v", changed, err)
	}

	// Delete org again, then simulate a descendant from this SAME deletion_id already purged
	// while org itself is still status='deleted' and clock is before purge_after (clock skew).
	if _, err := store.Delete(ctx, snap, org.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE nodes SET status = 'purged' WHERE id = $1`, pSame.ID); err != nil {
		t.Fatal(err)
	}
	_, _, err = store.Restore(ctx, org.ID)
	var apiErr *errors.ApiError
	if !stderrors.As(err, &apiErr) || apiErr.Status != 409 || apiErr.Code != errors.CodeGraceExpired {
		t.Fatalf("restore with partially-purged same-deletion descendant: got %v, want 409 GRACE_EXPIRED", err)
	}
	// Verify org remained deleted (no partial resurrection).
	if got, err := store.Get(ctx, org.ID); err != nil || got.Status != StatusDeleted {
		t.Fatalf("org should remain deleted after refused restore, got %+v err=%v", got, err)
	}
}
