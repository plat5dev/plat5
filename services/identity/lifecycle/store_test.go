package lifecycle

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/identity/internal/testdb"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

const (
	n1 = "01jbx0000000000000000000n1"
	n2 = "01jbx0000000000000000000n2"
	m1 = "01jbx0000000000000000000m1"
	u1 = "01jbx0000000000000000000u1"
	u2 = "01jbx0000000000000000000u2"
)

func nopLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func write(pool *pgxpool.Pool, events ...Event) error {
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := RecordBatch(ctx, tx, events); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func record(t *testing.T, pool *pgxpool.Pool, events ...Event) {
	t.Helper()
	if err := write(pool, events...); err != nil {
		t.Fatal(err)
	}
}

func seqs(events []*Event) []int64 {
	out := make([]int64, 0, len(events))
	for _, e := range events {
		out = append(out, e.Cursor.Seq)
	}
	return out
}

func waitHeadSeq(t *testing.T, store *Store, wantSeq int64) feedhead.Cursor {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		head, err := store.Head(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if head.Seq >= wantSeq {
			return head
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for visible lifecycle head seq >= %d (got %+v)", wantSeq, head)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRecordAndList(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	ctx := context.Background()
	store := NewStore(pool)
	head, err := store.Head(ctx)
	if err != nil || head.Timeline == "" || head.Xid != 0 || head.Seq != 0 {
		t.Fatalf("empty head: %+v %v", head, err)
	}
	parent := n1
	record(t, pool,
		NodeEvent(TypeNodeCreated, "organization", n1, n1, nil),
		NodeEvent(TypeNodePurged, "project", n2, n1, &parent),
		MemberEvent(TypeMemberRemoved, m1, "user", n1),
		UserCreated(u1),
		UserDeleted(u2),
	)
	waitHeadSeq(t, store, 5)

	// One commit-visibility sequence, in write order.
	page, more, err := store.List(ctx, feedhead.Cursor{}, 2, nil)
	if err != nil || !slices.Equal(seqs(page), []int64{1, 2}) || !more {
		t.Fatalf("page 1: %v %v %v", seqs(page), more, err)
	}
	if p := page[1]; p.Type != TypeNodePurged || *p.Kind != "project" || *p.NodeID != n2 || p.ParentID == nil || *p.ParentID != n1 || *p.RootID != n1 || p.MemberID != nil || p.UserID != nil {
		t.Fatalf("node event: %+v", p)
	}
	if page[1].ID != page[1].Cursor.Seq || page[1].Cursor.Timeline != head.Timeline {
		t.Fatalf("opaque cursor mismatch: id=%d cur=%+v timeline=%q", page[1].ID, page[1].Cursor, head.Timeline)
	}
	rest, more, err := store.List(ctx, page[1].Cursor, 50, nil)
	if err != nil || !slices.Equal(seqs(rest), []int64{3, 4, 5}) || more {
		t.Fatalf("page 2: %v %v %v", seqs(rest), more, err)
	}
	if m := rest[0]; m.Type != TypeMemberRemoved || m.Kind != nil || m.NodeID != nil || *m.MemberID != m1 || m.MemberType == nil || *m.MemberType != "user" || *m.RootID != n1 || m.UserID != nil {
		t.Fatalf("member event: %+v", m)
	}
	if u := rest[2]; u.Type != TypeUserDeleted || *u.UserID != u2 || u.RootID != nil || u.MemberID != nil || u.NodeID != nil {
		t.Fatalf("user event: %+v", u)
	}
	// One transaction's events share occurred_at and txid.
	if !page[0].OccurredAt.Equal(rest[2].OccurredAt) || page[0].Cursor.Xid != rest[2].Cursor.Xid {
		t.Fatalf("tx metadata mismatch: %+v vs %+v", page[0], rest[2])
	}
	head2, err := store.Head(ctx)
	if err != nil || head2 != rest[2].Cursor {
		t.Fatalf("head: got %+v, want %+v (err=%v)", head2, rest[2].Cursor, err)
	}
	if past, more, err := store.List(ctx, head2, 50, nil); err != nil || len(past) != 0 || more {
		t.Fatalf("past the end: %v %v %v", past, more, err)
	}

	// types: only those, and has_more counts only those.
	duties := []string{TypeNodePurged, TypeUserDeleted}
	got, more, err := store.List(ctx, feedhead.Cursor{}, 1, duties)
	if err != nil || !slices.Equal(seqs(got), []int64{2}) || !more {
		t.Fatalf("types page 1: %v %v %v", seqs(got), more, err)
	}
	got, more, err = store.List(ctx, got[0].Cursor, 1, duties)
	if err != nil || !slices.Equal(seqs(got), []int64{5}) || more {
		t.Fatalf("types page 2: %v %v %v", seqs(got), more, err)
	}
	if got, _, _ := store.List(ctx, feedhead.Cursor{}, 50, []string{TypeMemberCreated}); len(got) != 0 {
		t.Fatalf("no member.created: %v", seqs(got))
	}
}

// Each type carries its own fields and no others, and only the twelve types exist.
func TestEventChecks(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	ctx := context.Background()
	s := func(v string) *string { return &v }
	bad := map[string]Event{
		"unknown type":                          {Type: "node.moved", Kind: s("project"), NodeID: s(n1), RootID: s(n1)},
		"node without kind":                     {Type: TypeNodeCreated, NodeID: s(n1), RootID: s(n1)},
		"node without node_id":                  {Type: TypeNodeCreated, Kind: s("project"), RootID: s(n1)},
		"node without root_id":                  {Type: TypeNodeCreated, Kind: s("project"), NodeID: s(n1)},
		"node with a member":                    {Type: TypeNodeCreated, Kind: s("project"), NodeID: s(n1), RootID: s(n1), MemberID: s(m1)},
		"node with a user id":                   {Type: TypeNodeCreated, Kind: s("project"), NodeID: s(n1), RootID: s(n1), UserID: s(u1)},
		"node.deleted with creator_member_id":   {Type: TypeNodeDeleted, Kind: s("project"), NodeID: s(n1), RootID: s(n1), CreatorMemberID: s(m1)},
		"member.created with creator_member_id": {Type: TypeMemberCreated, MemberID: s(m1), MemberType: s("user"), RootID: s(n1), CreatorMemberID: s(m1)},
		"user.created with creator_member_id":   {Type: TypeUserCreated, UserID: s(u1), CreatorMemberID: s(m1)},
		"member without member":                 {Type: TypeMemberCreated, MemberType: s("user"), RootID: s(n1)},
		"member without member_type":            {Type: TypeMemberCreated, MemberID: s(m1), RootID: s(n1)},
		"member bad member_type":                {Type: TypeMemberCreated, MemberID: s(m1), MemberType: s("bot"), RootID: s(n1)},
		"member without root":                   {Type: TypeMemberCreated, MemberID: s(m1), MemberType: s("user")},
		"member with a kind":                    {Type: TypeMemberCreated, MemberID: s(m1), MemberType: s("user"), RootID: s(n1), Kind: s("project")},
		"member with a node_id":                 {Type: TypeMemberCreated, MemberID: s(m1), MemberType: s("user"), RootID: s(n1), NodeID: s(n1)},
		"member with a user id":                 {Type: TypeMemberRemoved, MemberID: s(m1), MemberType: s("user"), RootID: s(n1), UserID: s(u1)},
		"user without user id":                  {Type: TypeUserCreated},
		"user with a root":                      {Type: TypeUserDeleted, UserID: s(u1), RootID: s(n1)},
		"user with a member":                    {Type: TypeUserDeleted, UserID: s(u1), MemberID: s(m1)},
		"user with a node":                      {Type: TypeUserDeleted, UserID: s(u1), NodeID: s(n1)},
		"user with a kind":                      {Type: TypeUserDeleted, UserID: s(u1), Kind: s("project")},
	}
	for name, e := range bad {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = Record(ctx, tx, e)
		_ = tx.Rollback(ctx)
		if err == nil {
			t.Errorf("%s: recorded", name)
		}
	}
	parent := n1
	record(t, pool,
		NodeCreatedEvent("organization", n1, n1, nil, m1),
		NodeCreatedEvent("project", n2, n1, &parent, ""),
		NodeEvent(TypeNodeDeleted, "project", n2, n1, &parent),
		MemberEvent(TypeMemberCreated, m1, "user", n1),
		MemberEvent(TypeMemberSuspended, m1, "user", n1),
		MemberEvent(TypeMemberReactivated, m1, "user", n1),
		UserCreated(u1),
		UserSuspended(u1),
		UserReactivated(u1),
	)
}

// Many lock-free transactions writing concurrently (each sleeping briefly
// before commit) while a reader polls continuously via pg_snapshot_xmin:
// the reader sees EVERY committed event with zero skips, strictly monotonic
// (txid, id) order, and each transaction's events adjacent.
func TestConcurrentWritersLeaveNoGap(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	ctx := context.Background()
	store := NewStore(pool)
	const writers = 16
	const rounds = 5

	var writtenCount int64
	var countMu sync.Mutex

	writeOne := func() error {
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		nMembers := 1 + rand.IntN(3)
		evts := make([]Event, 0, nMembers+1)
		for range nMembers {
			evts = append(evts, MemberEvent(TypeMemberRemoved, m1, "user", n1))
		}
		evts = append(evts, UserDeleted(u1))
		if err := RecordBatch(ctx, tx, evts); err != nil {
			return err
		}
		time.Sleep(time.Duration(rand.IntN(2000)) * time.Microsecond)
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		countMu.Lock()
		writtenCount += int64(len(evts))
		countMu.Unlock()
		return nil
	}

	done := make(chan struct{})
	var seen []*Event
	readerErr := make(chan error, 1)
	go func() {
		var cursor feedhead.Cursor
		for {
			finished := false
			select {
			case <-done:
				finished = true
			default:
			}
			page, _, err := store.List(ctx, cursor, 100, nil)
			if err != nil {
				readerErr <- err
				return
			}
			for _, e := range page {
				if !cursor.IsZero() && e.Cursor.Compare(cursor) <= 0 {
					readerErr <- fmt.Errorf("non-monotonic cursor: %s after %s", e.Cursor.String(), cursor.String())
					return
				}
				cursor = e.Cursor
				seen = append(seen, e)
			}
			if finished && len(page) == 0 {
				countMu.Lock()
				want := writtenCount
				countMu.Unlock()
				if int64(len(seen)) >= want {
					readerErr <- nil
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()

	var wg sync.WaitGroup
	errs := make(chan error, writers*rounds)
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range rounds {
				errs <- writeOne()
			}
		}()
	}
	wg.Wait()
	close(errs)
	close(done)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := <-readerErr; err != nil {
		t.Fatal(err)
	}
	if int64(len(seen)) != writtenCount || len(seen) < writers*rounds*2 {
		t.Fatalf("reader saw %d events, want %d", len(seen), writtenCount)
	}
	// A transaction's events share txid and remain adjacent in (txid, id) order.
	for i := 0; i < len(seen); {
		j := i
		for j < len(seen) && seen[j].Type == TypeMemberRemoved {
			j++
		}
		if j >= len(seen) || seen[j].Type != TypeUserDeleted || j == i {
			t.Fatalf("event %d: a transaction's events not adjacent", i)
		}
		for k := i; k <= j; k++ {
			if seen[k].Cursor.Xid != seen[i].Cursor.Xid {
				t.Fatalf("event %d: txid differs within transaction run", k)
			}
			if !seen[k].OccurredAt.Equal(seen[i].OccurredAt) {
				t.Fatalf("event %d: occurred_at differs within transaction", k)
			}
		}
		i = j + 1
	}
}

// A waiting read against Postgres returns when another transaction's event
// lands, woken by Follow.
func TestWaitWakesOnCommit(t *testing.T) {
	pool := testdb.Pool(t, "identity_test_lifecycle")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	record(t, pool, UserCreated(u1))
	store := NewStore(pool)
	firstHead := waitHeadSeq(t, store, 1)

	h := NewHandler(store, 10*time.Second)
	go h.Follow(ctx, 10*time.Millisecond, nopLogger())
	app := testApp(h)

	go func() {
		time.Sleep(50 * time.Millisecond)
		if err := write(pool, NodeEvent(TypeNodeCreated, "organization", n1, n1, nil), UserDeleted(u1)); err != nil {
			t.Error(err)
		}
	}()
	start := time.Now()
	status, body := getWait(t, app, Path+"?after="+firstHead.String()+"&types=user.deleted")
	if status != 200 {
		t.Fatalf("status %d: %v", status, body)
	}
	events := body["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["type"] != "user.deleted" || time.Since(start) > 5*time.Second {
		t.Fatalf("woke with %v after %v", body, time.Since(start))
	}
}
