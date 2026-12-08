package events

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

type fakeExportRowData struct {
	timeline      string
	xid           string
	seq           int64
	idxOccurredAt time.Time
	prunedThrough *time.Time
	eventID       *string
	occurredAt    *time.Time
	source        *string
	actorType     *string
	service       *string
	outcome       *string
	nodesJSON     []byte
	paramsJSON    []byte
}

type fakeExportRows struct {
	data []fakeExportRowData
	idx  int
}

func (f *fakeExportRows) Close()                                       {}
func (f *fakeExportRows) Err() error                                   { return nil }
func (f *fakeExportRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (f *fakeExportRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (f *fakeExportRows) RawValues() [][]byte                          { return nil }
func (f *fakeExportRows) Conn() *pgx.Conn                              { return nil }
func (f *fakeExportRows) Values() ([]any, error)                       { return nil, nil }

func (f *fakeExportRows) Next() bool {
	if f.idx >= len(f.data) {
		return false
	}
	f.idx++
	return true
}

func (f *fakeExportRows) Scan(dest ...any) error {
	row := f.data[f.idx-1]
	*(dest[0].(*string)) = row.timeline
	*(dest[1].(*string)) = row.xid
	*(dest[2].(*int64)) = row.seq
	*(dest[3].(*time.Time)) = row.idxOccurredAt
	*(dest[4].(**time.Time)) = row.prunedThrough
	*(dest[5].(**string)) = row.eventID
	*(dest[6].(**time.Time)) = row.occurredAt
	*(dest[7].(**string)) = row.source
	*(dest[12].(*[]byte)) = row.nodesJSON
	*(dest[13].(**string)) = row.actorType
	*(dest[19].(**string)) = row.service
	*(dest[22].(*[]byte)) = row.paramsJSON
	*(dest[25].(**string)) = row.outcome
	return nil
}

type fakeExportQueryRunner struct {
	lastSQL string
	rows    *fakeExportRows
}

func (q *fakeExportQueryRunner) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	q.lastSQL = sql
	return q.rows, nil
}

func (q *fakeExportQueryRunner) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row {
	return nil
}

func TestQueryExportEventsFailsClosedOnMissingOrPrunedRows(t *testing.T) {
	prunedThrough := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	oldTime := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	liveTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	liveID := "01j9zx4k7m2p5q8r1s3t6v9w0y"
	src := SourceGateway
	actor := ActorSystem
	svc := "identity"
	out := OutcomeResponded

	after := feedhead.Cursor{Timeline: "tl1", Xid: 10, Seq: 10}

	// 1. Missing event row (LEFT JOIN yields e.id IS NULL after partition drop, before index delete)
	//    MUST NOT skip silently to the next live event; returns prunedCursor > after.
	qMissing := &fakeExportQueryRunner{
		rows: &fakeExportRows{data: []fakeExportRowData{
			{
				timeline:      "tl1",
				xid:           "12",
				seq:           12,
				idxOccurredAt: oldTime,
				prunedThrough: &prunedThrough,
				eventID:       nil, // dropped partition -> LEFT JOIN NULL
			},
			{
				timeline:      "tl1",
				xid:           "13",
				seq:           13,
				idxOccurredAt: liveTime,
				prunedThrough: &prunedThrough,
				eventID:       &liveID,
				occurredAt:    &liveTime,
				source:        &src,
				actorType:     &actor,
				service:       &svc,
				outcome:       &out,
				nodesJSON:     []byte(`[]`),
				paramsJSON:    []byte(`{}`),
			},
		}},
	}
	evs, hasMore, prunedCur, err := queryExportEvents(context.Background(), qMissing, after, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(qMissing.lastSQL, "LEFT JOIN audit_events") {
		t.Fatalf("expected LEFT JOIN audit_events in SQL:\n%s", qMissing.lastSQL)
	}
	if len(evs) != 0 || hasMore {
		t.Fatalf("must not return events past a dropped row: evs=%d hasMore=%v", len(evs), hasMore)
	}
	wantCur := feedhead.Cursor{Timeline: "tl1", Xid: 12, Seq: 12}
	if prunedCur != wantCur {
		t.Fatalf("prunedCursor = %+v, want %+v", prunedCur, wantCur)
	}

	// 2. Row still present in audit_events during Phase 1..2 window (idx.occurred_at < s.pruned_through)
	//    also fails closed with prunedCursor instead of serving pruned-window rows inconsistently.
	oldID := "01j9zx4k7m2p5q8r1s3t6v9w0z"
	qInPrunedWindow := &fakeExportQueryRunner{
		rows: &fakeExportRows{data: []fakeExportRowData{
			{
				timeline:      "tl1",
				xid:           "14",
				seq:           14,
				idxOccurredAt: oldTime,
				prunedThrough: &prunedThrough,
				eventID:       &oldID,
				occurredAt:    &oldTime,
				source:        &src,
				actorType:     &actor,
				service:       &svc,
				outcome:       &out,
				nodesJSON:     []byte(`[]`),
				paramsJSON:    []byte(`{}`),
			},
		}},
	}
	evs, hasMore, prunedCur, err = queryExportEvents(context.Background(), qInPrunedWindow, after, 10)
	if err != nil || len(evs) != 0 || hasMore {
		t.Fatalf("pruned-window row should fail closed: evs=%v hasMore=%v err=%v", evs, hasMore, err)
	}
	if prunedCur != (feedhead.Cursor{Timeline: "tl1", Xid: 14, Seq: 14}) {
		t.Fatalf("prunedCursor = %+v, want tl1:14:14", prunedCur)
	}

	// 3. Healthy unpruned row returns normally with zero prunedCursor.
	qHealthy := &fakeExportQueryRunner{
		rows: &fakeExportRows{data: []fakeExportRowData{
			{
				timeline:      "tl1",
				xid:           "15",
				seq:           15,
				idxOccurredAt: liveTime,
				prunedThrough: &prunedThrough,
				eventID:       &liveID,
				occurredAt:    &liveTime,
				source:        &src,
				actorType:     &actor,
				service:       &svc,
				outcome:       &out,
				nodesJSON:     []byte(`[]`),
				paramsJSON:    []byte(`{}`),
			},
		}},
	}
	evs, hasMore, prunedCur, err = queryExportEvents(context.Background(), qHealthy, after, 10)
	if err != nil || hasMore || !prunedCur.IsZero() || len(evs) != 1 || evs[0].ID != liveID {
		t.Fatalf("healthy row: evs=%v hasMore=%v prunedCur=%+v err=%v", evs, hasMore, prunedCur, err)
	}

	// 4. Zero cursor uses pruned-safe bootstrap query filtering out already-pruned/missing rows.
	qZero := &fakeExportQueryRunner{rows: &fakeExportRows{}}
	if _, _, _, err := queryExportEvents(context.Background(), qZero, feedhead.Cursor{}, 10); err != nil {
		t.Fatalf("zero cursor query: %v", err)
	}
	if !strings.Contains(qZero.lastSQL, "LEFT JOIN audit_events") || !strings.Contains(qZero.lastSQL, "e.id IS NOT NULL") {
		t.Fatalf("zero cursor query should filter pruned/missing rows:\n%s", qZero.lastSQL)
	}
}
