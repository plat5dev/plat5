package db_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/audit/db"
	"github.com/plat5dev/plat5/audit/events"
	"github.com/plat5dev/plat5/internal/svc/dbmigrate"
)

func testDBURL(t *testing.T) string {
	t.Helper()
	u := dbmigrate.TestDatabaseURL("AUDIT_TEST_DATABASE_URL")
	if u == "" {
		t.Skip("AUDIT_TEST_DATABASE_URL / TEST_DATABASE_URL is unset")
	}
	return u
}

// Expand/contract rollback safety: a database at N+1 warns and succeeds under
// default (non-strict) migrate, while --strict refuses the unknown version.
func TestMigrateRollbackCompatibilityAndStrict(t *testing.T) {
	dsn := testDBURL(t)
	ctx := context.Background()
	schema := fmt.Sprintf("audit_test_unknown_%d", time.Now().UnixNano())
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE")
	})

	if err := db.MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatalf("migrating twice: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO `+pgx.Identifier{schema}.Sanitize()+`.schema_migrations (version) VALUES ('099_future')`); err != nil {
		t.Fatal(err)
	}

	res, err := db.MigrateSchemaWithOptions(ctx, pool, schema, false)
	if err != nil {
		t.Fatalf("rollback-safe migrate should succeed on N+1 schema, got %v", err)
	}
	if !res.DatabaseAhead || len(res.AheadVersions) != 1 || res.AheadVersions[0] != "099_future" {
		t.Fatalf("unexpected non-strict result: %+v", res)
	}

	_, err = db.MigrateSchemaWithOptions(ctx, pool, schema, true)
	if err == nil || !strings.Contains(err.Error(), "099_future") {
		t.Fatalf("strict migrate must refuse 099_future, got %v", err)
	}
}

func TestPruneSchemaDetachesConcurrentlyAndRecordsWatermark(t *testing.T) {
	dsn := testDBURL(t)
	ctx := context.Background()
	schema := fmt.Sprintf("audit_test_prune_%d", time.Now().UnixNano())
	pool, err := db.ConnectSchema(ctx, dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE")
	})

	if err := db.MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatal(err)
	}
	nowMonth := time.Date(time.Now().UTC().Year(), time.Now().UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
	mOld1 := nowMonth.AddDate(0, -4, 0)
	mOld2 := nowMonth.AddDate(0, -3, 0)
	mKeep := nowMonth.AddDate(0, -2, 0)
	for _, m := range []time.Time{mOld1, mOld2, mKeep} {
		if _, err := pool.Exec(ctx, `SELECT ensure_partitions($1)`, m); err != nil {
			t.Fatal(err)
		}
	}

	// Write finalized events in both an old (to-be-pruned) month and a kept month.
	store := events.NewStore(pool)
	str := func(s string) *string { return &s }
	status := 200
	if _, err := store.CreateIntent(ctx, &events.Intent{
		Source:     events.SourceGateway,
		RequestID:  str("req-old"),
		OccurredAt: mOld1.Add(time.Hour),
		Nodes:      []events.Node{{Kind: "organization", ID: "01o"}},
		RootID:     str("01o"),
		Actor:      events.Actor{Type: events.ActorMember, MemberID: str("01m")},
		Service:    "identity",
		Params:     map[string]string{},
	}, &events.Outcome{Outcome: events.OutcomeResponded, Status: &status}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateIntent(ctx, &events.Intent{
		Source:     events.SourceGateway,
		RequestID:  str("req-keep"),
		OccurredAt: mKeep.Add(time.Hour),
		Nodes:      []events.Node{{Kind: "organization", ID: "01o"}},
		RootID:     str("01o"),
		Actor:      events.Actor{Type: events.ActorMember, MemberID: str("01m")},
		Service:    "identity",
		Params:     map[string]string{},
	}, &events.Outcome{Outcome: events.OutcomeResponded, Status: &status}); err != nil {
		t.Fatal(err)
	}

	dry, err := db.PruneSchema(ctx, pool, schema, mKeep, true)
	if err != nil || len(dry) != 4 {
		t.Fatalf("dry run: %v %v", dry, err)
	}
	dropped, err := db.PruneSchema(ctx, pool, schema, mKeep, false)
	if err != nil || len(dropped) != 4 {
		t.Fatalf("prune: %v %v", dropped, err)
	}

	oldTable := fmt.Sprintf("%s.audit_events_y%04dm%02d", schema, mOld1.Year(), mOld1.Month())
	keepTable := fmt.Sprintf("%s.audit_events_y%04dm%02d", schema, mKeep.Year(), mKeep.Month())
	var existsOld, existsNew bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL, to_regclass($2) IS NOT NULL`, oldTable, keepTable).Scan(&existsOld, &existsNew); err != nil {
		t.Fatal(err)
	}
	if existsOld || !existsNew {
		t.Fatalf("after prune: old=%v new=%v", existsOld, existsNew)
	}

	// Watermark recorded and pruned index rows removed; kept event remains exportable.
	st, err := store.ExportStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.PrunedThrough == nil || !st.PrunedThrough.UTC().Equal(mKeep) || st.PrunedCursor.IsZero() {
		t.Fatalf("pruned watermark not recorded: %+v", st)
	}
	exported, _, err := store.Export(ctx, st.PrunedCursor, 10)
	if err != nil || len(exported) != 1 || *exported[0].RequestID != "req-keep" {
		t.Fatalf("export past pruned watermark: %v %+v", err, exported)
	}
}

func TestMigrateAndAdversarialWriterRole(t *testing.T) {
	dsn := testDBURL(t)
	ctx := context.Background()

	ownerPool, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerPool.Close()

	role := fmt.Sprintf("audit_writer_test_%d", time.Now().UnixNano())
	const pass = "audit_writer_test_pw_123"
	if _, err := ownerPool.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", pgx.Identifier{role}.Sanitize(), pass)); err != nil {
		t.Fatalf("create temp writer role: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = ownerPool.Exec(bg, "REVOKE ALL ON SCHEMA audit FROM "+pgx.Identifier{role}.Sanitize())
		_, _ = ownerPool.Exec(bg, "REVOKE ALL ON ALL TABLES IN SCHEMA audit FROM "+pgx.Identifier{role}.Sanitize())
		_, _ = ownerPool.Exec(bg, "REVOKE ALL ON ALL SEQUENCES IN SCHEMA audit FROM "+pgx.Identifier{role}.Sanitize())
		_, _ = ownerPool.Exec(bg, "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit FROM "+pgx.Identifier{role}.Sanitize())
		_, _ = ownerPool.Exec(bg, "DROP ROLE IF EXISTS "+pgx.Identifier{role}.Sanitize())
	})

	if err := db.Migrate(ctx, ownerPool, role); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}

	// Owner/superuser must be refused by CheckWriter.
	if err := db.CheckWriter(ctx, ownerPool); !errors.Is(err, db.ErrNotWriter) {
		t.Fatalf("CheckWriter as owner: want ErrNotWriter, got %v", err)
	}

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, pass)
	writerPool, err := db.Connect(ctx, u.String())
	if err != nil {
		t.Fatalf("connect as writer role: %v", err)
	}
	defer writerPool.Close()

	if err := db.CheckWriter(ctx, writerPool); err != nil {
		t.Fatalf("CheckWriter as writer role: %v", err)
	}

	// Writer can ensure partitions, create intents, apply outcomes, sweep, and export.
	store := events.NewStore(writerPool)
	if err := store.EnsureAround(ctx, time.Now()); err != nil {
		t.Fatalf("writer EnsureAround: %v", err)
	}
	reqID := fmt.Sprintf("req-adv-%d", time.Now().UnixNano())
	str := func(s string) *string { return &s }
	status := 200
	if created, err := store.CreateIntent(ctx, &events.Intent{
		Source:     events.SourceGateway,
		RequestID:  &reqID,
		OccurredAt: time.Now().UTC().Truncate(time.Millisecond),
		RootID:     str("01o"),
		Nodes:      []events.Node{{Kind: "organization", ID: "01o"}},
		Actor:      events.Actor{Type: events.ActorMember, MemberID: str("01m")},
		Service:    "identity",
		Params:     map[string]string{},
	}, nil); err != nil || !created {
		t.Fatalf("writer CreateIntent: created=%v err=%v", created, err)
	}
	if _, err := store.ApplyOutcome(ctx, reqID, &events.Outcome{Outcome: events.OutcomeResponded, Status: &status}); err != nil {
		t.Fatalf("writer ApplyOutcome: %v", err)
	}
	if _, err := store.SweepStalePending(ctx, time.Hour, 50); err != nil {
		t.Fatalf("writer SweepStalePending: %v", err)
	}
	if _, err := store.ExportStatus(ctx); err != nil {
		t.Fatalf("writer ExportStatus: %v", err)
	}

	// Adversarial tamper attempts as audit_writer MUST ALL FAIL.
	for name, sql := range map[string]string{
		"forge finalized_seq on insert": fmt.Sprintf(`INSERT INTO audit_events (id, occurred_at, source, request_id, service, outcome, finalized_seq) VALUES ('01adv1', now(), 'gateway', 'adv-1-%d', 'svc', 'responded', 999999)`, time.Now().UnixNano()),
		"forge finalized_xid on insert": fmt.Sprintf(`INSERT INTO audit_events (id, occurred_at, source, request_id, service, outcome, finalized_xid) VALUES ('01adv2', now(), 'gateway', 'adv-2-%d', 'svc', 'responded', '999999'::xid8)`, time.Now().UnixNano()),
		"update finalized_seq":          `UPDATE audit_events SET finalized_seq = 1 WHERE request_id = '` + reqID + `'`,
		"update finalized_xid":          `UPDATE audit_events SET finalized_xid = '1'::xid8 WHERE request_id = '` + reqID + `'`,
		"update actor_member_id":        `UPDATE audit_events SET actor_member_id = 'evil' WHERE request_id = '` + reqID + `'`,
		"delete audit_events":           `DELETE FROM audit_events WHERE request_id = '` + reqID + `'`,
		"truncate audit_events":         `TRUNCATE audit_events`,
		"insert audit_export_index":     `INSERT INTO audit_export_index (finalized_xid, finalized_seq, event_id, occurred_at) VALUES ('1'::xid8, 1, '01fake', now())`,
		"update audit_export_state":     `UPDATE audit_export_state SET timeline_id = 'evil'`,
		"call nextval export_seq":       `SELECT nextval('export_seq')`,
		"ensure partition out of range": `SELECT ensure_partitions('1990-01-01T00:00:00Z'::timestamptz)`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := writerPool.Exec(ctx, sql)
			if err == nil {
				t.Fatalf("adversarial query %q unexpectedly succeeded as writer role", name)
			}
			if name == "ensure partition out of range" {
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "22008" {
					t.Fatalf("want SQLSTATE 22008, got %v", err)
				}
			}
		})
	}
}

func TestMigrateSchemaConcurrent(t *testing.T) {
	dsn := testDBURL(t)
	ctx := context.Background()
	schema := fmt.Sprintf("audit_test_concurrent_%d", time.Now().UnixNano())
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE")
	})

	const workers = 6
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- db.MigrateSchema(ctx, pool, schema)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent MigrateSchema: %v", err)
		}
	}
}
