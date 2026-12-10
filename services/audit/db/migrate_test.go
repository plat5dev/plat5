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
	page, err := store.ExportPage(ctx, st.PrunedCursor, 10)
	if err != nil || len(page.Events) != 1 || *page.Events[0].RequestID != "req-keep" {
		t.Fatalf("export past pruned watermark: %v %+v", err, page)
	}

	// ensure_partitions MUST refuse resurrecting an already-pruned month with SQLSTATE 22008.
	_, err = pool.Exec(ctx, `SELECT ensure_partitions($1)`, mOld1)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "22008" || !strings.Contains(pgErr.Message, "already-pruned") {
		t.Fatalf("ensure_partitions on pruned month: want SQLSTATE 22008 already-pruned, got %v", err)
	}
}

func TestPruneCrashWindowExportFailsClosedAndLeftoverIndexCleanedUp(t *testing.T) {
	dsn := testDBURL(t)
	ctx := context.Background()
	schema := fmt.Sprintf("audit_test_prune_crash_%d", time.Now().UnixNano())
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
	// Only create mOld1 and mKeep (leave mOld2 empty so a re-run with cutoff=mKeep has pruned_through=mOld2 < cutoff).
	for _, m := range []time.Time{mOld1, mKeep} {
		if _, err := pool.Exec(ctx, `SELECT ensure_partitions($1)`, m); err != nil {
			t.Fatal(err)
		}
	}

	store := events.NewStore(pool)
	str := func(s string) *string { return &s }
	status := 200
	writeEv := func(reqID string, at time.Time) {
		t.Helper()
		if _, err := store.CreateIntent(ctx, &events.Intent{
			Source:     events.SourceGateway,
			RequestID:  str(reqID),
			OccurredAt: at,
			Nodes:      []events.Node{{Kind: "organization", ID: "01o"}},
			RootID:     str("01o"),
			Actor:      events.Actor{Type: events.ActorMember, MemberID: str("01m")},
			Service:    "identity",
			Params:     map[string]string{},
		}, &events.Outcome{Outcome: events.OutcomeResponded, Status: &status}); err != nil {
			t.Fatal(err)
		}
	}
	writeEv("req-1", mOld1.Add(time.Hour))
	stBefore, err := store.ExportStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Late event in mOld1 finalized after stBefore.Head, then a live event in mKeep.
	writeEv("req-late-old", mOld1.Add(2*time.Hour))
	writeEv("req-keep", mKeep.Add(time.Hour))

	// Simulate crash between Phase 2 (partition dropped) and Phase 3 (watermark update + index delete):
	// pruned_through = mOld2 (< cutoff mKeep), pruned_xid/seq still at stBefore.Head, mOld1 partition dropped.
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := pool.Exec(ctx, `
		UPDATE `+quotedSchema+`.audit_export_state
		SET pruned_through = $1, pruned_xid = $2::xid8, pruned_seq = $3
		WHERE id = true
	`, mOld2, fmt.Sprintf("%d", stBefore.Head.Xid), stBefore.Head.Seq); err != nil {
		t.Fatal(err)
	}
	oldPart := fmt.Sprintf("audit_events_y%04dm%02d", mOld1.Year(), mOld1.Month())
	if _, err := pool.Exec(ctx, "DROP TABLE "+quotedSchema+"."+pgx.Identifier{oldPart}.Sanitize()); err != nil {
		t.Fatal(err)
	}

	// Consumer resuming at stBefore.Head MUST NOT skip req-late-old and return req-keep:
	// ExportPage must fail closed with PrunedCursor advanced past stBefore.Head and empty Events.
	page, err := store.ExportPage(ctx, stBefore.Head, 10)
	if err != nil {
		t.Fatalf("ExportPage during crash window: %v", err)
	}
	if len(page.Events) != 0 || page.Status.PrunedCursor.Compare(stBefore.Head) <= 0 {
		t.Fatalf("expected fail-closed pruned result, got events=%d status=%+v (after=%+v)", len(page.Events), page.Status, stBefore.Head)
	}

	// Re-running PruneSchema with cutoff=mKeep (> pruned_through=mOld2) MUST clean up leftover mOld1 index rows!
	if _, err := db.PruneSchema(ctx, pool, schema, mKeep, false); err != nil {
		t.Fatalf("re-entrant PruneSchema cleanup: %v", err)
	}
	var leftover int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM `+quotedSchema+`.audit_export_index WHERE occurred_at < $1`, mOld2).Scan(&leftover); err != nil {
		t.Fatal(err)
	}
	if leftover != 0 {
		t.Fatalf("expected 0 leftover index rows after cleanup, got %d", leftover)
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

	var dbName string
	if err := ownerPool.QueryRow(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		t.Fatalf("current_database: %v", err)
	}
	quotedDB := pgx.Identifier{dbName}.Sanitize()

	role := fmt.Sprintf("audit_writer_test_%d", time.Now().UnixNano())
	quotedRole := pgx.Identifier{role}.Sanitize()
	const pass = "audit_writer_test_pw_123"
	if _, err := ownerPool.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", quotedRole, pass)); err != nil {
		t.Fatalf("create temp writer role: %v", err)
	}
	if _, err := ownerPool.Exec(ctx, "GRANT CONNECT ON DATABASE "+quotedDB+" TO "+quotedRole); err != nil {
		t.Fatalf("grant connect on database: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = ownerPool.Exec(bg, "REVOKE ALL ON DATABASE "+quotedDB+" FROM "+quotedRole)
		_, _ = ownerPool.Exec(bg, "REVOKE ALL ON SCHEMA audit FROM "+quotedRole)
		_, _ = ownerPool.Exec(bg, "REVOKE ALL ON ALL TABLES IN SCHEMA audit FROM "+quotedRole)
		_, _ = ownerPool.Exec(bg, "REVOKE ALL ON ALL SEQUENCES IN SCHEMA audit FROM "+quotedRole)
		_, _ = ownerPool.Exec(bg, "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit FROM "+quotedRole)
		_, _ = ownerPool.Exec(bg, "DROP ROLE IF EXISTS "+quotedRole)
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
		"update audit_log_keys":         `UPDATE audit_log_keys SET log = 'node:evil'`,
		"delete audit_log_keys":         `DELETE FROM audit_log_keys`,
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

func TestSchemaHardeningConstraintsIndexesAndGuard(t *testing.T) {
	dsn := testDBURL(t)
	ctx := context.Background()
	schema := fmt.Sprintf("audit_test_hardening_%d", time.Now().UnixNano())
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
	now := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := pool.Exec(ctx, `SELECT ensure_partitions($1)`, now); err != nil {
		t.Fatal(err)
	}

	// 1. outcome CHECK constraint accepts the 5 valid enum values and rejects unknown values.
	for i, outcome := range []string{
		events.OutcomePending,
		events.OutcomeRejected,
		events.OutcomeResponded,
		events.OutcomeNoResponse,
		events.OutcomeRecorded,
	} {
		src := "gateway"
		var reqID, idemKey *string
		v := fmt.Sprintf("valid-%d", i)
		if outcome == events.OutcomeRecorded {
			src = "service"
			idemKey = &v
		} else {
			reqID = &v
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO audit_events (id, occurred_at, source, request_id, idempotency_key, service, outcome)
			VALUES ($1, $2, $3, $4, $5, 'identity', $6)
		`, fmt.Sprintf("01valid%d", i), now, src, reqID, idemKey, outcome); err != nil {
			t.Fatalf("valid outcome %q rejected: %v", outcome, err)
		}
	}
	for _, bad := range []string{"timed_out", "unknown", ""} {
		_, err := pool.Exec(ctx, `
			INSERT INTO audit_events (id, occurred_at, source, request_id, service, outcome)
			VALUES ($1, $2, 'gateway', $1, 'identity', $3)
		`, "01bad-"+bad, now, bad)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("invalid outcome %q: want SQLSTATE 23514 check_violation, got %v", bad, err)
		}
	}

	// 2. Dead write-amplifying indexes must be absent.
	for _, deadIdx := range []string{
		"audit_events_root_service_occurred_at",
		"audit_events_root_actor_occurred_at",
	} {
		var exists bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = $1 AND indexname = $2)
		`, schema, deadIdx).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists {
			t.Fatalf("dead index %s should have been dropped", deadIdx)
		}
	}

	// 3. audit_export_index_occurred_at covers (occurred_at, finalized_xid DESC, finalized_seq DESC).
	var exportIdxDef string
	if err := pool.QueryRow(ctx, `
		SELECT indexdef FROM pg_indexes
		WHERE schemaname = $1 AND tablename = 'audit_export_index' AND indexname = 'audit_export_index_occurred_at'
	`, schema).Scan(&exportIdxDef); err != nil {
		t.Fatalf("audit_export_index_occurred_at missing: %v", err)
	}
	for _, want := range []string{"occurred_at", "finalized_xid desc", "finalized_seq desc"} {
		if !strings.Contains(strings.ToLower(exportIdxDef), want) {
			t.Errorf("audit_export_index_occurred_at definition %q missing %q", exportIdxDef, want)
		}
	}

	// 4. audit_log_keys_guard() is SECURITY DEFINER, pins search_path, revokes PUBLIC EXECUTE,
	//    and still blocks UPDATE/DELETE on audit_log_keys.
	var secDef, pubExec bool
	var proconfig []string
	if err := pool.QueryRow(ctx, `
		SELECT p.prosecdef,
		       COALESCE(p.proconfig, '{}'),
		       has_function_privilege('public', p.oid, 'EXECUTE')
		FROM pg_proc p
		JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = $1 AND p.proname = 'audit_log_keys_guard'
	`, schema).Scan(&secDef, &proconfig, &pubExec); err != nil {
		t.Fatalf("inspect audit_log_keys_guard: %v", err)
	}
	if !secDef {
		t.Error("audit_log_keys_guard must be SECURITY DEFINER")
	}
	if pubExec {
		t.Error("audit_log_keys_guard must not grant EXECUTE to PUBLIC")
	}
	hasSearchPath := false
	for _, cfg := range proconfig {
		if strings.HasPrefix(cfg, "search_path=") {
			hasSearchPath = true
		}
	}
	if !hasSearchPath {
		t.Errorf("audit_log_keys_guard must pin search_path, got proconfig=%v", proconfig)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_log_keys (log, event_id, occurred_at) VALUES ('node:01n', '01valid0', $1)`, now); err != nil {
		t.Fatalf("insert audit_log_keys: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE audit_log_keys SET log = 'node:01x' WHERE event_id = '01valid0'`); err == nil || !strings.Contains(err.Error(), "only added") {
		t.Fatalf("audit_log_keys_guard must block UPDATE: got %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM audit_log_keys WHERE event_id = '01valid0'`); err == nil || !strings.Contains(err.Error(), "only added") {
		t.Fatalf("audit_log_keys_guard must block DELETE: got %v", err)
	}

	// 5. audit_events_guard allows resource NULL -> non-NULL on pending->final UPDATE,
	//    and blocks mutating resource when set at intent time.
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events (id, occurred_at, source, request_id, service, outcome, resource)
		VALUES ('01res0', $1, 'gateway', 'req-res-guard-0', 'api', 'pending', 'todo:01a')
	`, now); err != nil {
		t.Fatalf("insert pending with resource: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE audit_events SET outcome = 'responded', status = 200, resource = 'todo:01evil' WHERE id = '01res0'
	`); err == nil || !strings.Contains(err.Error(), "only gain an outcome") {
		t.Fatalf("guard must reject mutating non-null resource on update, got %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events (id, occurred_at, source, request_id, service, outcome)
		VALUES ('01res1', $1, 'gateway', 'req-res-guard-1', 'api', 'pending')
	`, now); err != nil {
		t.Fatalf("insert pending without resource: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE audit_events SET outcome = 'responded', status = 201, resource = 'todo:01b' WHERE id = '01res1'
	`); err != nil {
		t.Fatalf("guard must allow NULL -> non-NULL resource on pending->final update, got %v", err)
	}
}
