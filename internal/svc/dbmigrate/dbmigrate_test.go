package dbmigrate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCheckVersionHistoryRollbackAndDivergence(t *testing.T) {
	files := []string{"001_init.sql", "002_indexes.sql"}

	// Same state -> ok, not ahead.
	ahead, err := checkVersionHistory([]string{"001_init", "002_indexes"}, files, false)
	if err != nil || len(ahead) != 0 {
		t.Fatalf("same state: ahead=%v err=%v", ahead, err)
	}

	// DB strictly ahead (N+1 -> N rollback) -> returns ahead versions, nil error!
	ahead, err = checkVersionHistory([]string{"001_init", "002_indexes", "003_new_feature"}, files, false)
	if err != nil || len(ahead) != 1 || ahead[0] != "003_new_feature" {
		t.Fatalf("rollback N+1->N: ahead=%v err=%v", ahead, err)
	}

	// Same rollback in strict mode -> fails closed.
	if _, err := checkVersionHistory([]string{"001_init", "002_indexes", "003_new_feature"}, files, true); err == nil {
		t.Fatal("expected strict mode error when DB is ahead")
	}

	// Divergent unknown version older than latest -> fails closed even without strict.
	if _, err := checkVersionHistory([]string{"001_init", "001b_branch", "002_indexes"}, files, false); err == nil {
		t.Fatal("expected error for divergent older migration")
	}

	// Missing known migration while carrying ahead migration -> fails closed.
	if _, err := checkVersionHistory([]string{"001_init", "003_new_feature"}, files, false); err == nil {
		t.Fatal("expected error when binary migration is missing alongside ahead version")
	}
}

func TestIsNoTransaction(t *testing.T) {
	if !isNoTransaction("-- no-transaction\nCREATE INDEX CONCURRENTLY idx ON t(a);") {
		t.Fatal("expected -- no-transaction to be detected")
	}
	if !isNoTransaction("\n  -- NO-TRANSACTION \nCREATE INDEX CONCURRENTLY idx ON t(a);") {
		t.Fatal("expected leading blank lines and case-insensitive directive to be detected")
	}
	if isNoTransaction("CREATE TABLE t (id int);\n-- no-transaction") {
		t.Fatal("directive after SQL statement must not trigger no-transaction")
	}
}

func TestApplyPoolConfigAndTestDatabaseURL(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://u:p@localhost:5432/db?pool_max_conns=40&pool_min_conns=5")
	if err != nil {
		t.Fatal(err)
	}
	ApplyPoolConfig(cfg, "postgres://u:p@localhost:5432/db?pool_max_conns=40&pool_min_conns=5", 15, 1)
	if cfg.MaxConns != 40 || cfg.MinConns != 5 {
		t.Fatalf("expected URL pool params preserved (40,5), got (%d,%d)", cfg.MaxConns, cfg.MinConns)
	}

	cfg2, err := pgxpool.ParseConfig("postgres://u:p@localhost:5432/db")
	if err != nil {
		t.Fatal(err)
	}
	ApplyPoolConfig(cfg2, "postgres://u:p@localhost:5432/db", 15, 2)
	if cfg2.MaxConns != 15 || cfg2.MinConns != 2 {
		t.Fatalf("expected defaults (15,2), got (%d,%d)", cfg2.MaxConns, cfg2.MinConns)
	}

	t.Setenv("PRIMARY_DB", "")
	t.Setenv("TEST_DATABASE_URL", "postgres://fallback")
	if got := TestDatabaseURL("PRIMARY_DB"); got != "postgres://fallback" {
		t.Fatalf("expected TEST_DATABASE_URL fallback, got %q", got)
	}
	t.Setenv("PRIMARY_DB", "postgres://primary")
	if got := TestDatabaseURL("PRIMARY_DB"); got != "postgres://primary" {
		t.Fatalf("expected primary env precedence, got %q", got)
	}
}

func TestBuildMigrationPoolConfig(t *testing.T) {
	cfg, err := buildMigrationPoolConfig("postgres://u:p@localhost:5432/db", "audit-prune", "audit")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AfterConnect == nil {
		t.Fatal("expected AfterConnect hook")
	}
	if got := cfg.ConnConfig.RuntimeParams["application_name"]; got != "audit-prune" {
		t.Fatalf("application_name = %q, want audit-prune", got)
	}
	if cfg.MaxConns != 4 || cfg.MinConns != 0 {
		t.Fatalf("migration pool bounds = (%d,%d), want (4,0)", cfg.MaxConns, cfg.MinConns)
	}

	// Explicit URL application_name and pool_max_conns are preserved.
	cfg2, err := buildMigrationPoolConfig("postgres://u:p@localhost:5432/db?application_name=custom&pool_max_conns=8", "audit-prune", "audit")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg2.ConnConfig.RuntimeParams["application_name"]; got != "custom" || cfg2.MaxConns != 8 {
		t.Fatalf("URL params not preserved: app=%q max=%d", got, cfg2.MaxConns)
	}

	// Empty URL and invalid schema are rejected.
	if _, err := buildMigrationPoolConfig("", "app", "audit"); err == nil {
		t.Fatal("expected error for empty URL")
	}
	if _, err := buildMigrationPoolConfig("postgres://u:p@localhost:5432/db", "app", "Bad-Schema"); err == nil {
		t.Fatal("expected error for invalid schema")
	}
}

type fakeRow struct {
	val string
	err error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) == 1 {
		if sp, ok := dest[0].(*string); ok {
			*sp = r.val
		}
	}
	return nil
}

type fakeSearchPathConn struct {
	prevPath   string
	queryErr   error
	failOnExec string
	execSQLs   []string
	execArgs   [][]any
}

func (f *fakeSearchPathConn) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row {
	return fakeRow{val: f.prevPath, err: f.queryErr}
}

func (f *fakeSearchPathConn) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.execSQLs = append(f.execSQLs, sql)
	f.execArgs = append(f.execArgs, args)
	if f.failOnExec != "" && strings.Contains(sql, f.failOnExec) {
		return pgconn.CommandTag{}, errors.New("injected exec error")
	}
	return pgconn.CommandTag{}, nil
}

func TestApplyNonTransactionalPreservesPinnedSearchPath(t *testing.T) {
	// 1. Pinned schema from AfterConnect is restored via set_config, never bare RESET search_path.
	fc := &fakeSearchPathConn{prevPath: `"audit"`}
	closed := false
	err := applyNonTransactionalOn(context.Background(), fc, func(context.Context) { closed = true },
		`"audit"`, `"audit".schema_migrations`, "002_idx", "CREATE INDEX CONCURRENTLY foo ON t(a);")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if closed {
		t.Fatal("connection should not be closed when search_path restore succeeds")
	}
	for _, sql := range fc.execSQLs {
		if strings.Contains(sql, "RESET search_path") {
			t.Fatalf("must not emit bare RESET search_path; got %v", fc.execSQLs)
		}
	}
	lastSQL := fc.execSQLs[len(fc.execSQLs)-1]
	lastArgs := fc.execArgs[len(fc.execArgs)-1]
	if !strings.Contains(lastSQL, "set_config('search_path'") || len(lastArgs) != 1 || lastArgs[0] != `"audit"` {
		t.Fatalf("expected search_path restore to \"audit\", got sql=%q args=%v", lastSQL, lastArgs)
	}

	// 2. If search_path restore fails, connection is closed so a dirty connection never returns to the pool.
	fcFail := &fakeSearchPathConn{prevPath: `"audit"`, failOnExec: "set_config"}
	closed = false
	if err := applyNonTransactionalOn(context.Background(), fcFail, func(context.Context) { closed = true },
		`"audit"`, `"audit".schema_migrations`, "002_idx", "CREATE INDEX CONCURRENTLY foo ON t(a);"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !closed {
		t.Fatal("expected connection to be closed when search_path restore fails")
	}

	// 3. When current_setting query fails, fallback restores SET search_path TO <quotedSchema>.
	fcNoPrev := &fakeSearchPathConn{queryErr: errors.New("unavailable")}
	closed = false
	if err := applyNonTransactionalOn(context.Background(), fcNoPrev, func(context.Context) { closed = true },
		`"identity"`, `"identity".schema_migrations`, "002_idx", "CREATE INDEX CONCURRENTLY foo ON t(a);"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if closed {
		t.Fatal("fallback restore succeeded, should not close")
	}
	if got := fcNoPrev.execSQLs[len(fcNoPrev.execSQLs)-1]; got != `SET search_path TO "identity"` {
		t.Fatalf("fallback restore SQL = %q, want SET search_path TO \"identity\"", got)
	}
}
