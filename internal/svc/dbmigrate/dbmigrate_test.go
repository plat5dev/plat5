package dbmigrate

import (
	"testing"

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
