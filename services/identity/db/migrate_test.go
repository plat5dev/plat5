package db_test

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/identity/db"
	"github.com/plat5dev/plat5/identity/internal/testdb"
)

func TestMigrateIsIdempotent(t *testing.T) {
	pool := testdb.FreshPool(t, "identity_test_db")
	if err := db.MigrateSchema(context.Background(), pool, "identity_test_db"); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateRollbackCompatibilityAndStrict(t *testing.T) {
	const schema = "identity_test_db_unknown"
	pool := testdb.FreshPool(t, schema)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ('999_future_migration')`); err != nil {
		t.Fatal(err)
	}
	admin, err := pgxpool.New(ctx, testdb.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	// Default non-strict mode permits rolling back to an older binary while reporting DatabaseAhead.
	res, err := db.MigrateSchemaWithOptions(ctx, admin, schema, false)
	if err != nil {
		t.Fatalf("non-strict migrate should succeed when DB is ahead: %v", err)
	}
	if !res.DatabaseAhead || len(res.AheadVersions) != 1 || res.AheadVersions[0] != "999_future_migration" {
		t.Fatalf("expected DatabaseAhead with [999_future_migration], got %+v", res)
	}

	// Strict mode refuses when the database has unknown newer migrations.
	_, err = db.MigrateSchemaWithOptions(ctx, admin, schema, true)
	if err == nil || !strings.Contains(err.Error(), "999_future_migration") {
		t.Fatalf("strict migrate: want refusal naming 999_future_migration, got %v", err)
	}
}

func TestMigrateConcurrent(t *testing.T) {
	dsn := testdb.DatabaseURL(t)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	const schema = "identity_test_db_concurrent"
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
		t.Fatal(err)
	}

	const replicas = 4
	errs := make([]error, replicas)
	var wg sync.WaitGroup
	for i := range replicas {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = db.MigrateSchema(ctx, admin, schema)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("replica %d failed: %v", i, err)
		}
	}
}

func TestCheckAppRoleAndAdversarialGrants(t *testing.T) {
	dsn := testdb.DatabaseURL(t)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	// Owner / superuser must fail CheckAppRole.
	if err := db.CheckAppRole(ctx, admin); err == nil {
		t.Fatal("expected CheckAppRole to reject superuser/owner")
	}

	const appRole = "identity_test_app_role"
	const appPass = "identity_test_app_pass"

	if _, err := admin.Exec(ctx, `
		DO $$
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '`+appRole+`') THEN
				CREATE ROLE `+appRole+` LOGIN PASSWORD '`+appPass+`';
			END IF;
		END
		$$;
	`); err != nil {
		t.Fatalf("create app role: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP OWNED BY `+appRole)
		_, _ = admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+appRole)
	})

	if err := db.Migrate(ctx, admin, appRole); err != nil {
		t.Fatalf("Migrate for appRole: %v", err)
	}

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(appRole, appPass)
	appPool, err := db.Connect(ctx, u.String())
	if err != nil {
		t.Fatalf("connect as appRole: %v", err)
	}
	defer appPool.Close()

	if err := db.CheckAppRole(ctx, appPool); err != nil {
		t.Fatalf("CheckAppRole rejected valid app role: %v", err)
	}

	// Adversarial tamper attempts that identity_app must NEVER be allowed to execute.
	if _, err := appPool.Exec(ctx, `INSERT INTO events (type, user_id) VALUES ('user.created', '01j90000000000000000000001')`); err != nil {
		t.Fatalf("appRole should be able to append events: %v", err)
	}
	for name, stmt := range map[string]string{
		"update events":             `UPDATE events SET type = 'user.deleted'`,
		"delete events":             `DELETE FROM events`,
		"truncate events":           `TRUNCATE events`,
		"update timeline_id":        `UPDATE log_state SET timeline_id = 'forged'`,
		"delete log_state":          `DELETE FROM log_state`,
		"insert log_state":          `INSERT INTO log_state (id) VALUES (false)`,
		"insert schema_migrations":  `INSERT INTO schema_migrations (version) VALUES ('999_forged')`,
		"create table in schema":    `CREATE TABLE identity.forged_tbl (id int)`,
	} {
		if _, err := appPool.Exec(ctx, stmt); err == nil {
			t.Errorf("adversarial %q succeeded as %s; expected permission denied", name, appRole)
		}
	}

	// Prune columns on log_state ARE writable by appRole.
	if _, err := appPool.Exec(ctx, `UPDATE log_state SET pruned_xid = '0'::xid8, pruned_seq = 0 WHERE id = true`); err != nil {
		t.Fatalf("appRole should be allowed to update log_state prune watermarks: %v", err)
	}
}
