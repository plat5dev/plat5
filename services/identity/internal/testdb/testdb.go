// Package testdb gives tests a migrated identity schema in TEST_DATABASE_URL.
// Each schema is migrated once per test binary and fast-truncated between tests.
package testdb

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/identity/db"
	"github.com/plat5dev/plat5/internal/svc/dbmigrate"
)

var (
	cacheMu sync.Mutex
	cached  = map[string]*pgxpool.Pool{}
)

// DatabaseURL returns IDENTITY_TEST_DATABASE_URL / TEST_DATABASE_URL, skipping
// locally when unset or failing loudly when CI is set (D-5).
func DatabaseURL(t *testing.T) string {
	t.Helper()
	if u := dbmigrate.TestDatabaseURL("IDENTITY_TEST_DATABASE_URL"); u != "" {
		return u
	}
	if os.Getenv("CI") != "" {
		t.Fatal("IDENTITY_TEST_DATABASE_URL / TEST_DATABASE_URL must be set in CI")
	}
	t.Skip("set TEST_DATABASE_URL to run against Postgres")
	return ""
}

// Pool returns a clean, migrated pool on schema in TEST_DATABASE_URL.
// The schema is created and migrated once per process; subsequent calls
// truncate all tables and reset log_state for fast, isolated tests.
func Pool(t *testing.T, schema string) *pgxpool.Pool {
	t.Helper()
	url := DatabaseURL(t)

	cacheMu.Lock()
	pool, ok := cached[schema]
	cacheMu.Unlock()
	if ok {
		Reset(t, pool)
		return pool
	}

	ctx := context.Background()
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	if err := db.MigrateSchema(ctx, admin, schema); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	admin.Close()

	pool, err = db.ConnectSchema(ctx, url, schema)
	if err != nil {
		t.Fatal(err)
	}
	cacheMu.Lock()
	cached[schema] = pool
	cacheMu.Unlock()
	return pool
}

// FreshPool drops, recreates, and migrates schema unconditionally without
// caching (for migration and role-grant tests).
func FreshPool(t *testing.T, schema string) *pgxpool.Pool {
	t.Helper()
	url := DatabaseURL(t)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	if err := db.MigrateSchema(ctx, admin, schema); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	admin.Close()
	pool, err := db.ConnectSchema(ctx, url, schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// Reset truncates every identity table and resets log_state prune watermarks.
func Reset(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `
		TRUNCATE
			admit_invalidations,
			events,
			invites,
			root_security_policies,
			service_account_api_keys,
			member_api_keys,
			user_api_keys,
			bindings,
			custom_roles,
			group_members,
			groups,
			members,
			idp_links,
			principals,
			node_ancestors,
			nodes
		RESTART IDENTITY CASCADE
	`); err != nil {
		t.Fatalf("reset tables: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE log_state SET pruned_xid = '0'::xid8, pruned_seq = 0 WHERE id = true
	`); err != nil {
		t.Fatalf("reset log_state: %v", err)
	}
}
