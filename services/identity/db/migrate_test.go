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

	var dbName string
	if err := admin.QueryRow(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		t.Fatalf("current_database: %v", err)
	}
	quotedDB := pgx.Identifier{dbName}.Sanitize()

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
	if _, err := admin.Exec(ctx, `GRANT CONNECT ON DATABASE `+quotedDB+` TO `+appRole); err != nil {
		t.Fatalf("grant connect on database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `REVOKE ALL ON DATABASE `+quotedDB+` FROM `+appRole)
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

	// Positive runtime operations as appRole: insert/update nodes and members,
	// insert node_ancestors, and delete principals (verifying FK ON DELETE SET NULL
	// on members succeeds without DELETE privilege on members).
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	rootID := "01dbroot" + suffix
	principalID := "01dbprin" + suffix
	userID := "01dbuser" + suffix
	memberID := "01dbmemb" + suffix
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = admin.Exec(bg, `DELETE FROM identity.members WHERE id = $1`, memberID)
		_, _ = admin.Exec(bg, `DELETE FROM identity.principals WHERE id = $1`, principalID)
		_, _ = admin.Exec(bg, `DELETE FROM identity.node_ancestors WHERE node_id = $1`, rootID)
		_, _ = admin.Exec(bg, `DELETE FROM identity.nodes WHERE id = $1`, rootID)
	})
	if _, err := appPool.Exec(ctx, `
		INSERT INTO nodes (id, kind, parent_id, root_id, slug, display_name, status)
		VALUES ($1, 'organization', NULL, $1, $2, 'AppRole Org', 'active')
	`, rootID, "approle-"+suffix); err != nil {
		t.Fatalf("appRole insert node: %v", err)
	}
	if _, err := appPool.Exec(ctx, `UPDATE nodes SET display_name = 'AppRole Org Updated' WHERE id = $1`, rootID); err != nil {
		t.Fatalf("appRole update node: %v", err)
	}
	if _, err := appPool.Exec(ctx, `INSERT INTO node_ancestors (node_id, ancestor_id, depth) VALUES ($1, $1, 0)`, rootID); err != nil {
		t.Fatalf("appRole insert node_ancestors: %v", err)
	}
	if _, err := appPool.Exec(ctx, `INSERT INTO principals (id, kind, user_id, name) VALUES ($1, 'user', $2, 'Alice')`, principalID, userID); err != nil {
		t.Fatalf("appRole insert principal: %v", err)
	}
	if _, err := appPool.Exec(ctx, `INSERT INTO members (id, principal_id, member_type, root_id) VALUES ($1, $2, 'user', $3)`, memberID, principalID, rootID); err != nil {
		t.Fatalf("appRole insert member: %v", err)
	}
	if _, err := appPool.Exec(ctx, `UPDATE members SET removed_at = now(), removed_name = NULL WHERE id = $1`, memberID); err != nil {
		t.Fatalf("appRole update member: %v", err)
	}
	if _, err := appPool.Exec(ctx, `DELETE FROM principals WHERE id = $1`, principalID); err != nil {
		t.Fatalf("appRole delete principal with ON DELETE SET NULL on members: %v", err)
	}

	// Adversarial tamper attempts that identity_app must NEVER be allowed to execute.
	if _, err := appPool.Exec(ctx, `INSERT INTO events (type, user_id) VALUES ('user.created', '01j90000000000000000000001')`); err != nil {
		t.Fatalf("appRole should be able to append events: %v", err)
	}
	for name, stmt := range map[string]string{
		"update events":            `UPDATE events SET type = 'user.deleted'`,
		"delete events":            `DELETE FROM events`,
		"truncate events":          `TRUNCATE events`,
		"delete nodes":             `DELETE FROM nodes WHERE id = '` + rootID + `'`,
		"truncate nodes":           `TRUNCATE nodes`,
		"update node_ancestors":    `UPDATE node_ancestors SET depth = 99 WHERE node_id = '` + rootID + `'`,
		"delete node_ancestors":    `DELETE FROM node_ancestors WHERE node_id = '` + rootID + `'`,
		"truncate node_ancestors":  `TRUNCATE node_ancestors`,
		"delete members":           `DELETE FROM members WHERE id = '` + memberID + `'`,
		"truncate members":         `TRUNCATE members`,
		"update timeline_id":       `UPDATE log_state SET timeline_id = 'forged'`,
		"delete log_state":         `DELETE FROM log_state`,
		"insert log_state":         `INSERT INTO log_state (id) VALUES (false)`,
		"insert schema_migrations": `INSERT INTO schema_migrations (version) VALUES ('999_forged')`,
		"create table in schema":   `CREATE TABLE identity.forged_tbl (id int)`,
	} {
		if _, err := appPool.Exec(ctx, stmt); err == nil {
			t.Errorf("adversarial %q succeeded as %s; expected permission denied", name, appRole)
		}
	}

	// CheckAppRole must reject over-privileged grants on protected tables and
	// re-running Migrate must restore least privilege cleanly.
	for name, grantSQL := range map[string]string{
		"delete nodes":          `GRANT DELETE ON identity.nodes TO ` + appRole,
		"delete node_ancestors": `GRANT DELETE ON identity.node_ancestors TO ` + appRole,
		"update node_ancestors": `GRANT UPDATE ON identity.node_ancestors TO ` + appRole,
		"delete members":        `GRANT DELETE ON identity.members TO ` + appRole,
	} {
		if _, err := admin.Exec(ctx, grantSQL); err != nil {
			t.Fatalf("grant %s: %v", name, err)
		}
		if err := db.CheckAppRole(ctx, appPool); !errors.Is(err, db.ErrBadAppRole) {
			t.Errorf("CheckAppRole with %s: want ErrBadAppRole, got %v", name, err)
		}
		if err := db.Migrate(ctx, admin, appRole); err != nil {
			t.Fatalf("restore grants after %s: %v", name, err)
		}
		if err := db.CheckAppRole(ctx, appPool); err != nil {
			t.Fatalf("CheckAppRole after restoring %s: %v", name, err)
		}
	}

	// Prune columns on log_state ARE writable by appRole.
	if _, err := appPool.Exec(ctx, `UPDATE log_state SET pruned_xid = '0'::xid8, pruned_seq = 0 WHERE id = true`); err != nil {
		t.Fatalf("appRole should be allowed to update log_state prune watermarks: %v", err)
	}
}

func TestSchemaCheckConstraintsAndIndexes(t *testing.T) {
	const schema = "identity_test_db_constraints"
	pool := testdb.FreshPool(t, schema)
	ctx := context.Background()

	assertCheckViolation := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		_, err := pool.Exec(ctx, sql, args...)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("want SQLSTATE 23514 check_violation for %q, got %v", sql, err)
		}
	}

	// Seed a valid root and child node.
	if _, err := pool.Exec(ctx, `
		INSERT INTO nodes (id, kind, parent_id, root_id, slug, display_name, status)
		VALUES ('01root', 'organization', NULL, '01root', 'root-org', 'Root Org', 'active'),
		       ('01child', 'project', '01root', '01root', 'child-proj', 'Child Proj', 'active')
	`); err != nil {
		t.Fatalf("seed valid nodes: %v", err)
	}

	// 1. nodes_root_parent_chk: (parent_id IS NULL) = (id = root_id)
	assertCheckViolation(t, `
		INSERT INTO nodes (id, kind, parent_id, root_id, slug, display_name, status)
		VALUES ('01badroot', 'organization', NULL, '01root', 'bad-root', 'Bad Root', 'active')
	`)
	assertCheckViolation(t, `
		INSERT INTO nodes (id, kind, parent_id, root_id, slug, display_name, status)
		VALUES ('01badchild', 'project', '01root', '01badchild', 'bad-child', 'Bad Child', 'active')
	`)

	// 2. nodes_deleted_metadata_chk: deleted nodes must carry deleted_at, purge_after, deletion_id
	assertCheckViolation(t, `UPDATE nodes SET status = 'deleted' WHERE id = '01child'`)
	assertCheckViolation(t, `UPDATE nodes SET status = 'deleted', deleted_at = now(), purge_after = now() WHERE id = '01child'`)
	if _, err := pool.Exec(ctx, `
		UPDATE nodes SET status = 'deleted', deleted_at = now(), purge_after = now() + interval '7 days', deletion_id = '01del1'
		WHERE id = '01child'
	`); err != nil {
		t.Fatalf("valid deleted node metadata should succeed: %v", err)
	}

	// 3. custom_roles_no_wildcard_perm_chk: wildcard '*' is forbidden in custom_roles.permissions
	assertCheckViolation(t, `
		INSERT INTO custom_roles (id, root_id, display_name, permissions)
		VALUES ('01crbad1', '01root', 'Wildcard', ARRAY['*'])
	`)
	assertCheckViolation(t, `
		INSERT INTO custom_roles (id, root_id, display_name, permissions)
		VALUES ('01crbad2', '01root', 'Mixed Wildcard', ARRAY['project:read', '*'])
	`)
	if _, err := pool.Exec(ctx, `
		INSERT INTO custom_roles (id, root_id, display_name, permissions)
		VALUES ('01crgood', '01root', 'Reader', ARRAY['project:read']),
		       ('01crempty', '01root', 'Empty', '{}')
	`); err != nil {
		t.Fatalf("valid custom roles should succeed: %v", err)
	}
	assertCheckViolation(t, `UPDATE custom_roles SET permissions = ARRAY['*'] WHERE id = '01crgood'`)

	// 4. Verify expected hot indexes and key definitions.
	wantIndexes := map[string][]string{
		"nodes_slug_pattern_idx":      {"text_pattern_ops", "coalesce(parent_id"},
		"nodes_parent_idx":            {"(parent_id, kind, status, id)"},
		"nodes_kind_status_id_idx":    {"(kind, status, id)"},
		"node_ancestors_ancestor_idx": {"(ancestor_id, node_id)"},
		"members_root_idx":            {"(root_id, id)", "removed_at IS NULL"},
		"groups_root_idx":             {"(root_id, id)"},
		"custom_roles_root_idx":       {"(root_id, id)"},
		"invites_root_idx":            {"(root_id, id)"},
	}
	for idxName, wantSubs := range wantIndexes {
		var indexDef string
		if err := pool.QueryRow(ctx, `
			SELECT indexdef FROM pg_indexes WHERE schemaname = $1 AND indexname = $2
		`, schema, idxName).Scan(&indexDef); err != nil {
			t.Fatalf("missing expected index %s: %v", idxName, err)
		}
		for _, sub := range wantSubs {
			if !strings.Contains(strings.ToLower(indexDef), strings.ToLower(sub)) {
				t.Errorf("index %s definition %q does not contain %q", idxName, indexDef, sub)
			}
		}
	}
}
