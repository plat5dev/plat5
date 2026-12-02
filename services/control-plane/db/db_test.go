package db_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"

	"github.com/plat5dev/plat5/control-plane/db"
)

func replaceUserPass(t *testing.T, dsn, user, pass string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse TEST_DATABASE_URL: %v", err)
	}
	u.User = url.UserPassword(user, pass)
	return u.String()
}

func TestMigrateAndLeastPrivilegeAppRole(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	adminPool, err := db.ConnectSchema(ctx, dsn, "public")
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	defer adminPool.Close()

	// Ensure roles and fresh control_plane schema owned by control_plane_owner.
	for _, stmt := range []string{
		`DROP SCHEMA IF EXISTS control_plane CASCADE`,
		`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'control_plane_owner') THEN CREATE ROLE control_plane_owner LOGIN PASSWORD 'owner_pw'; END IF; END $$`,
		`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'control_plane_app') THEN CREATE ROLE control_plane_app LOGIN PASSWORD 'app_pw'; END IF; END $$`,
		`CREATE SCHEMA control_plane AUTHORIZATION control_plane_owner`,
	} {
		if _, err := adminPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("setup %s: %v", stmt, err)
		}
	}

	ownerPool, err := db.Connect(ctx, replaceUserPass(t, dsn, "control_plane_owner", "owner_pw"))
	if err != nil {
		t.Fatalf("connect owner: %v", err)
	}
	defer ownerPool.Close()

	if err := db.Migrate(ctx, ownerPool, "control_plane_app"); err != nil {
		t.Fatalf("migrate as owner: %v", err)
	}

	// Owner role must be rejected by CheckAppRole.
	if err := db.CheckAppRole(ctx, ownerPool); !errors.Is(err, db.ErrNotAppRole) {
		t.Fatalf("owner must fail CheckAppRole, got %v", err)
	}

	// Superuser must be rejected by CheckAppRole.
	superPool, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect superuser: %v", err)
	}
	defer superPool.Close()
	if err := db.CheckAppRole(ctx, superPool); !errors.Is(err, db.ErrNotAppRole) {
		t.Fatalf("superuser must fail CheckAppRole, got %v", err)
	}

	// Least-privilege app role must pass CheckAppRole and cannot delete/update revisions.
	appPool, err := db.Connect(ctx, replaceUserPass(t, dsn, "control_plane_app", "app_pw"))
	if err != nil {
		t.Fatalf("connect app role: %v", err)
	}
	defer appPool.Close()
	if err := db.CheckAppRole(ctx, appPool); err != nil {
		t.Fatalf("app role must pass CheckAppRole, got %v", err)
	}
	if _, err := appPool.Exec(ctx, `DELETE FROM control_plane.config_revisions`); err == nil {
		t.Fatal("app role must not be able to DELETE config_revisions")
	}
}
