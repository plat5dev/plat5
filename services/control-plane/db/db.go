package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/internal/svc/dbmigrate"
)

const (
	Schema           = "control_plane"
	DefaultAppRole   = "control_plane_app"
	migrateLockSpace = int32(0x706c6370) // "plcp"

	defaultStatementTimeout = 15 * time.Second
	defaultIdleInTxTimeout  = 5 * time.Second
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// ErrNotAppRole means serve is connected with an overly privileged or under-privileged role.
var ErrNotAppRole = errors.New("not a least-privilege control_plane app role")

// LatestVersion returns the newest embedded migration version name.
func LatestVersion() string {
	return dbmigrate.LatestVersion(migrationFS, "migrations")
}

// Connect opens a connection pool configured with `search_path` set to control_plane.
func Connect(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	return ConnectSchema(ctx, databaseURL, Schema)
}

// ConnectForMigration opens a connection pool for schema migrations with no
// statement_timeout or idle_in_transaction_session_timeout.
func ConnectForMigration(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	return dbmigrate.ConnectForMigration(ctx, databaseURL, "control-plane-migrate", Schema)
}

// ConnectSchema opens a connection pool pinned to schema with DB timeouts and
// preserving URL-configured pool_max_conns / pool_min_conns.
func ConnectSchema(ctx context.Context, databaseURL, schema string) (*pgxpool.Pool, error) {
	if databaseURL == "" {
		return nil, errors.New("DATABASE_URL is required")
	}
	afterConnect, err := dbmigrate.AfterConnectSetup(schema, defaultStatementTimeout, defaultIdleInTxTimeout)
	if err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	dbmigrate.ApplyPoolConfig(cfg, databaseURL, 5, 1)
	cfg.AfterConnect = afterConnect

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return pool, nil
}

// Migrate runs migrations as the schema owner and grants appRole exact runtime privileges.
func Migrate(ctx context.Context, pool *pgxpool.Pool, appRole string) error {
	return MigrateWithOptions(ctx, pool, appRole, false, nil)
}

// MigrateWithOptions runs migrations with explicit strictness and logger.
func MigrateWithOptions(ctx context.Context, pool *pgxpool.Pool, appRole string, strict bool, logger *slog.Logger) error {
	if appRole == "" {
		appRole = DefaultAppRole
	}
	if err := dbmigrate.ValidateTargetRole(ctx, pool, "APP_ROLE", appRole); err != nil {
		return err
	}
	_, err := dbmigrate.Migrate(ctx, pool, dbmigrate.Options{
		Schema:       Schema,
		MigrationsFS: migrationFS,
		LockSpace:    migrateLockSpace,
		RoleName:     appRole,
		GrantFn:      grantAppRole,
		Strict:       strict,
		Logger:       logger,
	})
	return err
}

// MigrateSchema applies migrations to schema without role grants (for isolated tests).
func MigrateSchema(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	_, err := dbmigrate.Migrate(ctx, pool, dbmigrate.Options{
		Schema:       schema,
		MigrationsFS: migrationFS,
		LockSpace:    migrateLockSpace,
	})
	return err
}

func grantAppRole(ctx context.Context, conn *pgxpool.Conn, quotedSchema, appRole string) error {
	role := pgx.Identifier{appRole}.Sanitize()
	grants := []string{
		"REVOKE ALL ON SCHEMA " + quotedSchema + " FROM " + role,
		"REVOKE ALL ON ALL TABLES IN SCHEMA " + quotedSchema + " FROM " + role,
		"REVOKE ALL ON ALL SEQUENCES IN SCHEMA " + quotedSchema + " FROM " + role,
		"GRANT USAGE ON SCHEMA " + quotedSchema + " TO " + role,
		"GRANT SELECT ON " + quotedSchema + ".schema_migrations TO " + role,
		"GRANT SELECT, UPDATE ON " + quotedSchema + ".config_head TO " + role,
		"GRANT SELECT, INSERT ON " + quotedSchema + ".config_revisions TO " + role,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON " + quotedSchema + ".reader_replicas TO " + role,
	}
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, stmt := range grants {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("%s: %w", stmt, err)
			}
		}
		return nil
	})
}

// CheckAppRole refuses to boot `serve` if the DB role is a superuser, owns
// schema control_plane, holds DDL privileges, can mutate/delete revision history
// or schema_migrations, or lacks required runtime grants.
func CheckAppRole(ctx context.Context, pool *pgxpool.Pool) error {
	var table *string
	if err := pool.QueryRow(ctx, `SELECT to_regclass('control_plane.config_revisions')::text`).Scan(&table); err != nil {
		return err
	}
	if table == nil {
		return errors.New("control_plane.config_revisions does not exist; run control-plane migrate first")
	}
	var applied bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM control_plane.schema_migrations WHERE version = $1)`,
		LatestVersion(),
	).Scan(&applied); err != nil {
		return fmt.Errorf("%w: cannot read control_plane.schema_migrations; run control-plane migrate first: %v", ErrNotAppRole, err)
	}
	if !applied {
		return fmt.Errorf("migration %s is not applied; run control-plane migrate first", LatestVersion())
	}

	var me string
	var super, owns, canCreateSchema bool
	var canMutateRev, canMutateMigrations, canDelHead bool
	var canRevRW, canHeadRW, canRepRW bool
	if err := pool.QueryRow(ctx, `
		SELECT current_user,
			r.rolsuper,
			pg_has_role(current_user, n.nspowner, 'MEMBER'),
			has_schema_privilege('control_plane', 'CREATE'),
			(has_table_privilege('control_plane.config_revisions', 'UPDATE')
				OR has_table_privilege('control_plane.config_revisions', 'DELETE')
				OR has_table_privilege('control_plane.config_revisions', 'TRUNCATE')),
			(has_table_privilege('control_plane.schema_migrations', 'INSERT')
				OR has_table_privilege('control_plane.schema_migrations', 'UPDATE')
				OR has_table_privilege('control_plane.schema_migrations', 'DELETE')
				OR has_table_privilege('control_plane.schema_migrations', 'TRUNCATE')),
			(has_table_privilege('control_plane.config_head', 'INSERT')
				OR has_table_privilege('control_plane.config_head', 'DELETE')
				OR has_table_privilege('control_plane.config_head', 'TRUNCATE')),
			(has_table_privilege('control_plane.config_revisions', 'SELECT')
				AND has_table_privilege('control_plane.config_revisions', 'INSERT')),
			(has_table_privilege('control_plane.config_head', 'SELECT')
				AND has_table_privilege('control_plane.config_head', 'UPDATE')),
			(has_table_privilege('control_plane.reader_replicas', 'SELECT')
				AND has_table_privilege('control_plane.reader_replicas', 'INSERT')
				AND has_table_privilege('control_plane.reader_replicas', 'UPDATE')
				AND has_table_privilege('control_plane.reader_replicas', 'DELETE'))
		FROM pg_namespace n
		JOIN pg_roles r ON r.rolname = current_user
		WHERE n.nspname = 'control_plane'
	`).Scan(&me, &super, &owns, &canCreateSchema, &canMutateRev, &canMutateMigrations, &canDelHead,
		&canRevRW, &canHeadRW, &canRepRW); err != nil {
		return err
	}
	if super || owns || canCreateSchema || canMutateRev || canMutateMigrations || canDelHead {
		return fmt.Errorf("%w: role %q holds owner, DDL, superuser, or forbidden mutation privileges; run serve as the least-privilege app role", ErrNotAppRole, me)
	}
	if !canRevRW || !canHeadRW || !canRepRW {
		return fmt.Errorf("%w: role %q lacks runtime grants; run control-plane migrate with APP_ROLE=%s", ErrNotAppRole, me, me)
	}
	return nil
}
