package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	Schema           = "control_plane"
	DefaultAppRole   = "control_plane_app"
	migrateLockSpace = int32(0x706c6370) // "plcp"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

var (
	schemaNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	roleNameRe   = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
)

// ErrNotAppRole means serve is connected with an overly privileged or under-privileged role.
var ErrNotAppRole = errors.New("not a least-privilege control_plane app role")

// LatestVersion returns the newest embedded migration version name.
func LatestVersion() string {
	files, err := migrationFiles()
	if err != nil || len(files) == 0 {
		return ""
	}
	return strings.TrimSuffix(files[len(files)-1], ".sql")
}

func migrationFiles() ([]string, error) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out, nil
}

// Connect opens a connection pool configured with `search_path` set to control_plane.
func Connect(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	return ConnectSchema(ctx, databaseURL, Schema)
}

// ConnectSchema opens a connection pool pinned to schema.
func ConnectSchema(ctx context.Context, databaseURL, schema string) (*pgxpool.Pool, error) {
	if !schemaNameRe.MatchString(schema) {
		return nil, fmt.Errorf("invalid schema name %q", schema)
	}
	if databaseURL == "" {
		return nil, errors.New("DATABASE_URL is required")
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	cfg.MaxConns = 15
	cfg.MinConns = 1
	cfg.MaxConnLifetime = time.Hour

	quoted := pgx.Identifier{schema}.Sanitize()
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET search_path TO "+quoted)
		return err
	}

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
	if appRole == "" {
		appRole = DefaultAppRole
	}
	if !roleNameRe.MatchString(appRole) {
		return fmt.Errorf("APP_ROLE %q is not a plain lowercase role name", appRole)
	}
	var me string
	var roleExists bool
	if err := pool.QueryRow(ctx,
		`SELECT current_user, EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`,
		appRole,
	).Scan(&me, &roleExists); err != nil {
		return err
	}
	if me == appRole {
		return errors.New("APP_ROLE must not be the role migrate runs as")
	}
	if !roleExists {
		return fmt.Errorf("role %q does not exist; the deployment creates the app role", appRole)
	}
	return migrateSchema(ctx, pool, Schema, appRole)
}

// MigrateSchema applies migrations to schema without role grants (for isolated tests).
func MigrateSchema(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	return migrateSchema(ctx, pool, schema, "")
}

func migrateSchema(ctx context.Context, pool *pgxpool.Pool, schema, appRole string) error {
	if !schemaNameRe.MatchString(schema) {
		return fmt.Errorf("invalid schema name %q", schema)
	}
	quoted := pgx.Identifier{schema}.Sanitize()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1, hashtext($2))`, migrateLockSpace, schema); err != nil {
		return fmt.Errorf("lock migrations for schema %s: %w", schema, err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, hashtext($2))`, migrateLockSpace, schema); err != nil {
			_ = conn.Conn().Close(unlockCtx)
		}
	}()

	var schemaExists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)`, schema).Scan(&schemaExists); err != nil {
		return fmt.Errorf("check schema %s: %w", schema, err)
	}
	if !schemaExists {
		if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
			return fmt.Errorf("create schema %s: %w", schema, err)
		}
	}

	migrationsTable := quoted + ".schema_migrations"
	if _, err := conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS `+migrationsTable+` (
			version TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)
	`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	files, err := migrationFiles()
	if err != nil {
		return err
	}
	if err := refuseUnknown(ctx, conn, migrationsTable, files); err != nil {
		return err
	}

	for _, name := range files {
		version := strings.TrimSuffix(name, ".sql")
		var exists bool
		if err := conn.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM `+migrationsTable+` WHERE version = $1)`, version,
		).Scan(&exists); err != nil {
			return fmt.Errorf("check migration %s: %w", version, err)
		}
		if exists {
			continue
		}
		body, err := migrationFS.ReadFile(path.Join("migrations", name))
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", version, err)
		}
		if _, err := tx.Exec(ctx, "SET LOCAL search_path TO "+quoted); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("set search_path %s: %w", version, err)
		}
		if _, err := tx.Exec(ctx, string(body)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("apply migration %s: %w", version, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO `+migrationsTable+` (version) VALUES ($1)`, version); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("record migration %s: %w", version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %s: %w", version, err)
		}
	}

	if appRole != "" {
		if err := grantAppRole(ctx, conn, quoted, appRole); err != nil {
			return err
		}
	}
	return nil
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
// schema control_plane, holds DDL privileges, can mutate/delete revision history,
// or lacks required runtime grants.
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
	var canUpdRev, canDelRev, canTruncRev bool
	var canInsRev, canSelRev, canUpdHead, canUpdRep bool
	if err := pool.QueryRow(ctx, `
		SELECT current_user,
			r.rolsuper,
			pg_has_role(current_user, n.nspowner, 'MEMBER'),
			has_schema_privilege('control_plane', 'CREATE'),
			has_table_privilege('control_plane.config_revisions', 'UPDATE'),
			has_table_privilege('control_plane.config_revisions', 'DELETE'),
			has_table_privilege('control_plane.config_revisions', 'TRUNCATE'),
			has_table_privilege('control_plane.config_revisions', 'INSERT'),
			has_table_privilege('control_plane.config_revisions', 'SELECT'),
			has_table_privilege('control_plane.config_head', 'UPDATE'),
			has_table_privilege('control_plane.reader_replicas', 'UPDATE')
		FROM pg_namespace n
		JOIN pg_roles r ON r.rolname = current_user
		WHERE n.nspname = 'control_plane'
	`).Scan(&me, &super, &owns, &canCreateSchema, &canUpdRev, &canDelRev, &canTruncRev,
		&canInsRev, &canSelRev, &canUpdHead, &canUpdRep); err != nil {
		return err
	}
	if super || owns || canCreateSchema || canUpdRev || canDelRev || canTruncRev {
		return fmt.Errorf("%w: role %q holds owner, DDL, superuser, or revision-mutation privileges; run serve as the least-privilege app role", ErrNotAppRole, me)
	}
	if !canInsRev || !canSelRev || !canUpdHead || !canUpdRep {
		return fmt.Errorf("%w: role %q lacks runtime grants; run control-plane migrate with APP_ROLE=%s", ErrNotAppRole, me, me)
	}
	return nil
}

func refuseUnknown(ctx context.Context, conn *pgxpool.Conn, table string, files []string) error {
	known := make(map[string]bool, len(files))
	for _, name := range files {
		known[strings.TrimSuffix(name, ".sql")] = true
	}
	rows, err := conn.Query(ctx, `SELECT version FROM `+table+` ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	applied, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	for _, v := range applied {
		if !known[v] {
			return fmt.Errorf("schema has migration %q that this build doesn't know; drop the schema or use a fresh database", v)
		}
	}
	return nil
}
