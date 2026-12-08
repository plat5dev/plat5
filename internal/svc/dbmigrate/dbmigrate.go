// Package dbmigrate provides Postgres 17 schema migration, expand/contract
// rollback safety (B-1), -- no-transaction DDL support, pool configuration,
// and TEST_DATABASE_URL discovery (D-5) shared by plat5 Go services.
package dbmigrate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	SchemaNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	RoleNameRe   = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
)

// Options configures a schema migration run.
type Options struct {
	Schema        string
	MigrationsFS  fs.FS
	MigrationsDir string // defaults to "migrations"
	LockSpace     int32
	RoleName      string
	GrantFn       func(ctx context.Context, conn *pgxpool.Conn, quotedSchema, role string) error
	Strict        bool
	Logger        *slog.Logger
}

// Result reports the outcome of a Migrate run.
type Result struct {
	Applied       []string
	DatabaseAhead bool
	AheadVersions []string
}

// MigrationFiles lists sorted *.sql filenames inside dir of fsys.
func MigrationFiles(fsys fs.FS, dir string) ([]string, error) {
	if dir == "" {
		dir = "migrations"
	}
	entries, err := fs.ReadDir(fsys, dir)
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

// LatestVersion returns the newest embedded migration version name (without .sql).
func LatestVersion(fsys fs.FS, dir string) string {
	files, err := MigrationFiles(fsys, dir)
	if err != nil || len(files) == 0 {
		return ""
	}
	return strings.TrimSuffix(files[len(files)-1], ".sql")
}

// TestDatabaseURL checks primaryEnv first, then falls back to TEST_DATABASE_URL (D-5).
func TestDatabaseURL(primaryEnv string) string {
	if primaryEnv != "" {
		if v := strings.TrimSpace(os.Getenv(primaryEnv)); v != "" {
			return v
		}
	}
	return strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
}

// ApplyPoolConfig configures pgxpool defaults while preserving explicit
// pool_max_conns / pool_min_conns query parameters from rawURL.
func ApplyPoolConfig(cfg *pgxpool.Config, rawURL string, defaultMax, defaultMin int32) {
	hasMax, hasMin := false, false
	if u, err := url.Parse(rawURL); err == nil {
		q := u.Query()
		if v := q.Get("pool_max_conns"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				hasMax = true
			}
		}
		if v := q.Get("pool_min_conns"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				hasMin = true
			}
		}
	}
	if !hasMax && defaultMax > 0 {
		cfg.MaxConns = defaultMax
	}
	if !hasMin && defaultMin >= 0 {
		cfg.MinConns = defaultMin
	}
	if cfg.MaxConnLifetime == 0 {
		cfg.MaxConnLifetime = time.Hour
	}
}

// AfterConnectSetup returns a pgxpool.AfterConnect hook pinning search_path and
// enforcing statement_timeout and idle_in_transaction_session_timeout.
func AfterConnectSetup(schema string, statementTimeout, idleInTxTimeout time.Duration) (func(context.Context, *pgx.Conn) error, error) {
	if !SchemaNameRe.MatchString(schema) {
		return nil, fmt.Errorf("invalid schema name %q", schema)
	}
	quoted := pgx.Identifier{schema}.Sanitize()
	stmtMS := int64(statementTimeout / time.Millisecond)
	idleMS := int64(idleInTxTimeout / time.Millisecond)
	return func(ctx context.Context, conn *pgx.Conn) error {
		if _, err := conn.Exec(ctx, "SET search_path TO "+quoted); err != nil {
			return err
		}
		if stmtMS > 0 {
			if _, err := conn.Exec(ctx, fmt.Sprintf("SET statement_timeout = '%dms'", stmtMS)); err != nil {
				return err
			}
		}
		if idleMS > 0 {
			if _, err := conn.Exec(ctx, fmt.Sprintf("SET idle_in_transaction_session_timeout = '%dms'", idleMS)); err != nil {
				return err
			}
		}
		return nil
	}, nil
}

// buildMigrationPoolConfig builds the pgxpool.Config used by ConnectForMigration.
// It pins search_path when schema is non-empty, sets application_name when
// appName is non-empty (preserving any URL-specified application_name), and
// explicitly disables statement_timeout and idle_in_transaction_session_timeout
// so long-running DDL (CREATE INDEX CONCURRENTLY, DETACH PARTITION CONCURRENTLY)
// is never killed by runtime query timeouts.
func buildMigrationPoolConfig(databaseURL, appName, schema string) (*pgxpool.Config, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, errors.New("DATABASE_URL is required")
	}
	var quotedSchema string
	if schema != "" {
		if !SchemaNameRe.MatchString(schema) {
			return nil, fmt.Errorf("invalid schema name %q", schema)
		}
		quotedSchema = pgx.Identifier{schema}.Sanitize()
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	ApplyPoolConfig(cfg, databaseURL, 4, 0)
	if appName != "" {
		if cfg.ConnConfig.RuntimeParams == nil {
			cfg.ConnConfig.RuntimeParams = map[string]string{}
		}
		if _, exists := cfg.ConnConfig.RuntimeParams["application_name"]; !exists {
			cfg.ConnConfig.RuntimeParams["application_name"] = appName
		}
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if quotedSchema != "" {
			if _, err := conn.Exec(ctx, "SET search_path TO "+quotedSchema); err != nil {
				return err
			}
		}
		if _, err := conn.Exec(ctx, "SET statement_timeout = 0"); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, "SET idle_in_transaction_session_timeout = 0"); err != nil {
			return err
		}
		return nil
	}
	return cfg, nil
}

// ConnectForMigration opens a Postgres pool suitable for schema migrations and
// maintenance jobs (such as audit prune), with NO statement_timeout and NO
// idle_in_transaction_session_timeout.
func ConnectForMigration(ctx context.Context, databaseURL, appName, schema string) (*pgxpool.Pool, error) {
	cfg, err := buildMigrationPoolConfig(databaseURL, appName, schema)
	if err != nil {
		return nil, err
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

// ValidateTargetRole checks role syntax, ensures it exists, and refuses running
// migrate as the same runtime role it is about to grant.
func ValidateTargetRole(ctx context.Context, pool *pgxpool.Pool, envName, role string) error {
	if !RoleNameRe.MatchString(role) {
		return fmt.Errorf("%s %q is not a plain lowercase role name", envName, role)
	}
	var me string
	var exists bool
	if err := pool.QueryRow(ctx,
		`SELECT current_user, EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`,
		role,
	).Scan(&me, &exists); err != nil {
		return err
	}
	if me == role {
		return fmt.Errorf("%s must not be the role migrate runs as", envName)
	}
	if !exists {
		return fmt.Errorf("role %q does not exist; the deployment creates the runtime role", role)
	}
	return nil
}

// Migrate applies embedded SQL migrations under a per-schema session advisory lock.
//
// Expand/contract rollback safety (B-1): if the database has applied migrations
// that are strictly ahead of this binary's newest migration (e.g. during an N+1 -> N
// rollback), and Strict is false, Migrate logs a warning and returns nil WITHOUT
// invoking GrantFn (preserving N+1 table grants). Divergent histories (unknown
// versions below LatestVersion) or Strict=true still fail closed.
//
// Migrations whose first non-empty line is `-- no-transaction` execute outside
// BEGIN/COMMIT so statements like CREATE INDEX CONCURRENTLY succeed cleanly.
func Migrate(ctx context.Context, pool *pgxpool.Pool, opts Options) (*Result, error) {
	if !SchemaNameRe.MatchString(opts.Schema) {
		return nil, fmt.Errorf("invalid schema name %q", opts.Schema)
	}
	dir := opts.MigrationsDir
	if dir == "" {
		dir = "migrations"
	}
	quoted := pgx.Identifier{opts.Schema}.Sanitize()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1, hashtext($2))`, opts.LockSpace, opts.Schema); err != nil {
		return nil, fmt.Errorf("lock migrations for schema %s: %w", opts.Schema, err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, hashtext($2))`, opts.LockSpace, opts.Schema); err != nil {
			_ = conn.Conn().Close(unlockCtx)
		}
	}()

	var schemaExists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)`, opts.Schema).Scan(&schemaExists); err != nil {
		return nil, fmt.Errorf("check schema %s: %w", opts.Schema, err)
	}
	if !schemaExists {
		if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
			return nil, fmt.Errorf("create schema %s: %w", opts.Schema, err)
		}
	}

	migrationsTable := quoted + ".schema_migrations"
	if _, err := conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS `+migrationsTable+` (
			version TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)
	`); err != nil {
		return nil, fmt.Errorf("create schema_migrations: %w", err)
	}

	files, err := MigrationFiles(opts.MigrationsFS, dir)
	if err != nil {
		return nil, err
	}
	appliedRows, err := readAppliedVersions(ctx, conn, migrationsTable)
	if err != nil {
		return nil, err
	}
	ahead, err := checkVersionHistory(appliedRows, files, opts.Strict)
	if err != nil {
		return nil, err
	}
	res := &Result{}
	if len(ahead) > 0 {
		res.DatabaseAhead = true
		res.AheadVersions = ahead
		if opts.Logger != nil {
			opts.Logger.Warn("database schema is ahead of this binary; skipping migrations and role re-grants for rollback compatibility",
				"schema", opts.Schema,
				"binary_latest", latestFromFiles(files),
				"ahead_versions", ahead,
			)
		}
		return res, nil
	}

	appliedSet := make(map[string]bool, len(appliedRows))
	for _, v := range appliedRows {
		appliedSet[v] = true
	}

	for _, name := range files {
		version := strings.TrimSuffix(name, ".sql")
		if appliedSet[version] {
			continue
		}
		bodyBytes, err := fs.ReadFile(opts.MigrationsFS, path.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", name, err)
		}
		body := string(bodyBytes)
		if isNoTransaction(body) {
			if err := applyNonTransactional(ctx, conn, quoted, migrationsTable, version, body); err != nil {
				return nil, err
			}
		} else {
			if err := applyTransactional(ctx, conn, quoted, migrationsTable, version, body); err != nil {
				return nil, err
			}
		}
		res.Applied = append(res.Applied, version)
	}

	if opts.RoleName != "" && opts.GrantFn != nil {
		if err := opts.GrantFn(ctx, conn, quoted, opts.RoleName); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func readAppliedVersions(ctx context.Context, conn *pgxpool.Conn, table string) ([]string, error) {
	rows, err := conn.Query(ctx, `SELECT version FROM `+table+` ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	applied, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	return applied, nil
}

func latestFromFiles(files []string) string {
	if len(files) == 0 {
		return ""
	}
	return strings.TrimSuffix(files[len(files)-1], ".sql")
}

// checkVersionHistory inspects applied versions against known embedded files.
// Returns strictly-ahead versions when DB is cleanly ahead (and !strict), or an
// error on divergent history / strict mode.
func checkVersionHistory(applied, files []string, strict bool) ([]string, error) {
	known := make(map[string]bool, len(files))
	for _, f := range files {
		known[strings.TrimSuffix(f, ".sql")] = true
	}
	latest := latestFromFiles(files)

	var ahead []string
	for _, v := range applied {
		if known[v] {
			continue
		}
		if strict {
			return nil, fmt.Errorf("schema has migration %q that this build doesn't know (strict mode enabled)", v)
		}
		if latest != "" && v <= latest {
			return nil, fmt.Errorf("schema has divergent migration %q older than binary latest %q; manual intervention required", v, latest)
		}
		ahead = append(ahead, v)
	}
	if len(ahead) > 0 {
		// Ensure every migration known to this binary is already applied before treating DB as cleanly ahead.
		appliedSet := make(map[string]bool, len(applied))
		for _, v := range applied {
			appliedSet[v] = true
		}
		for _, f := range files {
			v := strings.TrimSuffix(f, ".sql")
			if !appliedSet[v] {
				return nil, fmt.Errorf("schema is missing known migration %q while also carrying ahead migration %q; divergent history", v, ahead[0])
			}
		}
	}
	return ahead, nil
}

func isNoTransaction(sql string) bool {
	for _, line := range strings.Split(sql, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		return strings.EqualFold(trimmed, "-- no-transaction")
	}
	return false
}

func applyTransactional(ctx context.Context, conn *pgxpool.Conn, quotedSchema, migrationsTable, version, body string) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin migration %s: %w", version, err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL search_path TO "+quotedSchema); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("set migration search_path %s: %w", version, err)
	}
	if _, err := tx.Exec(ctx, body); err != nil {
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
	return nil
}

type searchPathConn interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

func applyNonTransactional(ctx context.Context, conn *pgxpool.Conn, quotedSchema, migrationsTable, version, body string) error {
	return applyNonTransactionalOn(ctx, conn, func(closeCtx context.Context) {
		_ = conn.Conn().Close(closeCtx)
	}, quotedSchema, migrationsTable, version, body)
}

func applyNonTransactionalOn(
	ctx context.Context,
	conn searchPathConn,
	closeConn func(context.Context),
	quotedSchema, migrationsTable, version, body string,
) error {
	var prevSearchPath string
	hasPrev := conn.QueryRow(ctx, `SELECT current_setting('search_path')`).Scan(&prevSearchPath) == nil
	if _, err := conn.Exec(ctx, "SET search_path TO "+quotedSchema); err != nil {
		return fmt.Errorf("set migration search_path %s: %w", version, err)
	}
	defer func() {
		resetCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var restoreErr error
		if hasPrev {
			_, restoreErr = conn.Exec(resetCtx, `SELECT set_config('search_path', $1, false)`, prevSearchPath)
		} else {
			_, restoreErr = conn.Exec(resetCtx, "SET search_path TO "+quotedSchema)
		}
		if restoreErr != nil && closeConn != nil {
			closeConn(resetCtx)
		}
	}()
	if _, err := conn.Exec(ctx, body); err != nil {
		return fmt.Errorf("apply non-transactional migration %s: %w", version, err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO `+migrationsTable+` (version) VALUES ($1)`, version); err != nil {
		return fmt.Errorf("record migration %s: %w", version, err)
	}
	return nil
}

// ErrInvalidEnv is returned when a migration flag/env configuration is invalid.
var ErrInvalidEnv = errors.New("invalid migration configuration")
