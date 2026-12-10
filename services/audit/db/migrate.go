package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/internal/svc/dbmigrate"
)

// migrateLockSpace keys the per-schema session advisory lock that serializes
// concurrent migrations across replicas.
const migrateLockSpace int32 = 0x706c6d67 // "plmg"

//go:embed migrations/*.sql
var migrationFS embed.FS

// ErrNotWriter means serve's role could change or delete history, or cannot write.
var ErrNotWriter = errors.New("not the writer role")

// LatestVersion is the newest migration this binary carries.
func LatestVersion() string {
	return dbmigrate.LatestVersion(migrationFS, "migrations")
}

// Migrate applies migrations as the schema owner, then grants writerRole
// exactly the writer's rights (docs/internals/audit-storage.md#roles).
func Migrate(ctx context.Context, pool *pgxpool.Pool, writerRole string) error {
	return MigrateWithOptions(ctx, pool, writerRole, false, nil)
}

// MigrateWithOptions runs migrations with explicit strictness and logger.
func MigrateWithOptions(ctx context.Context, pool *pgxpool.Pool, writerRole string, strict bool, logger *slog.Logger) error {
	if err := dbmigrate.ValidateTargetRole(ctx, pool, "WRITER_ROLE", writerRole); err != nil {
		return err
	}
	_, err := dbmigrate.Migrate(ctx, pool, dbmigrate.Options{
		Schema:       Schema,
		MigrationsFS: migrationFS,
		LockSpace:    migrateLockSpace,
		RoleName:     writerRole,
		GrantFn:      grantWriter,
		Strict:       strict,
		Logger:       logger,
	})
	return err
}

// MigrateSchema applies migrations to schema without configuring writer role
// grants; used by schema-isolated tests.
func MigrateSchema(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	_, err := dbmigrate.Migrate(ctx, pool, dbmigrate.Options{
		Schema:       schema,
		MigrationsFS: migrationFS,
		LockSpace:    migrateLockSpace,
	})
	return err
}

// MigrateSchemaWithOptions runs MigrateSchema with explicit strictness (for tests).
func MigrateSchemaWithOptions(ctx context.Context, pool *pgxpool.Pool, schema string, strict bool) (*dbmigrate.Result, error) {
	return dbmigrate.Migrate(ctx, pool, dbmigrate.Options{
		Schema:       schema,
		MigrationsFS: migrationFS,
		LockSpace:    migrateLockSpace,
		Strict:       strict,
	})
}

func grantWriter(ctx context.Context, conn *pgxpool.Conn, quotedSchema, writerRole string) error {
	writer := pgx.Identifier{writerRole}.Sanitize()
	// Note: finalized_xid and finalized_seq are NEVER granted for UPDATE and
	// audit_export_index / export_seq are populated exclusively by the owner's
	// SECURITY DEFINER triggers (P4-1).
	grants := []string{
		"REVOKE ALL ON SCHEMA " + quotedSchema + " FROM " + writer,
		"REVOKE ALL ON ALL TABLES IN SCHEMA " + quotedSchema + " FROM " + writer,
		"REVOKE ALL ON ALL SEQUENCES IN SCHEMA " + quotedSchema + " FROM " + writer,
		"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA " + quotedSchema + " FROM " + writer,
		"GRANT USAGE ON SCHEMA " + quotedSchema + " TO " + writer,
		"GRANT SELECT ON " + quotedSchema + ".schema_migrations TO " + writer,
		"GRANT SELECT ON " + quotedSchema + ".audit_export_state TO " + writer,
		"GRANT SELECT ON " + quotedSchema + ".audit_export_index TO " + writer,
		"GRANT SELECT, INSERT ON " + quotedSchema + ".audit_events TO " + writer,
		"GRANT UPDATE (outcome, status, details, created_id, resource, named_node_ids, named_member_id) ON " + quotedSchema + ".audit_events TO " + writer,
		"GRANT SELECT, INSERT ON " + quotedSchema + ".audit_log_keys TO " + writer,
		"GRANT EXECUTE ON FUNCTION " + quotedSchema + ".ensure_partitions(timestamptz) TO " + writer,
	}
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, g := range grants {
			if _, err := tx.Exec(ctx, g); err != nil {
				return fmt.Errorf("%s: %w", g, err)
			}
		}
		return nil
	})
}

// CheckWriter refuses a role that is a superuser, owns schema audit, holds DDL
// privileges, can delete/truncate history, can mutate finalized_seq/finalized_xid
// or immutable columns, can write audit_export_index/audit_export_state directly,
// or lacks required writer grants.
func CheckWriter(ctx context.Context, pool *pgxpool.Pool) error {
	var table *string
	if err := pool.QueryRow(ctx, `SELECT to_regclass('audit.audit_events')::text`).Scan(&table); err != nil {
		return err
	}
	if table == nil {
		return errors.New("audit.audit_events does not exist; run audit migrate first")
	}
	var applied bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM audit.schema_migrations WHERE version = $1)`,
		LatestVersion(),
	).Scan(&applied); err != nil {
		return fmt.Errorf("%w: cannot read audit.schema_migrations; run audit migrate with WRITER_ROLE set to this role: %v", ErrNotWriter, err)
	}
	if !applied {
		return fmt.Errorf("migration %s is not applied; run audit migrate first", LatestVersion())
	}

	var me string
	var isSuper, owns, canCreateSchema bool
	var canTamperEvents, canTamperKeys, canTamperIndex, canTamperState bool
	var canWriteEvents, canWriteKeys, canReadExport, canPartition bool
	if err := pool.QueryRow(ctx, `
		SELECT current_user,
			r.rolsuper,
			pg_has_role(current_user, n.nspowner, 'MEMBER'),
			has_schema_privilege('audit', 'CREATE'),
			(has_table_privilege('audit.audit_events', 'DELETE')
				OR has_table_privilege('audit.audit_events', 'TRUNCATE')
				OR has_column_privilege('audit.audit_events', 'finalized_seq', 'UPDATE')
				OR has_column_privilege('audit.audit_events', 'finalized_xid', 'UPDATE')
				OR has_column_privilege('audit.audit_events', 'actor_member_id', 'UPDATE')
				OR has_column_privilege('audit.audit_events', 'actor_user_id', 'UPDATE')),
			(has_table_privilege('audit.audit_log_keys', 'UPDATE')
				OR has_table_privilege('audit.audit_log_keys', 'DELETE')
				OR has_table_privilege('audit.audit_log_keys', 'TRUNCATE')),
			(has_table_privilege('audit.audit_export_index', 'INSERT')
				OR has_table_privilege('audit.audit_export_index', 'UPDATE')
				OR has_table_privilege('audit.audit_export_index', 'DELETE')
				OR has_table_privilege('audit.audit_export_index', 'TRUNCATE')),
			(has_table_privilege('audit.audit_export_state', 'INSERT')
				OR has_table_privilege('audit.audit_export_state', 'UPDATE')
				OR has_table_privilege('audit.audit_export_state', 'DELETE')),
			(has_table_privilege('audit.audit_events', 'SELECT')
				AND has_table_privilege('audit.audit_events', 'INSERT')
				AND has_column_privilege('audit.audit_events', 'outcome', 'UPDATE')
				AND has_column_privilege('audit.audit_events', 'resource', 'UPDATE')),
			(has_table_privilege('audit.audit_log_keys', 'SELECT')
				AND has_table_privilege('audit.audit_log_keys', 'INSERT')),
			(has_table_privilege('audit.audit_export_index', 'SELECT')
				AND has_table_privilege('audit.audit_export_state', 'SELECT')),
			has_function_privilege('audit.ensure_partitions(timestamptz)', 'EXECUTE')
		FROM pg_namespace n
		JOIN pg_roles r ON r.rolname = current_user
		WHERE n.nspname = 'audit'
	`).Scan(&me, &isSuper, &owns, &canCreateSchema,
		&canTamperEvents, &canTamperKeys, &canTamperIndex, &canTamperState,
		&canWriteEvents, &canWriteKeys, &canReadExport, &canPartition); err != nil {
		return err
	}
	if isSuper || owns || canCreateSchema || canTamperEvents || canTamperKeys || canTamperIndex || canTamperState {
		return fmt.Errorf("%w: role %q holds elevated or tamper privileges on audit history; run serve as the least-privilege writer role (docs/internals/audit-storage.md#roles)", ErrNotWriter, me)
	}
	if !canWriteEvents || !canWriteKeys || !canReadExport || !canPartition {
		return fmt.Errorf("%w: role %q lacks required audit writer privileges; run audit migrate with WRITER_ROLE=%s", ErrNotWriter, me, me)
	}
	return nil
}
