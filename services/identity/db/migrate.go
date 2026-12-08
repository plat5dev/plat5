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

// DefaultAppRole is the least-privilege runtime Postgres role granted by `identity migrate`.
const DefaultAppRole = "identity_app"

// migrateLockSpace keys the per-schema session advisory lock that serializes
// concurrent boot migrations across replicas.
const migrateLockSpace int32 = 0x706c6d67 // "plmg"

//go:embed migrations/*.sql
var migrationFS embed.FS

// ErrBadAppRole reports that `identity serve` connected with an unsuitable DB role.
var ErrBadAppRole = errors.New("unsuitable database role for identity serve")

// LatestVersion returns the newest embedded migration version.
func LatestVersion() string {
	return dbmigrate.LatestVersion(migrationFS, "migrations")
}

// Migrate applies migrations as the schema owner and grants appRole exact
// runtime privileges (no DDL, no schema ownership, append-only on events and
// node_ancestors, no DELETE on soft-deleted nodes/members, immutable
// log_state.timeline_id).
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

// MigrateSchema applies migrations to schema without role grants; used by
// schema-isolated tests.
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

func grantAppRole(ctx context.Context, conn *pgxpool.Conn, quotedSchema, appRole string) error {
	role := pgx.Identifier{appRole}.Sanitize()
	// Tables that keep permanent tombstones (soft-delete/purge/remove only):
	// identity_app never executes DELETE FROM nodes or DELETE FROM members.
	noDeleteTables := []string{
		"nodes",
		"members",
	}
	// Tables where runtime operations genuinely DELETE rows (account erasure,
	// member/SA removal, tree purge teardown, RBAC/invite/invalidation cleanup).
	crudTables := []string{
		"principals",
		"idp_links",
		"groups",
		"group_members",
		"custom_roles",
		"bindings",
		"user_api_keys",
		"member_api_keys",
		"service_account_api_keys",
		"root_security_policies",
		"invites",
		"admit_invalidations",
	}
	grants := []string{
		"REVOKE ALL ON SCHEMA " + quotedSchema + " FROM " + role,
		"REVOKE ALL ON ALL TABLES IN SCHEMA " + quotedSchema + " FROM " + role,
		"REVOKE ALL ON ALL SEQUENCES IN SCHEMA " + quotedSchema + " FROM " + role,
		"GRANT USAGE ON SCHEMA " + quotedSchema + " TO " + role,
		"GRANT SELECT ON " + quotedSchema + ".schema_migrations TO " + role,
		"GRANT SELECT ON " + quotedSchema + ".log_state TO " + role,
		"GRANT UPDATE (pruned_xid, pruned_seq) ON " + quotedSchema + ".log_state TO " + role,
		"GRANT SELECT, INSERT ON " + quotedSchema + ".events TO " + role,
		"GRANT SELECT, INSERT ON " + quotedSchema + ".node_ancestors TO " + role,
		"GRANT USAGE, SELECT ON SEQUENCE " + quotedSchema + ".events_id_seq TO " + role,
		"GRANT USAGE, SELECT ON SEQUENCE " + quotedSchema + ".admit_invalidations_id_seq TO " + role,
	}
	for _, tbl := range noDeleteTables {
		grants = append(grants, "GRANT SELECT, INSERT, UPDATE ON "+quotedSchema+"."+tbl+" TO "+role)
	}
	for _, tbl := range crudTables {
		grants = append(grants, "GRANT SELECT, INSERT, UPDATE, DELETE ON "+quotedSchema+"."+tbl+" TO "+role)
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

// CheckAppRole refuses to start `identity serve` if the connected role is a
// superuser, owns schema identity, can create objects in the schema, can
// mutate/delete/truncate lifecycle events, node_ancestors, or
// log_state.timeline_id, can delete/truncate soft-deleted nodes or members, or
// lacks required runtime grants.
func CheckAppRole(ctx context.Context, pool *pgxpool.Pool) error {
	var table *string
	if err := pool.QueryRow(ctx, `SELECT to_regclass('identity.nodes')::text`).Scan(&table); err != nil {
		return err
	}
	if table == nil {
		return errors.New("identity.nodes does not exist; run identity migrate first")
	}
	var applied bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM identity.schema_migrations WHERE version = $1)`,
		LatestVersion(),
	).Scan(&applied); err != nil {
		return fmt.Errorf("%w: cannot read identity.schema_migrations; run identity migrate with APP_ROLE set to this role: %v", ErrBadAppRole, err)
	}
	if !applied {
		return fmt.Errorf("migration %s is not applied; run identity migrate first", LatestVersion())
	}

	var me string
	var isSuper, ownsSchema, canCreate bool
	var canMutateEvents, canTamperState, canMutateProtected bool
	var canReadWriteNodes, canWriteEvents, canState, canSeq bool
	if err := pool.QueryRow(ctx, `
		SELECT current_user,
			r.rolsuper,
			pg_has_role(current_user, n.nspowner, 'MEMBER'),
			has_schema_privilege('identity', 'CREATE'),
			(has_table_privilege('identity.events', 'UPDATE')
				OR has_table_privilege('identity.events', 'DELETE')
				OR has_table_privilege('identity.events', 'TRUNCATE')),
			(has_table_privilege('identity.log_state', 'INSERT')
				OR has_table_privilege('identity.log_state', 'DELETE')
				OR has_column_privilege('identity.log_state', 'timeline_id', 'UPDATE')),
			(has_table_privilege('identity.nodes', 'DELETE')
				OR has_table_privilege('identity.nodes', 'TRUNCATE')
				OR has_table_privilege('identity.node_ancestors', 'UPDATE')
				OR has_table_privilege('identity.node_ancestors', 'DELETE')
				OR has_table_privilege('identity.node_ancestors', 'TRUNCATE')
				OR has_table_privilege('identity.members', 'DELETE')
				OR has_table_privilege('identity.members', 'TRUNCATE')),
			(has_table_privilege('identity.nodes', 'SELECT')
				AND has_table_privilege('identity.nodes', 'INSERT')
				AND has_table_privilege('identity.nodes', 'UPDATE')
				AND has_table_privilege('identity.node_ancestors', 'SELECT')
				AND has_table_privilege('identity.node_ancestors', 'INSERT')
				AND has_table_privilege('identity.members', 'SELECT')
				AND has_table_privilege('identity.members', 'INSERT')
				AND has_table_privilege('identity.members', 'UPDATE')
				AND has_table_privilege('identity.service_account_api_keys', 'INSERT')
				AND has_table_privilege('identity.admit_invalidations', 'DELETE')),
			(has_table_privilege('identity.events', 'SELECT')
				AND has_table_privilege('identity.events', 'INSERT')),
			(has_table_privilege('identity.log_state', 'SELECT')
				AND has_column_privilege('identity.log_state', 'pruned_xid', 'UPDATE')
				AND has_column_privilege('identity.log_state', 'pruned_seq', 'UPDATE')),
			(has_sequence_privilege('identity.events_id_seq', 'USAGE')
				AND has_sequence_privilege('identity.admit_invalidations_id_seq', 'USAGE'))
		FROM pg_roles r
		JOIN pg_namespace n ON n.nspname = 'identity'
		WHERE r.rolname = current_user
	`).Scan(&me, &isSuper, &ownsSchema, &canCreate, &canMutateEvents, &canTamperState, &canMutateProtected, &canReadWriteNodes, &canWriteEvents, &canState, &canSeq); err != nil {
		return err
	}
	if isSuper || ownsSchema || canCreate || canMutateEvents || canTamperState || canMutateProtected {
		return fmt.Errorf("%w: role %q holds elevated or DDL privileges on schema identity; run serve as the least-privilege app role", ErrBadAppRole, me)
	}
	if !canReadWriteNodes || !canWriteEvents || !canState || !canSeq {
		return fmt.Errorf("%w: role %q lacks required identity privileges; run identity migrate with APP_ROLE=%s", ErrBadAppRole, me, me)
	}
	return nil
}
