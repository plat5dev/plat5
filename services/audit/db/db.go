package db

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/internal/svc/dbmigrate"
)

const (
	Schema                  = "audit"
	defaultStatementTimeout = 15 * time.Second
	defaultIdleInTxTimeout  = 5 * time.Second
)

func Connect(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	return ConnectSchema(ctx, databaseURL, Schema)
}

// ConnectForMigration opens a connection pool for schema migrations or
// maintenance jobs (such as audit prune) with no statement_timeout or
// idle_in_transaction_session_timeout.
func ConnectForMigration(ctx context.Context, databaseURL, appName string) (*pgxpool.Pool, error) {
	if appName == "" {
		appName = "audit-migrate"
	}
	return dbmigrate.ConnectForMigration(ctx, databaseURL, appName, Schema)
}

func ConnectSchema(ctx context.Context, databaseURL, schema string) (*pgxpool.Pool, error) {
	if databaseURL == "" {
		return nil, fmt.Errorf("database URL is required")
	}
	afterConnect, err := dbmigrate.AfterConnectSetup(schema, defaultStatementTimeout, defaultIdleInTxTimeout)
	if err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	dbmigrate.ApplyPoolConfig(cfg, databaseURL, 10, 1)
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
