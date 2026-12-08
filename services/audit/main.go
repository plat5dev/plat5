// Command audit stores Plat5's customer and user audit logs and serves them back.
// Contract: docs/concepts/audit.md, docs/internals/audit-storage.md.
//
//	audit migrate                       as the schema owner: migrations, then the writer's grants
//	audit serve                         as the writer: the internal write/export API and read routes
//	audit prune                         as the schema owner: detach/drop monthly partitions older than cutoff
//	audit healthcheck [--live|--ready]  probe http://127.0.0.1:$INTERNAL_PORT/health/ready (default) or /health/live
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gofiber/contrib/v3/otel"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/audit/config"
	"github.com/plat5dev/plat5/audit/db"
	"github.com/plat5dev/plat5/audit/events"
	"github.com/plat5dev/plat5/audit/internal/httpx"
	"github.com/plat5dev/plat5/audit/metrics"
	"github.com/plat5dev/plat5/audit/middleware"
	"github.com/plat5dev/plat5/internal/svc/apierr"
	"github.com/plat5dev/plat5/internal/svc/apierr/fibererr"
	"github.com/plat5dev/plat5/internal/svc/healthcheck"
	"github.com/plat5dev/plat5/internal/svc/redact"
	"github.com/plat5dev/plat5/internal/svc/signing"
	"github.com/plat5dev/plat5/internal/svc/signing/fibersig"
	svctelem "github.com/plat5dev/plat5/internal/svc/telemetry"
)

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "dev"

// How often partitions are checked. They run months ahead, so this only has
// to happen well inside a month.
const partitionInterval = time.Hour

func main() {
	cmd := ""
	var args []string
	if len(os.Args) > 1 {
		cmd = os.Args[1]
		args = os.Args[2:]
	}
	if err := run(cmd, args); err != nil {
		fmt.Fprintf(os.Stderr, "audit %s: %v\n", cmd, err)
		os.Exit(1)
	}
}

func run(cmd string, args []string) error {
	cfg, err := config.Load(cmd)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "healthcheck":
		path, err := healthcheck.ParseArgs(args)
		if err != nil {
			return err
		}
		port, err := strconv.Atoi(cfg.InternalPort)
		if err != nil {
			return fmt.Errorf("invalid INTERNAL_PORT %q: %w", cfg.InternalPort, err)
		}
		return healthcheck.Run(port, path)

	case "migrate":
		fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		strict := fs.Bool("strict", false, "fail if database schema is newer than this binary")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		logger := svctelem.NewLogger(os.Stdout, slog.LevelInfo)
		pool, err := db.ConnectForMigration(ctx, cfg.DatabaseURL, "audit-migrate")
		if err != nil {
			return fmt.Errorf("failed to connect to postgres: %w", err)
		}
		defer pool.Close()
		if err := db.MigrateWithOptions(ctx, pool, cfg.WriterRole, *strict, logger); err != nil {
			return fmt.Errorf("failed to migrate database: %w", err)
		}
		logger.Info("migrated audit schema", "version", db.LatestVersion(), "writer_role", cfg.WriterRole)
		return nil

	case "prune":
		fs := flag.NewFlagSet("prune", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		before := fs.String("before", "", "drop monthly partitions strictly older than YYYY-MM (UTC)")
		olderThan := fs.String("older-than", "", "drop monthly partitions strictly older than <N>m (e.g. 12m)")
		dryRun := fs.Bool("dry-run", false, "list partitions that would be dropped without dropping them")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		cutoff, err := db.ParsePruneCutoff(*before, *olderThan, time.Now())
		if err != nil {
			return err
		}
		logger := svctelem.NewLogger(os.Stdout, slog.LevelInfo)
		pool, err := db.ConnectForMigration(ctx, cfg.DatabaseURL, "audit-prune")
		if err != nil {
			return fmt.Errorf("failed to connect to postgres: %w", err)
		}
		defer pool.Close()
		dropped, err := db.Prune(ctx, pool, cutoff, *dryRun)
		if err != nil {
			return err
		}
		logger.Info("pruned audit partitions",
			"cutoff", cutoff.Format("2006-01"),
			"dry_run", *dryRun,
			"count", len(dropped),
			"partitions", dropped,
		)
		return nil

	case "serve":
		if len(args) > 0 {
			return fmt.Errorf("unexpected arguments: %v", args)
		}
		return serve(ctx, stop, cfg)

	default:
		return fmt.Errorf("usage: audit migrate|serve|prune|healthcheck")
	}
}

func serve(runCtx context.Context, stop context.CancelFunc, cfg config.Config) error {
	// Register prometheus metrics before OTLP bridge so the first export sees them.
	metrics.Init()

	telem, err := svctelem.Init(runCtx, svctelem.Config{
		ServiceName: "audit",
		Version:     Version,
	})
	if err != nil {
		return fmt.Errorf("failed to initialize telemetry: %w", err)
	}
	baseLogger := telem.Logger()

	pool, err := db.Connect(runCtx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("failed to connect to postgres: %w", err)
	}
	defer pool.Close()
	metrics.RegisterPoolMetrics(pool)

	// The role that serves can change or delete no history.
	if err := db.CheckWriter(runCtx, pool); err != nil {
		return err
	}

	store := events.NewStore(pool)
	if err := store.EnsureAround(runCtx, time.Now()); err != nil {
		return fmt.Errorf("failed to create audit partitions: %w", err)
	}
	handler := events.NewHandler(store, events.LongPollWait)

	var verifier *signing.Verifier
	if len(cfg.GatewaySigningKeys) > 0 || len(cfg.OperatorSigningKeys) > 0 {
		verifier = signing.NewVerifier(signing.VerifierConfig{
			CustomerKeys:        cfg.GatewaySigningKeys,
			OperatorKeys:        cfg.OperatorSigningKeys,
			ExpectedAuthorities: cfg.UpstreamSigningAuthorities,
			RequireBodyDigest:   true,
		})
	}

	var draining atomic.Bool
	app := newPublicApp(telem, handler, verifier, cfg.RequireUpstreamSignature)
	internalApp := newInternalApp(telem, pool, handler, &draining)

	baseLogger.Info("starting audit server",
		"port", cfg.Port,
		"internal_port", cfg.InternalPort,
		"schema_version", db.LatestVersion(),
		"version", Version,
		"pending_timeout", cfg.PendingTimeout.String(),
		"upstream_signature_verification", verifier != nil && verifier.Enabled(),
	)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		store.MaintainPartitions(runCtx, partitionInterval, func(err error) {
			metrics.RecordPartitionMaintenanceError()
			baseLogger.Error("audit partition maintenance failed",
				"error_type", apierr.KindDB.String(),
				"error_message", err.Error(),
			)
		})
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		store.RunPendingSweeper(runCtx, cfg.PendingTimeout, baseLogger)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		handler.Follow(runCtx, events.PollInterval, baseLogger)
	}()

	errCh := make(chan error, 2)
	go func() {
		errCh <- internalApp.Listen(":"+cfg.InternalPort, fiber.ListenConfig{DisableStartupMessage: true})
	}()
	go func() {
		errCh <- app.Listen(":"+cfg.Port, fiber.ListenConfig{DisableStartupMessage: true})
	}()

	var listenErr error
	select {
	case <-runCtx.Done():
		baseLogger.Info("shutdown signal received")
	case err := <-errCh:
		stop()
		if err != nil {
			listenErr = err
			baseLogger.Error("server exited unexpectedly", "error_message", err.Error())
		}
	}

	draining.Store(true)
	handler.Close()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var sdWG sync.WaitGroup
	sdWG.Add(2)
	go func() {
		defer sdWG.Done()
		if err := app.ShutdownWithContext(shutdownCtx); err != nil {
			baseLogger.Error("public server shutdown", "error_message", err.Error())
		}
	}()
	go func() {
		defer sdWG.Done()
		if err := internalApp.ShutdownWithContext(shutdownCtx); err != nil {
			baseLogger.Error("internal server shutdown", "error_message", err.Error())
		}
	}()
	sdWG.Wait()
	wg.Wait()

	telemCtx, telemCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer telemCancel()
	if err := telem.Shutdown(telemCtx); err != nil {
		baseLogger.Error("telemetry shutdown", "error_message", err.Error())
	}
	baseLogger.Info("shutdown complete")
	return listenErr
}

func newPublicApp(telem *svctelem.Telemetry, handler *events.Handler, verifier *signing.Verifier, requireSignature bool) *fiber.App {
	app := fiber.New(fiber.Config{
		AppName:      "audit",
		BodyLimit:    httpx.PublicMaxBodyBytes,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
		ErrorHandler: fibererr.Handler(httpx.PublicMaxBodyBytes),
	})
	app.Use(recover.New())
	app.Use(middleware.SecurityHeaders())
	app.Use(otel.Middleware(
		otel.WithTracerProvider(redact.HTTPServerTracerProvider(telem.TracerProvider())),
		otel.WithPropagators(telem.Propagator()),
		otel.WithoutMetrics(true),
		otel.WithSpanNameFormatter(middleware.HTTPSpanName),
	))
	app.Use(middleware.RequestLogger(telem))
	if verifier != nil && verifier.Enabled() {
		app.Use(fibersig.MiddlewareWithConfig(verifier, fibersig.Config{
			RequireSignature: requireSignature,
		}))
	}

	handler.MountPublic(app)
	return app
}

func newInternalApp(
	telem *svctelem.Telemetry,
	pool *pgxpool.Pool,
	handler *events.Handler,
	draining *atomic.Bool,
) *fiber.App {
	app := fiber.New(fiber.Config{
		AppName:      "audit-internal",
		BodyLimit:    httpx.MaxBodyBytes,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second, // long-poll /internal/events waits up to 25s
		IdleTimeout:  120 * time.Second,
		ErrorHandler: fibererr.Handler(httpx.MaxBodyBytes),
	})
	app.Use(recover.New())
	app.Use(middleware.SecurityHeaders())

	app.Get("/health/live", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy"})
	})
	app.Get("/health/ready", func(c fiber.Ctx) error {
		isDraining := draining != nil && draining.Load()
		pingCtx, cancel := context.WithTimeout(c.Context(), 2*time.Second)
		defer cancel()
		pgReady := pool.Ping(pingCtx) == nil
		checks := fiber.Map{
			"postgres_ready": pgReady,
			"draining":       isDraining,
		}
		if !pgReady || isDraining {
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
				"status": "unhealthy",
				"checks": checks,
			})
		}
		return c.JSON(fiber.Map{
			"status": "healthy",
			"checks": checks,
		})
	})
	app.Get("/metrics", adaptor.HTTPHandler(metrics.Handler()))
	app.Get("/internal/routes", routesManifestHandler)
	// The export feed is long-polled: off traces and request metrics, like
	// health, with only a 5xx logged. Mounted before /internal's traced group.
	app.Get(events.ExportPath, middleware.FailureLogger(telem), handler.Export)

	internalAPI := app.Group("/internal",
		otel.Middleware(
			otel.WithTracerProvider(redact.HTTPServerTracerProvider(telem.TracerProvider())),
			otel.WithPropagators(telem.Propagator()),
			otel.WithoutMetrics(true),
			otel.WithSpanNameFormatter(middleware.HTTPSpanName),
		),
		middleware.RequestLogger(telem),
	)
	handler.MountInternal(internalAPI)
	return app
}
