package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/gofiber/contrib/v3/otel"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/config"
	"github.com/plat5dev/plat5/identity/db"
	apierrors "github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/members"
	"github.com/plat5dev/plat5/identity/metrics"
	"github.com/plat5dev/plat5/identity/middleware"
	"github.com/plat5dev/plat5/identity/nodes"
	"github.com/plat5dev/plat5/identity/rbac"
	"github.com/plat5dev/plat5/identity/telemetry"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("invalid identity configuration: %v", err)
	}
	ctx := context.Background()

	// Register prometheus metrics before OTLP bridge so the first export sees them.
	metrics.Init()

	telem, err := telemetry.Init(ctx)
	if err != nil {
		log.Fatalf("failed to initialize telemetry: %v", err)
	}

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("failed to connect to postgres: %v", err)
	}

	if err := db.Migrate(ctx, pool); err != nil {
		pool.Close()
		log.Fatalf("failed to migrate database: %v", err)
	}

	baseLogger := telem.Logger()
	runCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	src := &feed.Source{}
	follower := feed.NewFollower(cfg.ControlPlaneURL, src, baseLogger).
		WithReplica(telemetry.ServiceInstanceID()).
		WithAuthorizer(cfg.Authorizer)

	pdp := access.NewHTTPPDP()
	nodeStore := nodes.NewStore(pool)
	memberStore := members.NewStore(pool, nodeStore, cfg.SecretBrand).WithPDP(pdp)
	rbacStore := rbac.NewStore(pool, nodeStore)
	accessStore := access.NewStore(pool, cfg.SecretBrand, memberStore).WithPDP(pdp)
	invalidationStore := lifecycle.NewInvalidationStore(pool)
	invalidationHandler := lifecycle.NewInvalidationHandler(invalidationStore, src, lifecycle.LongPollWait)
	nodeStore.WithInvalidationNotifier(invalidationHandler.Notify)
	memberStore.WithInvalidationNotifier(invalidationHandler.Notify)
	rbacStore.WithInvalidationNotifier(invalidationHandler.Notify)
	sweeper := nodes.NewSweeper(nodeStore, baseLogger)
	sweeper.Also("expire invites", memberStore.ExpireInvites)
	sweeper.Also("prune admit invalidations", invalidationStore.Prune)

	nodeHandler := nodes.NewHandler(nodeStore, src)
	memberHandler := members.NewHandler(memberStore, src)
	rbacHandler := rbac.NewHandler(rbacStore, src)
	accessHandler := access.NewHandler(accessStore, src)
	lifecycleHandler := lifecycle.NewHandler(lifecycle.NewStore(pool), lifecycle.LongPollWait)

	app := newPublicApp(telem, nodeHandler, memberHandler, rbacHandler)
	internalApp := newInternalApp(telem, pool, src, lifecycleHandler, invalidationHandler, nodeHandler, accessHandler)

	// Bind the internal listener first so /health/live (200), /health/ready
	// (503 until the first snapshot loads), and /metrics answer while waiting
	// for the control plane.
	errCh := make(chan error, 2)
	go func() {
		errCh <- internalApp.Listen(":" + cfg.InternalPort)
	}()

	var wg sync.WaitGroup
	exitCode := 0

	loadDone := make(chan error, 1)
	go func() {
		loadDone <- follower.Load(runCtx)
	}()

	loaded := false
	select {
	case err := <-loadDone:
		if err != nil {
			baseLogger.Info().Err(err).Msg("stopped before config loaded")
		} else {
			loaded = true
		}
	case err := <-errCh:
		if err != nil {
			baseLogger.Error().Err(err).Msg("internal server exited unexpectedly")
			exitCode = 1
		}
		stop()
		<-loadDone
	}

	if loaded {
		wg.Add(1)
		go func() {
			defer wg.Done()
			follower.Follow(runCtx)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			sweeper.Run(runCtx)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			lifecycleHandler.Follow(runCtx, lifecycle.PollInterval, baseLogger)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			invalidationHandler.Follow(runCtx, lifecycle.PollInterval, baseLogger)
		}()

		baseLogger.Info().
			Str("port", cfg.Port).
			Str("internal_port", cfg.InternalPort).
			Str("secret_brand", cfg.SecretBrand).
			Int64("revision", src.Current().Revision).
			Msg("starting identity server")

		go func() {
			errCh <- app.Listen(":" + cfg.Port)
		}()

		select {
		case <-runCtx.Done():
			baseLogger.Info().Msg("shutdown signal received")
		case err := <-errCh:
			if err != nil {
				baseLogger.Error().Err(err).Msg("server exited unexpectedly")
				exitCode = 1
			}
			stop()
		}
	}

	stop()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if loaded {
		if err := app.ShutdownWithContext(shutdownCtx); err != nil {
			baseLogger.Error().Err(err).Msg("public server shutdown")
		}
	}
	if err := internalApp.ShutdownWithContext(shutdownCtx); err != nil {
		baseLogger.Error().Err(err).Msg("internal server shutdown")
	}
	wg.Wait()
	pool.Close()
	if err := telem.Shutdown(shutdownCtx); err != nil {
		baseLogger.Error().Err(err).Msg("telemetry shutdown")
	}
	baseLogger.Info().Msg("shutdown complete")
	if exitCode != 0 {
		cancel()
		os.Exit(exitCode)
	}
}

func newPublicApp(telem *telemetry.Telemetry, nodeHandler *nodes.Handler, memberHandler *members.Handler, rbacHandler *rbac.Handler) *fiber.App {
	app := fiber.New(fiber.Config{
		AppName:      "identity",
		ErrorHandler: apierrors.FiberErrorHandler,
	})
	app.Use(recover.New())
	app.Use(otel.Middleware(
		otel.WithTracerProvider(middleware.HTTPServerTracerProvider(telem.TracerProvider())),
		otel.WithPropagators(telem.Propagator()),
		otel.WithoutMetrics(true),
		otel.WithSpanNameFormatter(middleware.HTTPSpanName),
	))
	app.Use(middleware.RequestLogger(telem))

	nodeHandler.Mount(app)
	memberHandler.Mount(app)
	rbacHandler.Mount(app)
	return app
}

func newInternalApp(
	telem *telemetry.Telemetry,
	pool *pgxpool.Pool,
	src *feed.Source,
	lifecycleHandler *lifecycle.Handler,
	invalidationHandler *lifecycle.InvalidationHandler,
	nodeHandler *nodes.Handler,
	accessHandler *access.Handler,
) *fiber.App {
	app := fiber.New(fiber.Config{
		AppName:      "identity-internal",
		ErrorHandler: apierrors.FiberErrorHandler,
	})
	app.Use(recover.New())

	app.Get("/health/live", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy"})
	})
	app.Get("/health/ready", func(c fiber.Ctx) error {
		pingCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(pingCtx); err != nil || !src.Loaded() {
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"status": "unhealthy"})
		}
		return c.JSON(fiber.Map{"status": "healthy"})
	})
	app.Get("/metrics", adaptor.HTTPHandler(metrics.Handler()))
	requireConfig := func(c fiber.Ctx) error {
		if !src.Loaded() {
			return apierrors.ServiceUnavailableError()
		}
		return c.Next()
	}

	// The lifecycle log and admit invalidations feed are long-polled: off traces
	// and request metrics, like health, with only a 5xx logged. Mounted before
	// /internal's traced group, so that group's middleware never runs for them.
	app.Get(lifecycle.Path, middleware.FailureLogger(telem), lifecycleHandler.List)
	app.Get(lifecycle.InvalidationsPath, middleware.FailureLogger(telem), requireConfig, invalidationHandler.List)

	// Health and /metrics stay off traces and HTTP RED (docs/reference/health.md).
	// No token: internal ports are reachable only inside the deployment's
	// network (docs/reference/api/internal.md).
	traced := func(prefix string) fiber.Router {
		return app.Group(prefix,
			otel.Middleware(
				otel.WithTracerProvider(middleware.HTTPServerTracerProvider(telem.TracerProvider())),
				otel.WithPropagators(telem.Propagator()),
				otel.WithoutMetrics(true),
				otel.WithSpanNameFormatter(middleware.HTTPSpanName),
			),
			middleware.RequestLogger(telem),
			requireConfig,
		)
	}
	internalAPI := traced("/internal")
	accessHandler.MountInternal(internalAPI)
	nodeHandler.MountInternal(internalAPI)
	// AuthZEN's access evaluation and resource search APIs, for services, at
	// AuthZEN's paths (docs/reference/api/internal.md#access-evaluation).
	accessHandler.MountAccess(traced("/access/v1"))
	return app
}
