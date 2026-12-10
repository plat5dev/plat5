// Command identity serves Plat5's tenancy, principal, credential, and RBAC store.
//
//	identity migrate                       as the schema owner: migrations, then the app role's grants
//	identity serve                         as the app role: public service API and internal decision/event feeds
//	identity healthcheck [--live|--ready]  probe http://127.0.0.1:$INTERNAL_PORT/health/ready (default) or /health/live
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/members"
	"github.com/plat5dev/plat5/identity/metrics"
	"github.com/plat5dev/plat5/identity/middleware"
	"github.com/plat5dev/plat5/identity/nodes"
	"github.com/plat5dev/plat5/identity/rbac"
	"github.com/plat5dev/plat5/internal/svc/healthcheck"
	"github.com/plat5dev/plat5/internal/svc/redact"
	"github.com/plat5dev/plat5/internal/svc/signing"
	"github.com/plat5dev/plat5/internal/svc/signing/fibersig"
	svctelem "github.com/plat5dev/plat5/internal/svc/telemetry"
)

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	cmd := ""
	var args []string
	if len(os.Args) > 1 {
		cmd = os.Args[1]
		args = os.Args[2:]
	}
	if err := run(cmd, args); err != nil {
		fmt.Fprintf(os.Stderr, "identity %s: %v\n", cmd, err)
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
		pool, err := db.ConnectForMigration(ctx, cfg.DatabaseURL)
		if err != nil {
			return fmt.Errorf("failed to connect to postgres: %w", err)
		}
		defer pool.Close()
		if err := db.MigrateWithOptions(ctx, pool, cfg.AppRole, *strict, logger); err != nil {
			return fmt.Errorf("failed to migrate database: %w", err)
		}
		logger.Info("migrated identity schema", "version", db.LatestVersion(), "app_role", cfg.AppRole)
		return nil

	case "serve":
		if len(args) > 0 {
			return fmt.Errorf("unexpected arguments: %v", args)
		}
		return serve(ctx, stop, cfg)

	default:
		return fmt.Errorf("usage: identity migrate|serve|healthcheck")
	}
}

func serve(runCtx context.Context, stop context.CancelFunc, cfg config.Config) error {
	// Register prometheus metrics before OTLP bridge so the first export sees them.
	metrics.Init()

	telem, err := svctelem.Init(runCtx, svctelem.Config{
		ServiceName: "identity",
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

	if err := db.CheckAppRole(runCtx, pool); err != nil {
		return err
	}

	src := &feed.Source{}
	follower := feed.NewFollower(cfg.ControlPlaneURL, src, baseLogger).
		WithReplica(svctelem.ServiceInstanceID("identity")).
		WithAuthorizer(cfg.Authorizer)

	pdp := access.NewHTTPPDP()
	nodeStore := nodes.NewStore(pool)
	memberStore := members.NewStore(pool, nodeStore, cfg.SecretBrand).WithPDP(pdp)
	rbacStore := rbac.NewStore(pool, nodeStore)
	accessStore := access.NewStore(pool, cfg.SecretBrand, memberStore).WithPDP(pdp)
	invalidationStore := lifecycle.NewInvalidationStore(pool)
	invalidationHandler := lifecycle.NewInvalidationHandler(invalidationStore, src, lifecycle.LongPollWait)
	lifecycleHandler := lifecycle.NewHandler(lifecycle.NewStore(pool), lifecycle.LongPollWait)

	nodeStore.WithInvalidationNotifier(invalidationHandler.Notify)
	nodeStore.WithEventNotifier(lifecycleHandler.Notify)
	memberStore.WithInvalidationNotifier(invalidationHandler.Notify)
	memberStore.WithEventNotifier(lifecycleHandler.Notify)
	rbacStore.WithInvalidationNotifier(invalidationHandler.Notify)

	sweeper := nodes.NewSweeper(nodeStore, baseLogger)
	sweeper.Also("expire invites", memberStore.ExpireInvites)
	sweeper.Also("prune admit invalidations", invalidationStore.Prune)

	nodeHandler := nodes.NewHandler(nodeStore, src)
	memberHandler := members.NewHandler(memberStore, src)
	rbacHandler := rbac.NewHandler(rbacStore, src)
	accessHandler := access.NewHandler(accessStore, src)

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
	app := newPublicApp(telem, nodeHandler, memberHandler, rbacHandler, verifier, cfg.RequireUpstreamSignature)
	internalApp := newInternalApp(telem, pool, src, lifecycleHandler, invalidationHandler, nodeHandler, memberHandler, accessHandler, cfg.OrchestrationToken, &draining)

	// Bind the internal listener first so /health/live (200), /health/ready
	// (503 until the first snapshot loads), /metrics, and /internal/routes
	// answer while waiting for the control plane.
	errCh := make(chan error, 2)
	go func() {
		errCh <- internalApp.Listen(":"+cfg.InternalPort, fiber.ListenConfig{DisableStartupMessage: true})
	}()

	var wg sync.WaitGroup
	var listenErr error

	loadDone := make(chan error, 1)
	go func() {
		loadDone <- follower.Load(runCtx)
	}()

	loaded := false
	select {
	case err := <-loadDone:
		if err != nil {
			baseLogger.Info("stopped before config loaded", "error_message", err.Error())
		} else {
			loaded = true
		}
	case err := <-errCh:
		if err != nil {
			baseLogger.Error("internal server exited unexpectedly", "error_message", err.Error())
			listenErr = err
		}
		stop()
		if loadErr := <-loadDone; loadErr != nil && listenErr == nil {
			listenErr = loadErr
		}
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

		baseLogger.Info("starting identity server",
			"port", cfg.Port,
			"internal_port", cfg.InternalPort,
			"secret_brand", cfg.SecretBrand,
			"revision", src.Current().Revision,
			"version", Version,
			"upstream_signature_verification", verifier != nil && verifier.Enabled(),
		)

		go func() {
			errCh <- app.Listen(":"+cfg.Port, fiber.ListenConfig{DisableStartupMessage: true})
		}()

		select {
		case <-runCtx.Done():
			baseLogger.Info("shutdown signal received")
		case err := <-errCh:
			if err != nil {
				baseLogger.Error("server exited unexpectedly", "error_message", err.Error())
				listenErr = err
			}
			stop()
		}
	}

	draining.Store(true)
	stop()
	lifecycleHandler.Close()
	invalidationHandler.Close()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var sdWG sync.WaitGroup
	if loaded {
		sdWG.Add(1)
		go func() {
			defer sdWG.Done()
			if err := app.ShutdownWithContext(shutdownCtx); err != nil {
				baseLogger.Error("public server shutdown", "error_message", err.Error())
			}
		}()
	}
	sdWG.Add(1)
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

func newPublicApp(
	telem *svctelem.Telemetry,
	nodeHandler *nodes.Handler,
	memberHandler *members.Handler,
	rbacHandler *rbac.Handler,
	verifier *signing.Verifier,
	requireSignature bool,
) *fiber.App {
	app := fiber.New(fiber.Config{
		AppName:      "identity",
		BodyLimit:    httpx.PublicMaxBodyBytes,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
		ErrorHandler: apierrors.FiberErrorHandlerWithLimit(httpx.PublicMaxBodyBytes),
	})
	app.Use(recover.New(recover.Config{EnableStackTrace: true}))
	app.Use(middleware.SecurityHeaders())
	app.Use(middleware.RequestID())
	if telem != nil {
		app.Use(otel.Middleware(
			otel.WithTracerProvider(redact.HTTPServerTracerProvider(telem.TracerProvider())),
			otel.WithPropagators(telem.Propagator()),
			otel.WithoutMetrics(true),
			otel.WithSpanNameFormatter(middleware.HTTPSpanName),
		))
		app.Use(middleware.RequestLogger(telem))
	}
	if verifier != nil && verifier.Enabled() {
		app.Use(fibersig.MiddlewareWithConfig(verifier, fibersig.Config{
			RequireSignature: requireSignature,
		}))
	}

	opOnly := fibersig.RequirePlane(verifier, requireSignature, signing.PlaneOperator)
	nodeHandler.Mount(app, opOnly)
	memberHandler.Mount(app, opOnly)
	rbacHandler.Mount(app)
	return app
}

func requireOrchestrationToken(expected string) fiber.Handler {
	expectedSum := sha256.Sum256([]byte(expected))
	return func(c fiber.Ctx) error {
		auth := strings.TrimSpace(c.Get("Authorization"))
		const prefix = "Bearer "
		if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
			c.Set("WWW-Authenticate", `Bearer realm="plat5-orchestration"`)
			c.Set("Cache-Control", "no-store")
			return apierrors.UnauthorizedError("missing_orchestration_token")
		}
		gotSum := sha256.Sum256([]byte(strings.TrimSpace(auth[len(prefix):])))
		if subtle.ConstantTimeCompare(gotSum[:], expectedSum[:]) != 1 {
			c.Set("WWW-Authenticate", `Bearer realm="plat5-orchestration"`)
			c.Set("Cache-Control", "no-store")
			return apierrors.UnauthorizedError("invalid_orchestration_token")
		}
		return c.Next()
	}
}

func newInternalApp(
	telem *svctelem.Telemetry,
	pool *pgxpool.Pool,
	src *feed.Source,
	lifecycleHandler *lifecycle.Handler,
	invalidationHandler *lifecycle.InvalidationHandler,
	nodeHandler *nodes.Handler,
	memberHandler *members.Handler,
	accessHandler *access.Handler,
	orchestrationToken string,
	draining *atomic.Bool,
) *fiber.App {
	app := fiber.New(fiber.Config{
		AppName:      "identity-internal",
		BodyLimit:    httpx.MaxBodyBytes,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second, // long-poll /internal/events & /internal/admit-invalidations wait up to 25s
		IdleTimeout:  120 * time.Second,
		ErrorHandler: apierrors.FiberErrorHandler,
	})
	app.Use(recover.New(recover.Config{EnableStackTrace: true}))
	app.Use(middleware.SecurityHeaders())
	app.Use(middleware.RequestID())

	app.Get("/health/live", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy"})
	})
	app.Get("/health/ready", func(c fiber.Ctx) error {
		isDraining := draining != nil && draining.Load()
		cfgLoaded := src != nil && src.Loaded()
		pgOK := false
		if pool != nil && !isDraining {
			pingCtx, cancel := context.WithTimeout(c.Context(), 2*time.Second)
			pgOK = pool.Ping(pingCtx) == nil
			cancel()
		}
		checks := fiber.Map{
			"postgres_ready": pgOK,
			"config_loaded":  cfgLoaded,
			"draining":       isDraining,
		}
		if !pgOK || !cfgLoaded || isDraining {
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
	app.Get("/internal/routes", serveRouteManifest)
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

	traced := func(prefix string) fiber.Router {
		var middlewares []any
		if telem != nil {
			middlewares = append(middlewares,
				otel.Middleware(
					otel.WithTracerProvider(redact.HTTPServerTracerProvider(telem.TracerProvider())),
					otel.WithPropagators(telem.Propagator()),
					otel.WithoutMetrics(true),
					otel.WithSpanNameFormatter(middleware.HTTPSpanName),
				),
				middleware.RequestLogger(telem),
			)
		}
		return app.Group(prefix, middlewares...)
	}
	internalAPI := traced("/internal")

	// Optional authenticated internal orchestration surface for trusted backend
	// services (e.g. billing/provisioning wrappers) when ORCHESTRATION_TOKEN is set.
	// Mounted on internalAPI before accessHandler.MountInternal so tracing/logging
	// run once (even on unmatched routes), bearer verification runs before
	// requireConfig, and PORT (:3000) PlaneCustomer/PlaneOperator signing is untouched.
	if orchestrationToken != "" {
		orch := internalAPI.Group("/orchestration", requireOrchestrationToken(orchestrationToken), requireConfig)
		orch.Post("/roots/:kind", memberHandler.CreateRoot)
		orch.Post("/nodes/:node_id/children/:kind", memberHandler.CreateChild)
		orch.Delete("/nodes/:node_id", nodeHandler.Delete)
		orch.Post("/nodes/:node_id/restore", nodeHandler.Restore)
	}

	// POST /internal/plan and POST /internal/users/lookup only query Postgres
	// (never read config). Mount them before requireConfig so control-plane can
	// still plan/apply a rollback and internal services can resolve users even
	// when identity has not yet loaded a snapshot.
	nodeHandler.MountInternal(internalAPI)
	memberHandler.MountInternal(internalAPI)
	accessHandler.MountInternal(internalAPI.Group("", requireConfig))
	accessHandler.MountAccess(traced("/access/v1").Group("", requireConfig))
	return app
}
