// Command control-plane validates, plans, stores, and serves Plat5 deployment
// configurations across gateway, identity, and operator consumers.
//
//	control-plane migrate [--strict]            as the schema owner: migrations, then APP_ROLE grants
//	control-plane serve                         as the app role: Admin API (PORT) and internal feeds (INTERNAL_PORT)
//	control-plane healthcheck [--live|--ready]  loopback /health/ready (default) or /health/live probe for distroless containers
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/plat5dev/plat5/control-plane/api"
	"github.com/plat5dev/plat5/control-plane/auth"
	"github.com/plat5dev/plat5/control-plane/counts"
	"github.com/plat5dev/plat5/control-plane/db"
	"github.com/plat5dev/plat5/control-plane/feed"
	"github.com/plat5dev/plat5/control-plane/store"
	"github.com/plat5dev/plat5/control-plane/telemetry"
	"github.com/plat5dev/plat5/internal/svc/healthcheck"
	cfgauth "github.com/plat5dev/plat5/pkg/config/auth"
)

const replicaPruneInterval = 5 * time.Minute

func main() {
	cmd := ""
	var args []string
	if len(os.Args) > 1 {
		cmd = os.Args[1]
		args = os.Args[2:]
	}

	switch cmd {
	case "migrate":
		if err := runMigrate(args); err != nil {
			log.Fatalf("control-plane migrate: %v", err)
		}
	case "serve", "":
		if len(args) > 0 {
			log.Fatalf("control-plane serve takes no arguments (got %v)", args)
		}
		if err := runServe(); err != nil {
			log.Fatalf("control-plane serve: %v", err)
		}
	case "healthcheck":
		port, err := parsePortEnv("INTERNAL_PORT", 5003)
		if err != nil {
			log.Fatalf("control-plane healthcheck: %v", err)
		}
		path, err := healthcheck.ParseArgs(args)
		if err != nil {
			log.Fatalf("control-plane healthcheck: %v", err)
		}
		if err := healthcheck.Run(port, path); err != nil {
			log.Fatalf("control-plane healthcheck: %v", err)
		}
	default:
		log.Fatalf("unknown command %q; expected 'migrate', 'serve', or 'healthcheck'", cmd)
	}
}

func runMigrate(args []string) error {
	strict := false
	for _, a := range args {
		switch a {
		case "--strict":
			strict = true
		default:
			return fmt.Errorf("unknown flag %q (supported: --strict)", a)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	telem, err := telemetry.Init(ctx)
	if err != nil {
		return fmt.Errorf("init telemetry: %w", err)
	}
	defer func() { _ = telem.Shutdown(context.Background()) }()

	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	appRole := strings.TrimSpace(os.Getenv("APP_ROLE"))
	if appRole == "" {
		appRole = db.DefaultAppRole
	}

	pool, err := db.ConnectForMigration(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := db.MigrateWithOptions(ctx, pool, appRole, strict, telem.Logger); err != nil {
		return err
	}
	telem.Logger.Info("control-plane migrations applied", "version", db.LatestVersion(), "app_role", appRole)
	return nil
}

func parsePortEnv(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%s=%q: want a TCP port 1-65535", key, raw)
	}
	return n, nil
}

func runServe() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	telem, err := telemetry.Init(ctx)
	if err != nil {
		return fmt.Errorf("init telemetry: %w", err)
	}

	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	identityURL := strings.TrimSpace(os.Getenv("IDENTITY_INTERNAL_URL"))
	if identityURL == "" {
		return errors.New("IDENTITY_INTERNAL_URL is required")
	}
	adminToken := strings.TrimSpace(os.Getenv("ADMIN_TOKEN"))
	var authCfg *cfgauth.ControlPlaneAuthConfig
	if path := strings.TrimSpace(os.Getenv("AUTH_CONFIG_FILE")); path != "" {
		cfg, err := cfgauth.LoadControlPlaneAuthFile(path)
		if err != nil {
			return err
		}
		authCfg = cfg
	}
	if adminToken == "" && authCfg == nil {
		return errors.New("either ADMIN_TOKEN or AUTH_CONFIG_FILE is required")
	}
	if adminToken != "" && authCfg != nil {
		telem.Logger.Warn("static ADMIN_TOKEN is enabled alongside OIDC AUTH_CONFIG_FILE; omit ADMIN_TOKEN in production unless required for break-glass")
	}
	jwksMaxStaleTTL, err := auth.ParseJWKSMaxStaleTTL(os.Getenv("JWKS_MAX_STALE_TTL"))
	if err != nil {
		return err
	}

	port, err := parsePortEnv("PORT", 5002)
	if err != nil {
		return err
	}
	internalPort, err := parsePortEnv("INTERNAL_PORT", 5003)
	if err != nil {
		return err
	}
	if port == internalPort {
		return fmt.Errorf("PORT (%d) and INTERNAL_PORT (%d) must differ", port, internalPort)
	}

	pool, err := db.Connect(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	telemetry.RegisterPoolMetrics(pool)

	if err := db.CheckAppRole(ctx, pool); err != nil {
		return err
	}

	st := store.New(pool)
	head, err := st.Head(ctx)
	if err != nil {
		return fmt.Errorf("read control-plane head: %w", err)
	}

	f := feed.New(head).WithListen(pool, store.ConfigHeadNotifyChannel)
	f.SetOnChange(telemetry.SetConfigRevision)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		f.Follow(ctx, st, telem.Logger)
	}()

	authenticator := auth.New(adminToken, authCfg).WithJWKSMaxStaleTTL(jwksMaxStaleTTL)
	authenticator.StartRefresh(ctx, &wg, telem.Logger)

	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(replicaPruneInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pruneCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				if _, err := st.PruneStaleReplicas(pruneCtx); err != nil && ctx.Err() == nil {
					telem.Logger.Warn("failed to prune stale replicas", "error", err)
				}
				cancel()
			}
		}
	}()

	var draining atomic.Bool
	srv := &api.Server{
		Store:    st,
		Feed:     f,
		Counts:   counts.NewHTTP(identityURL),
		Auth:     authenticator,
		Logger:   telem.Logger,
		Tracer:   telem.Tracer,
		Draining: &draining,
	}

	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()

	publicServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           srv.PublicHandler(),
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	internalServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", internalPort),
		Handler:           srv.InternalHandler(),
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second, // > 25s long-poll wait
		IdleTimeout:       120 * time.Second,
	}

	telem.Logger.Info("control-plane listening", "port", port, "internal_port", internalPort, "version", db.LatestVersion())

	errCh := make(chan error, 2)
	go func() {
		if err := publicServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("public server: %w", err)
		}
	}()
	go func() {
		if err := internalServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("internal server: %w", err)
		}
	}()

	var listenErr error
	select {
	case <-ctx.Done():
		telem.Logger.Info("shutdown signal received")
	case err := <-errCh:
		listenErr = err
		stop()
	}

	// Flip readiness to 503 and wake any long-polling feed readers immediately.
	draining.Store(true)
	f.Close()

	// Shut down both listeners concurrently so neither holds up the other.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var srvWG sync.WaitGroup
	srvWG.Add(2)
	go func() {
		defer srvWG.Done()
		_ = publicServer.Shutdown(shutdownCtx)
	}()
	go func() {
		defer srvWG.Done()
		_ = internalServer.Shutdown(shutdownCtx)
	}()
	srvWG.Wait()
	cancelBase()
	wg.Wait()

	// Flush telemetry with a fresh background context independent of server drain time.
	_ = telem.Shutdown(context.Background())
	return listenErr
}
