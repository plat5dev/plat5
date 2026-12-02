// Command control-plane validates, plans, stores, and serves Plat5 deployment
// configurations across gateway, identity, and operator consumers.
//
//	control-plane migrate   as the schema owner: migrations, then APP_ROLE grants
//	control-plane serve     as the app role: Admin API (PORT) and internal feeds (INTERNAL_PORT)
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/plat5dev/plat5/control-plane/api"
	"github.com/plat5dev/plat5/control-plane/auth"
	"github.com/plat5dev/plat5/control-plane/counts"
	"github.com/plat5dev/plat5/control-plane/db"
	"github.com/plat5dev/plat5/control-plane/feed"
	"github.com/plat5dev/plat5/control-plane/store"
	"github.com/plat5dev/plat5/control-plane/telemetry"
	"github.com/plat5dev/plat5/pkg/config"
)

const replicaPruneInterval = 5 * time.Minute

func main() {
	cmd := ""
	var args []string
	if len(os.Args) > 1 {
		cmd = os.Args[1]
		args = os.Args[2:]
	}
	if err := run(cmd, args); err != nil {
		log.Fatalf("control-plane %s: %v", cmd, err)
	}
}

func run(cmd string, args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "migrate":
		if len(args) > 0 {
			return fmt.Errorf("unexpected arguments: %v", args)
		}
		databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
		if databaseURL == "" {
			return errors.New("DATABASE_URL is required")
		}
		appRole := strings.TrimSpace(os.Getenv("APP_ROLE"))
		if appRole == "" {
			appRole = db.DefaultAppRole
		}
		pool, err := db.Connect(ctx, databaseURL)
		if err != nil {
			return err
		}
		defer pool.Close()
		if err := db.Migrate(ctx, pool, appRole); err != nil {
			return err
		}
		log.Printf("migrated control_plane schema version=%s app_role=%s", db.LatestVersion(), appRole)
		return nil

	case "serve":
		if len(args) > 0 {
			return fmt.Errorf("unexpected arguments: %v", args)
		}
		return serve(ctx, stop)

	default:
		return errors.New("usage: control-plane migrate|serve")
	}
}

func parsePortEnv(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("%s=%q must be a port between 1 and 65535", key, raw)
	}
	return p, nil
}

func serve(ctx context.Context, stop context.CancelFunc) error {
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
	var authCfg *config.ControlPlaneAuthConfig
	if path := strings.TrimSpace(os.Getenv("AUTH_CONFIG_FILE")); path != "" {
		cfg, err := config.LoadControlPlaneAuthFile(path)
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

	port, err := parsePortEnv("PORT", 5002)
	if err != nil {
		return err
	}
	internalPort, err := parsePortEnv("INTERNAL_PORT", 5003)
	if err != nil {
		return err
	}

	pool, err := db.Connect(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := db.CheckAppRole(ctx, pool); err != nil {
		return err
	}

	st := store.New(pool)
	head, err := st.Head(ctx)
	if err != nil {
		return fmt.Errorf("read control-plane head: %w", err)
	}

	f := feed.New(head)
	f.StartPoller(ctx, st, telem.Logger)

	authenticator := auth.New(adminToken, authCfg)
	authenticator.StartRefresh(ctx, telem.Logger)

	var wg sync.WaitGroup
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

	srv := &api.Server{
		Store:  st,
		Feed:   f,
		Counts: counts.NewHTTP(identityURL),
		Auth:   authenticator,
		Logger: telem.Logger,
		Tracer: telem.Tracer,
	}

	publicServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           srv.PublicHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	internalServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", internalPort),
		Handler:           srv.InternalHandler(),
		ReadHeaderTimeout: 10 * time.Second,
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

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = publicServer.Shutdown(shutdownCtx)
	_ = internalServer.Shutdown(shutdownCtx)
	wg.Wait()
	_ = telem.Shutdown(shutdownCtx)
	return listenErr
}
