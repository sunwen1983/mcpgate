// Command mcpgate is a production gateway for MCP servers.
//
// It authenticates clients by API key (optionally also by OIDC JWT),
// rate-limits per key, caches safe responses, circuit-breaks failing
// backends, and exposes Prometheus metrics — the production layer that
// raw MCP servers don't ship with.
//
// Usage:
//
//	mcpgate -config examples/config.yaml          # HTTP gateway
//	mcpgate -config examples/config.yaml -stdio   # stdio MCP server
//	mcpgate -config examples/config.yaml -cloud tenants.db  # tenant mode (MGK_ENC_KEY required)
//
// With a "tls:" block in the config the gateway terminates TLS itself
// and serves HTTPS on the listen address; without it, plain HTTP.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to the YAML configuration file")
	stdioMode := flag.Bool("stdio", false,
		"serve MCP over stdin/stdout, aggregating all configured backends (for stdio-only clients and directories); logs go to stderr")
	cloudPath := flag.String("cloud", "",
		"tenant mode: path to the SQLite tenant store (backends and API keys come from the store, not the YAML config)")
	flag.Parse()

	// In stdio mode stdout is the MCP protocol channel, so logs must
	// go to stderr — a single log line on stdout corrupts the stream.
	logDest := os.Stdout
	if *stdioMode {
		logDest = os.Stderr
	}
	logger := slog.New(slog.NewJSONHandler(logDest, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	// Tenant mode is HTTP only: there is no stdio client to
	// multiplex per-tenant backends for.
	if *cloudPath != "" && *stdioMode {
		logger.Error("-cloud and -stdio cannot be combined: tenant mode is HTTP only")
		os.Exit(1)
	}

	// Cloud mode reads the same file for listen/TLS/rate limits,
	// but api_keys and backends come from the store, so it loads
	// with the cloud validator; OSS mode requires both in the file.
	var gw *gateway.Gateway
	var cfg *config.Config
	var err error
	if *cloudPath != "" {
		cfg, err = config.LoadCloud(*configPath)
		if err != nil {
			logger.Error("failed to load config", "error", err)
			os.Exit(1)
		}
		var store cloud.Store
		gw, store, err = startCloud(cfg, logger, *configPath, *cloudPath)
		if err != nil {
			logger.Error("failed to start gateway", "error", err)
			os.Exit(1)
		}
		// The gateway never closes the store; close it after the
		// gateway on shutdown (defers run LIFO, so gw.Close runs
		// first).
		defer store.Close()
	} else {
		cfg, err = config.Load(*configPath)
		if err != nil {
			logger.Error("failed to load config", "error", err)
			os.Exit(1)
		}
		gw, err = gateway.New(cfg, logger, *configPath)
		if err != nil {
			logger.Error("failed to start gateway", "error", err)
			os.Exit(1)
		}
	}
	defer gw.Close()

	// Reload the config on SIGHUP — the operator's way to apply a
	// config change without an API key, an HTTP call, or a restart.
	// An invalid config is logged and ignored; the gateway keeps
	// serving the last good one. Works in both HTTP and stdio mode.
	reloadOnSIGHUP := make(chan os.Signal, 1)
	signal.Notify(reloadOnSIGHUP, syscall.SIGHUP)
	go func() {
		for range reloadOnSIGHUP {
			reloaded, requiresRestart, err := gw.ReloadFromFile()
			if err != nil {
				logger.Warn("SIGHUP config reload rejected", "error", err)
				continue
			}
			logger.Info("config reloaded via SIGHUP",
				"reloaded", reloaded, "requires_restart", requiresRestart)
		}
	}()

	if *stdioMode {
		logger.Info("mcpgate serving over stdio",
			"backends", len(cfg.Backends),
		)
		ctx, stop := signal.NotifyContext(context.Background(),
			syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := gw.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "stdio server error: %v\n", err)
			os.Exit(1)
		}
		logger.Info("mcpgate stopped")
		return
	}

	server := &http.Server{
		Addr:    cfg.Listen,
		Handler: gw,
		// SSE streams lift this deadline for themselves (see
		// serveStream): their lifetime is the backend's request
		// timeout, not the server's write timeout.
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
	}

	// Graceful shutdown on SIGINT / SIGTERM.
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-shutdown
		logger.Info("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()

	logger.Info("mcpgate listening",
		"addr", cfg.Listen,
		"tls", cfg.TLS != nil,
		"cloud", *cloudPath != "",
		"backends", len(cfg.Backends),
		"api_keys", len(cfg.APIKeys),
	)
	if err := serve(server, cfg); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
	logger.Info("mcpgate stopped")
}

// startCloud opens the tenant store and builds a cloud-mode gateway.
// The encryption key comes from MGK_ENC_KEY (never a file, never
// hardcoded); the operator key and tenant reload secret are optional
// env vars — empty means operator access is closed / the poke
// endpoint is disabled, with a warning logged at startup. The
// returned store belongs to the caller: close it after the gateway.
func startCloud(cfg *config.Config, logger *slog.Logger, configPath, dbPath string) (*gateway.Gateway, cloud.Store, error) {
	encKey, err := cloud.EncryptionKeyFromEnv()
	if err != nil {
		return nil, nil, err
	}
	store, err := cloud.Open(dbPath, encKey)
	if err != nil {
		return nil, nil, fmt.Errorf("cloud: open store: %w", err)
	}
	opts := gateway.CloudOptions{
		OperatorKey:        os.Getenv("MGK_OPERATOR_KEY"),
		TenantReloadSecret: os.Getenv("MGK_TENANT_RELOAD_SECRET"),
	}
	if opts.OperatorKey == "" {
		logger.Warn("MGK_OPERATOR_KEY is not set: /admin/* and /metrics are closed to everyone")
	}
	if opts.TenantReloadSecret == "" {
		logger.Warn("MGK_TENANT_RELOAD_SECRET is not set: POST /admin/tenants/reload is disabled (60s poll still refreshes)")
	}
	gw, err := gateway.NewCloud(cfg, logger, configPath, store, opts)
	if err != nil {
		_ = store.Close()
		return nil, nil, err
	}
	return gw, store, nil
}

// serve starts the gateway: plain HTTP unless TLS is configured, in
// which case the gateway terminates TLS itself with the configured
// certificate pair and minimum version.
func serve(server *http.Server, cfg *config.Config) error {
	if cfg.TLS == nil {
		return server.ListenAndServe()
	}
	server.TLSConfig = &tls.Config{MinVersion: cfg.TLS.MinTLSVersion()}
	return server.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile)
}
