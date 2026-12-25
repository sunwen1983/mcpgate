// Command cloud is the mcpgate Cloud control plane (M1).
//
// It serves GitHub OAuth login, dashboard sessions, a minimal
// server-rendered dashboard, the /api/v1/* JSON API for servers, API
// keys, and usage, and the one-click demo server registration. It
// shares the SQLite tenant store with cmd/mcpgate -cloud and pokes the
// local gateway's /admin/tenants/reload endpoint after mutations.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

func main() {
	dbPath := flag.String("db", "", "path to the SQLite tenant store (shared with mcpgate -cloud)")
	addr := flag.String("addr", ":8081", "listen address for the control plane")
	gatewayPokeURL := flag.String("gateway-poke-url", "http://127.0.0.1:8080/admin/tenants/reload", "local gateway tenant reload endpoint")
	gatewayHealthURL := flag.String("gateway-health-url", defaultGatewayHealthURL, "local gateway tenant health endpoint")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	if *dbPath == "" {
		logger.Error("-db flag is required")
		os.Exit(1)
	}

	encKey, err := cloud.EncryptionKeyFromEnv()
	if err != nil {
		logger.Error("failed to load encryption key", "error", err)
		os.Exit(1)
	}

	store, err := cloud.Open(*dbPath, encKey)
	if err != nil {
		logger.Error("failed to open tenant store", "error", err)
		os.Exit(1)
	}
	defer store.Close()

	opts := Options{
		Logger:                logger,
		GitHubClientID:        os.Getenv("MGK_GITHUB_CLIENT_ID"),
		GitHubClientSecret:    os.Getenv("MGK_GITHUB_CLIENT_SECRET"),
		OAuthCallbackURL:      os.Getenv("MGK_OAUTH_CALLBACK_URL"),
		GatewayPokeURL:        *gatewayPokeURL,
		GatewayHealthURL:      *gatewayHealthURL,
		TenantReloadSecret:    os.Getenv("MGK_TENANT_RELOAD_SECRET"),
		PublicBaseURL:         os.Getenv("MGK_PUBLIC_BASE_URL"),
		OperatorWebhookURL:    os.Getenv("MGK_OPERATOR_WEBHOOK_URL"),
		OperatorWebhookFormat: os.Getenv("MGK_OPERATOR_WEBHOOK_FORMAT"),
		OperatorKey:           os.Getenv("MGK_OPERATOR_KEY"),
		OperatorGitHubIDs:     os.Getenv("MGK_OPERATOR_GITHUB_IDS"),
		StripeSecretKey:       os.Getenv("STRIPE_SECRET_KEY"),
		StripeWebhookSecret:   os.Getenv("STRIPE_WEBHOOK_SECRET"),
		StripePriceProMonthly: os.Getenv("STRIPE_PRICE_PRO_MONTHLY"),
		StripePriceProYearly:  os.Getenv("STRIPE_PRICE_PRO_YEARLY"),
	}
	if opts.GitHubClientID == "" || opts.GitHubClientSecret == "" || opts.OAuthCallbackURL == "" {
		logger.Warn("GitHub OAuth env vars incomplete: /auth/github/* will return 503")
	}
	if opts.TenantReloadSecret == "" {
		logger.Warn("MGK_TENANT_RELOAD_SECRET is not set: gateway reload pokes are disabled (60s poll still refreshes)")
	}
	if opts.StripeSecretKey == "" {
		logger.Info("STRIPE_SECRET_KEY is not set: billing checkout and portal are disabled")
	}

	handler := NewServer(store, opts)
	stopBackground := handler.StartBackground(context.Background())
	defer stopBackground()

	httpServer := &http.Server{
		Addr:         *addr,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-shutdown
		logger.Info("shutting down cloud control plane")
		stopBackground()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
	}()

	logger.Info("mcpgate cloud control plane listening", "addr", *addr)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
	logger.Info("mcpgate cloud control plane stopped")
}
