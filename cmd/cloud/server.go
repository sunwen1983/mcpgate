package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

const (
	sessionCookieName    = "mgk_session"
	oauthStateCookieName = "mgk_oauth_state"
	defaultSessionTTL    = 7 * 24 * time.Hour
	defaultDemoServerURL = "http://127.0.0.1:9000"
	demoServerName       = "demo-echo"
	maxJSONBodyBytes     = 64 * 1024
)

// Options configures the cloud control-plane HTTP server.
type Options struct {
	Logger *slog.Logger

	// GitHub OAuth settings from env (MGK_GITHUB_CLIENT_ID,
	// MGK_GITHUB_CLIENT_SECRET, MGK_OAUTH_CALLBACK_URL). Missing any
	// value causes login/callback routes to fail closed with 503.
	GitHubClientID     string
	GitHubClientSecret string
	OAuthCallbackURL   string
	// OAuthEndpoint overrides github.Endpoint (used in tests).
	OAuthEndpoint oauth2.Endpoint
	// GitHubAPIBaseURL overrides https://api.github.com (used in tests).
	GitHubAPIBaseURL string
	// HTTPClient is used for OAuth exchanges, GitHub user lookups, and
	// gateway reload pokes.
	HTTPClient *http.Client

	// Gateway reload poke endpoint, health snapshot endpoint (default
	// http://127.0.0.1:8080/admin/tenants/health), proxy origin (derived from
	// GatewayPokeURL or default http://127.0.0.1:8080), and shared machine-local secret.
	GatewayPokeURL     string
	GatewayHealthURL   string
	GatewayProxyURL    string
	TenantReloadSecret string

	// DemoServerURL is the operator-configured loopback URL for the
	// one-click demo echo backend (default http://127.0.0.1:9000).
	DemoServerURL string
	// PublicBaseURL is the optional public gateway origin shown in the
	// dashboard (e.g. https://mcpgate.fly.dev).
	PublicBaseURL string

	// SSRFLookup overrides DNS resolution in cloud.ValidateUpstreamURL.
	SSRFLookup cloud.LookupFunc

	SessionTTL          time.Duration
	AuthRateLimitMax    int
	AuthRateLimitWindow time.Duration

	// Now overrides the clock (default time.Now).
	Now func() time.Time

	// PruneInterval is how often the daily usage retention pruner checks
	// whether the UTC day has changed. Zero means the 1h default; negative
	// disables the background pruner loop.
	PruneInterval time.Duration

	// AlertInterval is how often the alert evaluator runs a tick. Zero means
	// the 60s default; negative disables the background evaluator loop.
	AlertInterval time.Duration

	// WebhookTransport optionally overrides the outbound HTTP transport used
	// by the alert webhook sender (tests only; nil uses cloud.SSRFResolver).
	WebhookTransport *http.Transport

	// OperatorWebhookURL and OperatorWebhookFormat configure the optional
	// operator alert webhook from env (MGK_OPERATOR_WEBHOOK_URL and
	// MGK_OPERATOR_WEBHOOK_FORMAT, default "json"). The URL is a secret and
	// must never be logged or returned in any response.
	OperatorWebhookURL    string
	OperatorWebhookFormat string

	// OperatorKey is the shared operator API secret from env
	// (MGK_OPERATOR_KEY). Empty disables key auth (fail closed). Must never
	// be logged or returned in any response.
	OperatorKey string
	// OperatorGitHubIDs is a comma-separated list of numeric GitHub user IDs
	// from env (MGK_OPERATOR_GITHUB_IDS) allowed to access operator routes
	// via a GitHub session. Empty disables operator session auth (fail closed).
	OperatorGitHubIDs string

	// Stripe billing settings from env (STRIPE_SECRET_KEY,
	// STRIPE_WEBHOOK_SECRET, STRIPE_PRICE_PRO_MONTHLY,
	// STRIPE_PRICE_PRO_YEARLY). When unset, billing endpoints return 503
	// cleanly and the dashboard hides checkout buttons.
	StripeSecretKey       string
	StripeWebhookSecret   string
	StripePriceProMonthly string
	StripePriceProYearly  string
	// StripeAPIBaseURL overrides https://api.stripe.com (tests only).
	StripeAPIBaseURL string
}

// Server is the mcpgate Cloud control plane HTTP handler.
type Server struct {
	store              cloud.Store
	logger             *slog.Logger
	oauthCfg           *oauth2.Config
	githubAPIBaseURL   string
	httpClient         *http.Client
	gatewayPokeURL     string
	gatewayHealthURL   string
	gatewayProxyURL    *url.URL
	tenantReloadSecret string
	operatorKey        string
	operatorGitHubIDs  map[int64]struct{}
	demoServerURL      string
	publicBaseURL      string
	ssrfLookup         cloud.LookupFunc
	sessionTTL         time.Duration
	authLimiter        *ipRateLimiter
	testChannelLimiter *ipRateLimiter
	webhookSender      *webhookSender
	billing            *stripeClient
	pruner             *usagePruner
	evaluator          *alertEvaluator
	now                func() time.Time
	mux                *http.ServeMux
}

// NewServer constructs the control-plane HTTP handler backed by store.
func NewServer(store cloud.Store, opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	sessionTTL := opts.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	demoURL := opts.DemoServerURL
	if demoURL == "" {
		demoURL = defaultDemoServerURL
	}
	healthURL := opts.GatewayHealthURL
	if healthURL == "" {
		healthURL = defaultGatewayHealthURL
	}
	ghAPI := strings.TrimRight(opts.GitHubAPIBaseURL, "/")
	if ghAPI == "" {
		ghAPI = "https://api.github.com"
	}

	var oauthCfg *oauth2.Config
	if opts.GitHubClientID != "" && opts.GitHubClientSecret != "" && opts.OAuthCallbackURL != "" {
		ep := opts.OAuthEndpoint
		if ep.AuthURL == "" && ep.TokenURL == "" {
			ep = github.Endpoint
		}
		oauthCfg = &oauth2.Config{
			ClientID:     opts.GitHubClientID,
			ClientSecret: opts.GitHubClientSecret,
			RedirectURL:  opts.OAuthCallbackURL,
			Endpoint:     ep,
			Scopes:       []string{"read:user"},
		}
	}

	s := &Server{
		store:              store,
		logger:             logger,
		oauthCfg:           oauthCfg,
		githubAPIBaseURL:   ghAPI,
		httpClient:         httpClient,
		gatewayPokeURL:     opts.GatewayPokeURL,
		gatewayHealthURL:   healthURL,
		gatewayProxyURL:    resolveGatewayProxyURL(opts.GatewayProxyURL, opts.GatewayPokeURL, logger),
		tenantReloadSecret: opts.TenantReloadSecret,
		operatorKey:        opts.OperatorKey,
		operatorGitHubIDs:  parseOperatorGitHubIDs(opts.OperatorGitHubIDs, logger),
		demoServerURL:      demoURL,
		publicBaseURL:      strings.TrimRight(opts.PublicBaseURL, "/"),
		ssrfLookup:         opts.SSRFLookup,
		sessionTTL:         sessionTTL,
		authLimiter:        newIPRateLimiter(opts.AuthRateLimitMax, opts.AuthRateLimitWindow, nowFn),
		testChannelLimiter: newIPRateLimiter(alertChannelTestRateLimitMax, alertChannelTestRateLimitWindow, nowFn),
		webhookSender:      newWebhookSender(opts.SSRFLookup, nowFn, opts.WebhookTransport, webhookTimeout),
		billing:            newStripeClient(opts, httpClient),
		pruner:             newUsagePruner(store, logger, nowFn, opts.PruneInterval),
		now:                nowFn,
		mux:                http.NewServeMux(),
	}
	deliverer := newAlertDeliverer(
		store,
		s.webhookSender,
		logger,
		s.publicBaseURL,
		opts.OperatorWebhookURL,
		opts.OperatorWebhookFormat,
	)
	s.evaluator = newAlertEvaluator(store, logger, nowFn, opts.AlertInterval, func(ctx context.Context) *gatewayHealthSnapshot {
		return s.fetchGatewayHealthWithTimeout(ctx, alertHealthTimeout)
	}, deliverer)
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	// Liveness probe (no auth, works even without OAuth env).
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)

	// Same-origin MCP gateway proxy (all methods; gateway enforces API-key auth).
	s.mux.Handle("/mcp/", s.gatewayProxyHandler())

	// Login & OAuth routes.
	s.mux.HandleFunc("GET /login", s.handleLoginPage)
	s.mux.HandleFunc("GET /auth/github/login", s.handleGitHubLogin)
	s.mux.HandleFunc("GET /auth/github/callback", s.handleGitHubCallback)
	s.mux.HandleFunc("GET /auth/logout", s.handleLogout)
	s.mux.HandleFunc("POST /auth/logout", s.handleLogout)

	// Server-rendered dashboard (session required -> redirect to /login).
	s.mux.HandleFunc("GET /{$}", s.handleDashboard)
	s.mux.HandleFunc("GET /dashboard", s.handleDashboard)

	// JSON API v1 (session required -> 401).
	s.mux.HandleFunc("GET /api/v1/servers", s.requireAPISession(s.handleListServers))
	s.mux.HandleFunc("POST /api/v1/servers", s.requireAPISession(s.handleCreateServer))
	s.mux.HandleFunc("POST /api/v1/servers/demo", s.requireAPISession(s.handleCreateDemoServer))
	s.mux.HandleFunc("PUT /api/v1/servers/{id}", s.requireAPISession(s.handleUpdateServer))
	s.mux.HandleFunc("DELETE /api/v1/servers/{id}", s.requireAPISession(s.handleDeleteServer))

	s.mux.HandleFunc("GET /api/v1/keys", s.requireAPISession(s.handleListKeys))
	s.mux.HandleFunc("POST /api/v1/keys", s.requireAPISession(s.handleCreateKey))
	s.mux.HandleFunc("POST /api/v1/keys/{id}/roll", s.requireAPISession(s.handleRollKey))
	s.mux.HandleFunc("POST /api/v1/keys/{id}/revoke", s.requireAPISession(s.handleRevokeKey))
	s.mux.HandleFunc("GET /api/v1/keys/{id}/policy", s.requireAPISession(s.handleGetKeyPolicy))
	s.mux.HandleFunc("PUT /api/v1/keys/{id}/policy", s.requireAPISession(s.handlePutKeyPolicy))
	s.mux.HandleFunc("GET /api/v1/keys/{id}/budget", s.requireAPISession(s.handleGetKeyBudget))
	s.mux.HandleFunc("PUT /api/v1/keys/{id}/budget", s.requireAPISession(s.handlePutKeyBudget))
	s.mux.HandleFunc("GET /api/v1/budgets", s.requireAPISession(s.handleListBudgets))
	s.mux.HandleFunc("GET /api/v1/keys/{id}/secret-policy", s.requireAPISession(s.handleGetKeySecretPolicy))
	s.mux.HandleFunc("PUT /api/v1/keys/{id}/secret-policy", s.requireAPISession(s.handlePutKeySecretPolicy))
	s.mux.HandleFunc("GET /api/v1/secret-events", s.requireAPISession(s.handleListSecretEvents))

	s.mux.HandleFunc("GET /api/v1/receipts", s.requireAPISession(s.handleListReceipts))

	s.mux.HandleFunc("GET /api/v1/usage", s.requireAPISession(s.handleUsage))
	s.mux.HandleFunc("GET /api/v1/usage/servers", s.requireAPISession(s.handleUsageServers))
	s.mux.HandleFunc("GET /api/v1/usage/keys", s.requireAPISession(s.handleUsageKeys))

	s.mux.HandleFunc("GET /api/v1/alerts", s.requireAPISession(s.handleListAlerts))
	s.mux.HandleFunc("POST /api/v1/alerts/{id}/ack", s.requireAPISession(s.handleAckAlert))

	s.mux.HandleFunc("GET /api/v1/alert-channel", s.requireAPISession(s.handleGetAlertChannel))
	s.mux.HandleFunc("PUT /api/v1/alert-channel", s.requireAPISession(s.handlePutAlertChannel))
	s.mux.HandleFunc("DELETE /api/v1/alert-channel", s.requireAPISession(s.handleDeleteAlertChannel))
	s.mux.HandleFunc("POST /api/v1/alert-channel/test", s.requireAPISession(s.handleTestAlertChannel))

	// Stripe billing (checkout/portal require session; webhook verifies Stripe-Signature).
	s.mux.HandleFunc("POST /api/v1/billing/checkout", s.requireAPISession(s.handleBillingCheckout))
	s.mux.HandleFunc("POST /api/v1/billing/portal", s.requireAPISession(s.handleBillingPortal))
	s.mux.HandleFunc("POST /api/v1/billing/webhook", s.handleBillingWebhook)

	// Operator HTML page (Slice D17; allowlisted GitHub session only).
	s.mux.HandleFunc("GET /operator", s.requireOperatorPage(s.handleOperatorPage))

	// Operator JSON API (Slice D16; read-only, all routes behind requireOperator).
	s.mux.HandleFunc("GET /api/v1/operator/summary", s.requireOperator(s.handleOperatorSummary))
	s.mux.HandleFunc("GET /api/v1/operator/tenants", s.requireOperator(s.handleOperatorTenants))
	s.mux.HandleFunc("GET /api/v1/operator/tenants/{user_id}", s.requireOperator(s.handleOperatorTenantDetail))
	s.mux.HandleFunc("GET /api/v1/operator/health", s.requireOperator(s.handleOperatorHealth))
	s.mux.HandleFunc("GET /api/v1/operator/alerts", s.requireOperator(s.handleOperatorAlerts))
	s.mux.HandleFunc("GET /api/v1/operator/abuse", s.requireOperator(s.handleOperatorAbuse))
	s.mux.HandleFunc("/api/v1/operator/", s.requireOperator(s.handleOperatorAPIFallback))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) authenticateSession(r *http.Request) (*cloud.User, *cloud.Session, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil, nil, false
	}
	ctx := r.Context()
	sess, err := s.store.SessionByID(ctx, c.Value)
	if err != nil {
		return nil, nil, false
	}
	if s.now().After(sess.ExpiresAt) {
		_ = s.store.DeleteSession(ctx, sess.ID)
		return nil, nil, false
	}
	user, err := s.store.UserByID(ctx, sess.UserID)
	if err != nil {
		return nil, nil, false
	}
	return user, sess, true
}

func (s *Server) requireAPISession(next func(http.ResponseWriter, *http.Request, *cloud.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, _, ok := s.authenticateSession(r)
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r, user)
	}
}

// pokeGateway notifies the local gateway to refresh its tenant registry.
// Failure is logged and non-fatal: the gateway's 60s poll is the backstop.
// The reload secret is never logged.
func (s *Server) pokeGateway(ctx context.Context) {
	if s.gatewayPokeURL == "" || s.tenantReloadSecret == "" {
		return
	}
	pokeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pokeCtx, http.MethodPost, s.gatewayPokeURL, nil)
	if err != nil {
		s.logger.Warn("gateway reload poke request build failed", "error", err)
		return
	}
	req.Header.Set("X-Tenant-Reload-Secret", s.tenantReloadSecret)
	resp, err := s.httpClient.Do(req)
	if err != nil {
		s.logger.Warn("gateway reload poke failed", "error", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		s.logger.Warn("gateway reload poke returned error status", "status", resp.StatusCode)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}
