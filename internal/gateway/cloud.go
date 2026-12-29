// Tenant (Cloud) mode for the gateway.
//
// In cloud mode the gateway serves many users from one SQLite store
// (see internal/cloud): each user registers remote MCP servers and
// gets API keys, and the gateway routes POST /mcp/{user}/{server} to
// that user's server only. The store is the source of truth; the
// gateway keeps a per-tenant backend registry in memory and refreshes
// it from the store on a poke (POST /admin/tenants/reload) and on a
// 60s poll backstop.
//
// Without the -cloud flag the gateway is exactly the OSS binary:
// YAML backends, YAML API keys, and the existing admin endpoints.
// Cloud mode never reads the YAML backends and never uses the YAML
// API keys for client auth — tenant keys come from the store.
package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/auth"
	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/breaker"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/metrics"
)

// defaultTenantPollInterval is how often the gateway re-reads tenants
// from the store without a poke (spec D1 backstop).
const defaultTenantPollInterval = 60 * time.Second

// tenantBreakerThreshold / tenantBreakerCooldown are the circuit
// breaker settings for tenant backends: the same values as the
// example OSS config (5 failures, 30s cooldown). Tenant servers get
// no active health checks and no response caching in M1.
const (
	tenantBreakerThreshold = 5
	tenantBreakerCooldown  = 30 * time.Second

	// Built-in loopback demo server (matches cmd/cloud's demoServerName
	// and defaultDemoServerURL). Only this exact server name + loopback
	// URL is permitted through the SSRF guard without enabling loopback
	// upstreams globally.
	demoEchoServerName = "demo-echo"
	demoEchoServerURL  = "http://127.0.0.1:9000"
	demoEchoDialAddr   = "127.0.0.1:9000"
)

func isDemoEchoServer(srv *cloud.Server) bool {
	return srv != nil && srv.Name == demoEchoServerName && srv.URL == demoEchoServerURL
}

func demoEchoDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr != demoEchoDialAddr {
		return nil, cloud.ErrSSRFBlocked
	}
	var d net.Dialer
	return d.DialContext(ctx, network, demoEchoDialAddr)
}

// CloudOptions carries the knobs for tenant mode.
type CloudOptions struct {
	// OperatorKey is the dedicated operator credential for /admin/*
	// and /metrics in cloud mode (MGK_OPERATOR_KEY). Empty disables
	// operator access entirely (fail closed): admin and metrics stay
	// closed to everyone, including tenant keys.
	OperatorKey string
	// TenantReloadSecret is the shared machine-local secret for
	// POST /admin/tenants/reload. Empty disables the poke endpoint
	// (the poll backstop still refreshes).
	TenantReloadSecret string
	// ReloadPollInterval is how often the gateway re-reads tenants
	// from the store as a backstop. Zero means the 60s default;
	// negative disables the poll (the poke endpoint still works).
	ReloadPollInterval time.Duration
	// SSRFLookup resolves upstream hostnames for the SSRF guard. Nil
	// means the default resolver. Tests inject a fake table.
	SSRFLookup cloud.LookupFunc
	// UsageFlushInterval is how often buffered usage is flushed to
	// the store. Zero means the 10s default; negative disables the
	// timer (the call-count trigger and Close still flush).
	UsageFlushInterval time.Duration
	// UsageFlushMaxCalls flushes as soon as this many tools/call
	// are buffered. Zero means the 1,000 default; negative disables
	// the count trigger.
	UsageFlushMaxCalls int
	// AllowLoopbackUpstreams permits loopback upstreams
	// (127.0.0.0/8, ::1) in the SSRF guard. Off by default: tenant
	// servers must be public. The operator enables it only for the
	// localhost demo server (Slice 4) and for local test stubs that
	// serve real HTTP backends on 127.0.0.1. It never permits RFC
	// 1918, CGNAT, or link-local addresses. Slice 4 may replace
	// this gateway-wide knob with a per-server demo flag.
	AllowLoopbackUpstreams bool
	// Now overrides the clock in cloud mode (defaults to time.Now).
	// Tests inject a fake clock to exercise health window expiry and
	// circuit breaker cooldown transitions.
	Now func() time.Time
}

// cloudSetup bundles the store and options for the shared constructor.
type cloudSetup struct {
	store cloud.Store
	opts  CloudOptions
}

// NewCloud builds a Gateway in tenant mode: the store is the tenant
// source of truth, and -cloud behaviour from the spec applies
// (path-based routing, key→owner enforcement, operator-only admin).
// The caller owns the store (it opened it and closes it); the gateway
// never closes it. configPath is the file POST /admin/reload re-reads;
// empty means reload is unavailable, as in OSS mode.
func NewCloud(cfg *config.Config, logger *slog.Logger, configPath string, store cloud.Store, opts CloudOptions) (*Gateway, error) {
	if store == nil {
		return nil, fmt.Errorf("cloud: store is nil")
	}
	return newCloudWithBackendFactory(cfg, logger, configPath, store, opts, backend.New)
}

func newCloudWithBackendFactory(cfg *config.Config, logger *slog.Logger, configPath string, store cloud.Store, opts CloudOptions, factory func(config.Backend) (backend.Backend, error)) (*Gateway, error) {
	return newGateway(cfg, logger, configPath, factory, &cloudSetup{store: store, opts: opts})
}

// tenantKey identifies one tenant backend: the user that owns it and
// the server name (unique per user, not globally).
type tenantKey struct {
	userID string
	server string
}

// parseTenantPath splits a /mcp/ path remainder into user and server.
// Exactly two non-empty segments; anything else is not a tenant path.
func parseTenantPath(rest string) (userID, server string, ok bool) {
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// authenticateCloudKey resolves the presented API key against the
// tenant store. It returns false when no key was presented, the hash
// is unknown, or the key is revoked — all three are 401, so the
// caller does not distinguish them (and neither does the log).
func (g *Gateway) authenticateCloudKey(r *http.Request) (*cloud.User, *cloud.APIKey, bool) {
	presented := auth.ExtractAPIKey(r)
	if presented == "" {
		return nil, nil, false
	}
	user, key, err := g.cloudStore.UserByKeyHash(r.Context(), cloud.HashAPIKey(presented))
	if err != nil || key.Revoked() {
		return nil, nil, false
	}
	return user, key, true
}

// cloudAPIKeyToConfig adapts a tenant key to the config.APIKey the
// request path already works with. Name is the key ID (opaque and
// unique per key — D5: the limiter is keyed by key id, not key name,
// because names are only unique per user). The rate limit comes from
// the user's current plan so plan upgrades/downgrades apply immediately
// to existing keys. The Key field is left empty: authentication already
// happened, and the value must not be carried further.
func cloudAPIKeyToConfig(user *cloud.User, key *cloud.APIKey) config.APIKey {
	planID := ""
	if user != nil {
		planID = user.Plan
	}
	plan := cloud.PlanFor(planID)
	rate := config.RateLimit{Rate: plan.RateRPS, Burst: plan.RateBurst}
	return config.APIKey{Name: key.ID, RateLimit: &rate}
}

// snapshotTenant returns one tenant backend's per-request snapshot,
// or false when the user has no server by that name.
func (g *Gateway) snapshotTenant(userID, serverName string) (backendSnapshot, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	st, ok := g.tenantBackends[tenantKey{userID: userID, server: serverName}]
	if !ok {
		return backendSnapshot{}, false
	}
	return backendSnapshot{
		cfg:      st.cfg,
		backend:  st.backend,
		breaker:  st.breaker,
		cache:    st.cache,
		health:   st.health,
		serverID: st.serverID,
		tracker:  st.tracker,
	}, true
}

// tenantBackendConfig converts a registered tenant server into the
// backend config the gateway builds a client from. Transport is
// always http in M1; the tool filter is the server's allow-list (an
// empty list exposes every tool, as in the OSS config).
func tenantBackendConfig(srv *cloud.Server) config.Backend {
	return config.Backend{
		Name:      srv.Name,
		Transport: "http",
		URL:       srv.URL,
		Auth: config.BackendAuth{
			Type:     srv.AuthType,
			Token:    srv.AuthToken,
			Username: srv.AuthUser,
			Password: srv.AuthPass,
		},
		Headers: srv.Headers,
		Timeout: config.Duration(time.Duration(srv.TimeoutMS) * time.Millisecond),
		ToolFilter: config.ToolFilter{
			Allow: srv.ToolFilter,
		},
		Breaker: config.BreakerConfig{
			FailureThreshold: tenantBreakerThreshold,
			Cooldown:         config.Duration(tenantBreakerCooldown),
		},
	}
}

// tenantFingerprint is a hash of the fields that define a tenant
// backend's connection: a refresh rebuilds the client only when it
// changes. The hash (not the raw fields) is stored, so backend
// tokens never sit in a map key.
func tenantFingerprint(srv *cloud.Server) string {
	headers := make([]string, 0, len(srv.Headers))
	for k, v := range srv.Headers {
		headers = append(headers, k+"="+v)
	}
	sort.Strings(headers)
	canonical := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%q\x00%q",
		srv.URL, srv.AuthType, srv.AuthToken, srv.AuthUser, srv.AuthPass,
		srv.TimeoutMS, srv.ToolFilter, headers)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// tenantNameInUseLocked reports whether any tenant backend still uses
// the server name. Callers must hold g.mu. Prometheus labels are
// backend-level only (spec D3), so same-named servers across tenants
// share one gauge series, and the series must not be deleted while
// another tenant still uses the name.
func (g *Gateway) tenantNameInUseLocked(server string) bool {
	for k := range g.tenantBackends {
		if k.server == server {
			return true
		}
	}
	return false
}

// refreshTenants re-reads every registered server from the store and
// reconciles the tenant backend map: new servers get a client,
// changed servers get a rebuilt client, removed servers are closed.
// Clients for new/changed servers are built before the swap, so a
// build failure skips that server (logged) instead of rejecting the
// whole refresh — and a failed rebuild leaves the old client serving.
// trigger is one of "startup", "poke", or "poll" for metrics.
// It returns the tenant backend count after the refresh.
func (g *Gateway) refreshTenants(ctx context.Context, trigger string) (int, error) {
	servers, err := g.cloudStore.AllServers(ctx)
	if err != nil {
		metrics.CloudTenantRefreshTotal.WithLabelValues(trigger, "error").Inc()
		return 0, err
	}
	desired := make(map[tenantKey]*cloud.Server, len(servers))
	for _, srv := range servers {
		switch srv.Transport {
		case "http", "":
			// M1 serves remote http servers only; "" is the
			// store's default, which means http.
		default:
			g.logger.Warn("tenant server skipped: unsupported transport",
				"tenant", srv.UserID, "server", srv.Name, "transport", srv.Transport)
			continue
		}
		if srv.AuthType != "" && srv.AuthType != "bearer" && srv.AuthType != "basic" {
			g.logger.Warn("tenant server skipped: unsupported auth type",
				"tenant", srv.UserID, "server", srv.Name, "auth_type", srv.AuthType)
			continue
		}
		// SSRF guard (Slice 3): a URL whose host is not public is
		// skipped with a warning, like any other bad server — one
		// bad server must not break the refresh or other tenants.
		// A DNS failure fails open here; the dial-time guard
		// (DialContext, below) re-checks at connection time.
		// Exception: the built-in loopback demo-echo server is
		// permitted only for its exact name and 127.0.0.1:9000 URL.
		if !isDemoEchoServer(srv) {
			if err := g.ssrfResolver.ValidateURL(ctx, srv.URL); err != nil {
				g.logger.Warn("tenant server skipped: SSRF guard rejected URL",
					"tenant", srv.UserID, "server", srv.Name, "error", err)
				continue
			}
		}
		desired[tenantKey{userID: srv.UserID, server: srv.Name}] = srv
	}
	// Build clients for new/changed servers outside the lock.
	g.mu.RLock()
	toBuild := make(map[tenantKey]config.Backend, len(desired))
	for k, srv := range desired {
		if fp, ok := g.tenantFingerprints[k]; !ok || fp != tenantFingerprint(srv) {
			bcfg := tenantBackendConfig(srv)
			// Dial-time SSRF guard: the backend dials the resolved
			// public IP directly, so a DNS rebinding between this
			// refresh and the connection cannot redirect it. For
			// the built-in demo-echo server, pin dialing strictly to
			// 127.0.0.1:9000 so no other loopback port is reachable.
			if isDemoEchoServer(srv) {
				bcfg.DialContext = demoEchoDialContext
			} else {
				bcfg.DialContext = g.ssrfResolver.DialContext
			}
			toBuild[k] = bcfg
		}
	}
	g.mu.RUnlock()
	built := make(map[tenantKey]backend.Backend, len(toBuild))
	for k, bcfg := range toBuild {
		be, err := g.newBackend(bcfg)
		if err != nil {
			g.logger.Warn("tenant backend build failed",
				"tenant", k.userID, "server", k.server, "error", err)
			continue
		}
		built[k] = be
	}
	// Swap under the write lock: drop removed/replaced backends,
	// install the newly built clients.
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, st := range g.tenantBackends {
		_, wanted := desired[k]
		_, rebuilding := built[k]
		if !wanted || rebuilding {
			if st.health != nil {
				st.health.Stop()
			}
			_ = st.backend.Close()
			delete(g.tenantBackends, k)
			delete(g.tenantFingerprints, k)
			if !wanted {
				metrics.CloudTenantBreakerState.DeleteLabelValues(k.userID, k.server)
			}
			if !g.tenantNameInUseLocked(k.server) {
				metrics.BreakerState.DeleteLabelValues(k.server)
				metrics.BackendHealth.DeleteLabelValues(k.server)
				metrics.EndpointsHealthy.DeleteLabelValues(k.server)
			}
		}
	}
	for k, be := range built {
		srv := desired[k]
		st := &backendState{
			cfg:      toBuild[k],
			backend:  be,
			breaker:  breaker.NewWithClock(tenantBreakerThreshold, tenantBreakerCooldown, g.now),
			cache:    g.newCacheStore(),
			serverID: srv.ID,
			tracker:  newTenantHealthTracker(),
		}
		g.tenantBackends[k] = st
		g.tenantFingerprints[k] = tenantFingerprint(srv)
		metrics.BreakerState.WithLabelValues(k.server).Set(0)
	}
	metrics.CloudTenantBackends.Set(float64(len(g.tenantBackends)))
	g.syncTenantBreakerMetricsLocked()
	metrics.CloudTenantRefreshTotal.WithLabelValues(trigger, "ok").Inc()
	return len(g.tenantBackends), nil
}

// tenantPollLoop re-reads tenants on a ticker until the gateway
// closes. A refresh failure is logged, not fatal: the next tick
// retries.
func (g *Gateway) tenantPollLoop() {
	interval := g.tenantPollInterval
	if interval <= 0 {
		interval = defaultTenantPollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-g.tenantStop:
			return
		case <-ticker.C:
			if _, err := g.refreshTenants(context.Background(), "poll"); err != nil {
				g.logger.Warn("tenant refresh failed", "error", err)
			}
		}
	}
}

// isLoopbackAddr reports whether addr (a RemoteAddr host:port) is a
// loopback address. The tenant reload endpoint is machine-local, so
// only loopback sources may poke it.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// handleTenantReload re-reads the tenant registry from the store on
// demand, so the control plane can make a new server serve without a
// gateway restart. POST only, localhost-only, and authenticated with
// the shared machine-local secret (X-Tenant-Reload-Secret). A
// non-loopback source gets 403 even with the right secret; a missing
// or wrong secret gets 401. When no secret is configured the endpoint
// is disabled (503) — the poll backstop still refreshes.
//
//	POST /admin/tenants/reload → 200 {"status":"ok","tenant_backends":N}
func (g *Gateway) handleTenantReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !isLoopbackAddr(r.RemoteAddr) {
		http.Error(w, "tenant reload is localhost-only", http.StatusForbidden)
		return
	}
	if g.tenantReloadSecret == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"tenant reload is not configured"}` + "\n"))
		return
	}
	if subtle.ConstantTimeCompare(
		[]byte(r.Header.Get("X-Tenant-Reload-Secret")),
		[]byte(g.tenantReloadSecret),
	) != 1 {
		http.Error(w, "missing or invalid reload secret", http.StatusUnauthorized)
		return
	}
	n, err := g.refreshTenants(r.Context(), "poke")
	if err != nil {
		g.logger.Warn("tenant reload failed", "error", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": fmt.Sprintf("%v", err)})
		return
	}
	g.logger.Info("tenants reloaded", "tenant_backends", n)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":          "ok",
		"tenant_backends": n,
	})
}

// authenticateOperator checks the presented key against the operator
// key in constant time. An empty operator key means no operator
// access at all (fail closed): admin and metrics stay closed.
func (g *Gateway) authenticateOperator(r *http.Request) bool {
	if g.operatorKey == "" {
		return false
	}
	presented := auth.ExtractAPIKey(r)
	if presented == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(g.operatorKey)) == 1
}

// operatorOnly wraps h so only the operator key reaches it (cloud
// mode); any other caller gets 401.
func (g *Gateway) operatorOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !g.authenticateOperator(r) {
			http.Error(w, "missing or invalid operator key", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// Gatekeeper confirmation header, CostGate budget warning headers, and
// JSON-RPC error codes for per-key tool policies and budgets in cloud mode.
const (
	ConfirmHeader                    = "X-Mcpgate-Confirm"
	BudgetWarningHeader              = "X-Mcpgate-Budget-Warning"
	BudgetStatusHeader               = "X-Mcpgate-Budget-Status"
	JSONRPCErrorPolicyDenied         = -32003
	JSONRPCErrorConfirmationRequired = -32004
	JSONRPCErrorBudgetExceeded       = -32005
)

func requestConfirmed(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get(ConfirmHeader)), "true")
}

func (g *Gateway) appendPolicyReceipt(w http.ResponseWriter, r *http.Request, log *slog.Logger, key *cloud.APIKey, serverName, tool string, decision cloud.PolicyDecision, rule string, ts time.Time, id any) bool {
	if _, err := g.cloudStore.AppendReceipt(r.Context(), &cloud.Receipt{
		UserID:    key.UserID,
		KeyID:     key.ID,
		Server:    serverName,
		Tool:      tool,
		Decision:  decision,
		Rule:      rule,
		Timestamp: ts,
	}); err != nil {
		log.Error("append policy receipt failed", "tool", tool, "decision", decision, "error", err)
		writeRPCError(w, http.StatusInternalServerError, id, -32603, "failed to record policy receipt")
		return false
	}
	return true
}

// enforceCloudToolPolicy evaluates the API key's tool policy and (when
// configured) CostGate spend budget for a cloud-mode tools/call, appends an
// evidence receipt to the hash-chained audit log, and writes the JSON-RPC
// error response if blocked. Returns true if the call is allowed to proceed.
// When no budget is configured on the key, behavior is identical to policy-only
// enforcement.
func (g *Gateway) enforceCloudToolPolicy(w http.ResponseWriter, r *http.Request, log *slog.Logger, key *cloud.APIKey, serverName, tool string, id any) bool {
	res := key.Policy.Evaluate(tool, requestConfirmed(r))

	if res.Decision != cloud.DecisionAllow {
		if !g.appendPolicyReceipt(w, r, log, key, serverName, tool, res.Decision, res.Rule, g.now(), id) {
			return false
		}
		if res.Decision == cloud.DecisionConfirm {
			metrics.RequestsTotal.WithLabelValues(serverName, "tools/call", "rejected").Inc()
			log.Info("request rejected", "reason", "confirmation_required", "tool", tool, "rule", res.Rule)
			writeRPCError(w, http.StatusForbidden, id, JSONRPCErrorConfirmationRequired,
				fmt.Sprintf("confirmation required for tool %q (rule: %s): retry with header %s: true", tool, res.Rule, ConfirmHeader))
			return false
		}
		metrics.RequestsTotal.WithLabelValues(serverName, "tools/call", "rejected").Inc()
		log.Info("request rejected", "reason", "policy_denied", "tool", tool, "rule", res.Rule)
		writeRPCError(w, http.StatusForbidden, id, JSONRPCErrorPolicyDenied,
			fmt.Sprintf("policy denied tool %q (rule: %s)", tool, res.Rule))
		return false
	}

	// Fast path: no budget configured -> zero behavior change.
	if key.Budget.IsEmpty() {
		return g.appendPolicyReceipt(w, r, log, key, serverName, tool, res.Decision, res.Rule, g.now(), id)
	}

	// CostGate budget enforcement: serialize check + receipt + spend recording
	// and read the clock inside the lock so concurrent requests cannot race
	// past a hard cap or skew UTC day/receipt ordering.
	g.budgetMu.Lock()
	defer g.budgetMu.Unlock()

	now := g.now()
	spend, err := g.cloudStore.KeyBudgetSpend(r.Context(), key.ID, now)
	if err != nil {
		log.Error("load key budget spend failed", "tool", tool, "error", err)
		writeRPCError(w, http.StatusInternalServerError, id, -32603, "failed to evaluate budget")
		return false
	}
	bres := key.Budget.Evaluate(spend, tool)

	receiptDecision := res.Decision
	receiptRule := res.Rule
	if bres.Decision == cloud.DecisionBudgetDeny || bres.Decision == cloud.DecisionBudgetWarn {
		receiptDecision = bres.Decision
		receiptRule = bres.Rule
	}

	if !g.appendPolicyReceipt(w, r, log, key, serverName, tool, receiptDecision, receiptRule, now, id) {
		return false
	}

	if bres.Decision == cloud.DecisionBudgetDeny {
		metrics.RequestsTotal.WithLabelValues(serverName, "tools/call", "rejected").Inc()
		w.Header().Set(BudgetStatusHeader, "exceeded")
		log.Info("request rejected", "reason", "budget_exceeded", "tool", tool, "cap", bres.Cap, "rule", bres.Rule)
		writeRPCError(w, http.StatusTooManyRequests, id, JSONRPCErrorBudgetExceeded,
			fmt.Sprintf("budget exceeded for tool %q: %s", tool, bres.Message))
		return false
	}

	if err := g.cloudStore.RecordKeyBudgetSpend(r.Context(), key.ID, key.UserID, now, 1, bres.CostMicros); err != nil {
		log.Error("record key budget spend failed", "tool", tool, "error", err)
		writeRPCError(w, http.StatusInternalServerError, id, -32603, "failed to record budget spend")
		return false
	}
	if bres.Decision == cloud.DecisionBudgetWarn {
		w.Header().Set(BudgetStatusHeader, "warning")
		w.Header().Set(BudgetWarningHeader, bres.Message)
		log.Info("budget warning threshold reached", "tool", tool, "cap", bres.Cap, "rule", bres.Rule)
	}
	return true
}
