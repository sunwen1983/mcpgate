// Package gateway is the HTTP front door of mcpgate.
//
// Request flow for POST /mcp/{backend}:
//
//  1. Authenticate the client (X-API-Key or Bearer token).
//  2. Enforce the per-key token-bucket rate limit (429 on exhaustion).
//  3. Look up the backend; unknown backends get a JSON-RPC -32601 error.
//  4. Enforce the backend's tool filter and per-tool authorization:
//     tools/call for a filtered or scope-gated tool is rejected with a
//     JSON-RPC -32602 error and never reaches the backend. tools/list
//     responses hide tools the client may not call.
//  5. Check the breaker; an open breaker fails fast with 503. Check
//     the health prober too: a backend marked unhealthy by active
//     health checks fails fast the same way.
//  6. Check the response cache (tools/list, and tools/call for explicitly
//     cacheable tools). Hits return X-Cache: HIT. tools/list responses
//     are filtered on the way out, on both paths. Clients that asked
//     for SSE skip the cache: a live stream is not a snapshot.
//  7. Forward the JSON-RPC request to the backend, record metrics, and
//     update the breaker. Cacheable responses are stored. A client
//     that sent Accept: text/event-stream gets the backend's SSE
//     events relayed live instead of a single JSON response (see
//     serveStream); backends that cannot stream (stdio) answer with
//     one SSE event carrying the single response.
//
// Notifications (messages without an id) take a shorter path: after
// authentication, rate limiting, and the breaker check, they are forwarded
// fire-and-forget and the client gets 202 Accepted. The client asked for
// acceptance, not delivery confirmation, so forward failures are logged
// and counted in metrics but never surfaced to the client.
//
// The gateway also serves GET /healthz and GET /metrics (Prometheus), plus
// GET /readyz (readiness: per-backend breaker state and health-check state,
// with pooled-endpoint rotation state for operators; 503 when no backend
// can serve) and admin endpoints: POST
// /admin/cache/invalidate[/{backend}] clears backend response caches on
// demand, POST /admin/reload re-reads the config file and applies the
// reloadable parts live, GET /admin/status reports runtime state, and
// GET /admin/stats reports per-backend and per-key traffic counters —
// all API-key authenticated. GET /admin/console serves the embedded
// web console page (no data in the shell; it calls the admin endpoints
// with a key the operator pastes in).
//
// In cloud (tenant) mode, built by NewCloud and enabled with the
// -cloud flag, the gateway serves many users from a SQLite store
// (see internal/cloud): POST /mcp/{user}/{server} routes to that
// user's server, authenticated by a tenant API key that must belong
// to the user in the path. Admin and /metrics accept only the
// operator key; /healthz and /readyz stay public. The tenant
// registry refreshes from the store on POST /admin/tenants/reload
// (localhost-only, shared secret) and on a 60s poll backstop.
// API key values, backend credentials, and MCP session IDs
// (Mcp-Session-Id) are never logged; logs carry only the key name and
// backend name.
package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"

	"github.com/sunwen1983/mcpgate/internal/auth"
	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/breaker"
	"github.com/sunwen1983/mcpgate/internal/cache"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/health"
	"github.com/sunwen1983/mcpgate/internal/metrics"
	"github.com/sunwen1983/mcpgate/internal/ratelimit"
	"github.com/sunwen1983/mcpgate/internal/transform"
)

// jsonRPCErrorCodeForBackendFailure is the JSON-RPC error code returned
// when the gateway cannot reach the backend at all.
const jsonRPCErrorCodeBackendFailure = -32000

// backendState bundles everything the gateway holds per backend.
type backendState struct {
	cfg     config.Backend
	backend backend.Backend
	breaker *breaker.Breaker
	// cache is the response cache for this backend: shared across
	// replicas via Redis when one is configured, in-process otherwise.
	cache cache.Store
	// health is nil when the backend has no health checks configured
	// (health_check.interval is zero).
	health *health.Checker
	// serverID is the Slice 1 store id of a tenant server. Empty for
	// OSS backends; the usage recorder keys its rows by it.
	serverID string
	// tracker holds in-memory 5-minute health counters for a tenant
	// backend (spec DA-2). Nil for OSS backends.
	tracker *tenantHealthTracker
}

type cachedLimiter struct {
	limiter rateLimiter
	rate    float64
	burst   int
}

// rateLimiter is the Allow contract shared by the in-process limiter
// and the Redis-backed limiter, so the gateway can hold either.
type rateLimiter interface {
	Allow(key string) bool
}

// Gateway is an http.Handler for the MCP proxy.
type Gateway struct {
	// mu guards cfg, auth, configPath, loadedAt, and each backendState's
	// cfg, breaker, and health: a config reload swaps them under the
	// write lock, while request handling snapshots them under the read
	// lock so one request never mixes old and new settings. The
	// backend client and cache store never change after startup, so
	// their pointers are stable without the lock. In cloud mode mu
	// also guards the tenant registry maps (tenantBackends,
	// tenantFingerprints); a tenant refresh swaps clients under the
	// write lock the same way a reload does.
	mu         sync.RWMutex
	cfg        *config.Config
	configPath string
	startedAt  time.Time
	loadedAt   time.Time
	auth       *auth.Authenticator
	// oidc and oauth are retained so a config reload can rebuild the
	// authenticator with the same verifier/introspector instead of
	// dropping the JWKS and introspection caches.
	oidc       *auth.Verifier
	oauth      *auth.Introspector
	limiters   map[string]cachedLimiter // key name -> limiter + configured rate/burst
	limitersMu sync.Mutex
	// keyTraffic tallies authenticated requests per API key name for
	// the web console (/admin/stats); names only, never key values.
	keyTraffic *keyTrafficTracker
	// toolsChangedMu guards onToolsChanged.
	toolsChangedMu sync.Mutex
	// onToolsChanged, when set, is called after a config reload that
	// changes the visible tool list (see configDiff.listChanged).
	// The stdio transport registers a sender that writes
	// notifications/tools/list_changed to its client; the HTTP
	// transport registers none — it holds no persistent client
	// connection to push to, so HTTP clients learn the new list on
	// their next tools/list.
	onToolsChanged func()
	// Cloud (tenant) mode: set only by NewCloud. Without it the
	// gateway is exactly the OSS binary: YAML backends, YAML API
	// keys, public /metrics. The store belongs to the caller (it
	// opened it and closes it); the gateway never closes it.
	cloudMode          bool
	cloudStore         cloud.Store
	operatorKey        string
	tenantReloadSecret string
	tenantPollInterval time.Duration
	tenantStop         chan struct{}
	tenantStopOnce     sync.Once
	tenantBackends     map[tenantKey]*backendState
	tenantFingerprints map[tenantKey]string
	// ssrfResolver is the cloud-mode SSRF guard: it validates
	// upstream URLs at refresh time and enforces the public-IP rule
	// at dial time. Nil in OSS mode.
	ssrfResolver *cloud.SSRFResolver
	// usageRecorder buffers usage rows and flushes them to the
	// store, and answers quota checks from memory. Nil in OSS mode.
	usageRecorder *usageRecorder
	// budgetMu serializes per-key CostGate spend check + record in cloud
	// mode so concurrent calls cannot race past a hard cap.
	budgetMu sync.Mutex
	// redisClient is nil when Redis is not configured or was
	// unreachable at startup; limiters then fall back to in-process.
	redisClient *redis.Client
	backends    map[string]*backendState
	handler     http.Handler
	logger      *slog.Logger
	now         func() time.Time
	newBackend  func(config.Backend) (backend.Backend, error) // injectable for tests
}

// New builds a Gateway from config. It starts every configured backend.
// configPath is the file the config was loaded from; POST /admin/reload
// re-reads it. Empty means reload is unavailable.
func New(cfg *config.Config, logger *slog.Logger, configPath string) (*Gateway, error) {
	return newWithBackendFactory(cfg, logger, configPath, backend.New)
}

func newWithBackendFactory(cfg *config.Config, logger *slog.Logger, configPath string, factory func(config.Backend) (backend.Backend, error)) (*Gateway, error) {
	return newGateway(cfg, logger, configPath, factory, nil)
}

// newGateway is the shared constructor. cloud is nil for the OSS
// binary; NewCloud passes the store and options for tenant mode.
func newGateway(cfg *config.Config, logger *slog.Logger, configPath string, factory func(config.Backend) (backend.Backend, error), cs *cloudSetup) (*Gateway, error) {
	nowFn := time.Now
	if cs != nil && cs.opts.Now != nil {
		nowFn = cs.opts.Now
	}
	g := &Gateway{
		cfg:        cfg,
		configPath: configPath,
		startedAt:  nowFn(),
		loadedAt:   nowFn(),
		auth:       auth.New(cfg.APIKeys, nil, nil),
		limiters:   map[string]cachedLimiter{},
		keyTraffic: newKeyTrafficTracker(),
		backends:   map[string]*backendState{},
		logger:     logger,
		now:        nowFn,
		newBackend: factory,
	}
	if cs != nil {
		g.cloudMode = true
		g.cloudStore = cs.store
		g.operatorKey = cs.opts.OperatorKey
		g.tenantReloadSecret = cs.opts.TenantReloadSecret
		g.tenantPollInterval = cs.opts.ReloadPollInterval
		g.tenantBackends = map[tenantKey]*backendState{}
		g.tenantFingerprints = map[tenantKey]string{}
		g.tenantStop = make(chan struct{})
		g.ssrfResolver = cloud.NewSSRFResolver(cs.opts.SSRFLookup, cs.opts.AllowLoopbackUpstreams)
		g.usageRecorder = newUsageRecorder(cs.store, logger, cs.opts.UsageFlushInterval, cs.opts.UsageFlushMaxCalls)
		g.usageRecorder.start()
	}
	var verifier *auth.Verifier
	if cfg.OIDC != nil {
		var err error
		verifier, err = auth.NewVerifier(*cfg.OIDC)
		if err != nil {
			g.Close()
			return nil, fmt.Errorf("oidc: %w", err)
		}
	}
	var introspector *auth.Introspector
	if cfg.OAuth != nil {
		introspector = auth.NewIntrospector(*cfg.OAuth)
	}
	g.oidc = verifier
	g.oauth = introspector
	g.auth = auth.New(cfg.APIKeys, verifier, introspector)
	if cfg.Redis != nil {
		// A Redis that is unreachable at startup must not stop the
		// gateway: fall back to per-process limiters and caches and
		// let the operator see the warning in the logs.
		client, err := ratelimit.Dial(cfg.Redis.Address(), cfg.Redis.Password, cfg.Redis.DB)
		if err != nil {
			logger.Warn("redis unreachable, falling back to in-process rate limiting and response cache", "error", err)
		} else {
			g.redisClient = client
			logger.Info("redis connected, distributed rate limiting and shared response cache enabled", "addr", cfg.Redis.Address())
		}
	}
	if cs != nil {
		// Tenant mode serves backends and API keys from the
		// store, never from the YAML config: a config that also
		// names them is a mistake, so say so loudly instead of
		// silently serving both.
		if len(cfg.Backends) > 0 || len(cfg.APIKeys) > 0 {
			logger.Warn("cs mode: YAML backends and API keys are ignored, tenants come from the store",
				"yaml_backends", len(cfg.Backends), "yaml_api_keys", len(cfg.APIKeys))
		}
	} else {
		for _, bcfg := range cfg.Backends {
			be, err := factory(bcfg)
			if err != nil {
				g.Close()
				return nil, fmt.Errorf("backend %s: %w", bcfg.Name, err)
			}
			store := g.newCacheStore()
			st := &backendState{
				cfg:     bcfg,
				backend: be,
				breaker: breaker.New(bcfg.Breaker.FailureThreshold, time.Duration(bcfg.Breaker.Cooldown)),
				cache:   store,
			}
			if bcfg.HealthCheck.Interval > 0 {
				st.health = g.newHealthChecker(be, bcfg)
				st.health.Start()
			}
			g.backends[bcfg.Name] = st
			metrics.BreakerState.WithLabelValues(bcfg.Name).Set(0)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp/", g.handleMCP)
	mux.HandleFunc("/healthz", g.handleHealth)
	mux.HandleFunc("/readyz", g.handleReady)
	mux.HandleFunc("/admin/cache/invalidate", g.handleCacheInvalidate)
	mux.HandleFunc("/admin/cache/invalidate/", g.handleCacheInvalidate)
	mux.HandleFunc("/admin/reload", g.handleReload)
	mux.HandleFunc("/admin/status", g.handleAdminStatus)
	mux.HandleFunc("/admin/stats", g.handleAdminStats)
	mux.HandleFunc("/admin/console", g.handleConsole)
	if cs != nil {
		// D6: in cs mode /admin/* and /metrics accept only the
		// operator key; tenant keys get 401. /healthz and /readyz
		// stay public.
		mux.HandleFunc("/admin/tenants/reload", g.handleTenantReload)
		mux.HandleFunc("/admin/tenants/health", g.handleTenantHealth)
		promHandler := promhttp.Handler()
		mux.Handle("/metrics", g.operatorOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			g.syncTenantBreakerMetrics()
			promHandler.ServeHTTP(w, r)
		})))
	} else {
		mux.Handle("/metrics", promhttp.Handler())
	}
	// CORS runs before routing so preflights are answered here, ahead of
	// auth and the POST-only MCP handler.
	g.handler = corsMiddleware(mux)
	if cs != nil {
		// Load the tenant registry at startup so a restart serves
		// existing tenants without a poke. A load failure is
		// logged, not fatal: the poll backstop retries.
		if n, err := g.refreshTenants(context.Background(), "startup"); err != nil {
			logger.Warn("initial tenant load failed", "error", err)
		} else {
			logger.Info("tenants loaded", "tenant_backends", n)
		}
		if cs.opts.ReloadPollInterval >= 0 {
			go g.tenantPollLoop()
		}
	}
	return g, nil
}

// newCacheStore builds the response cache for one backend: shared
// across replicas via Redis when one is configured, in-process
// otherwise. Response caching shares the same Redis as rate
// limiting; a cache error fails open (miss / dropped write) and is
// counted, so a Redis outage degrades to uncached backend calls
// instead of failing requests.
func (g *Gateway) newCacheStore() cache.Store {
	if g.redisClient != nil {
		return cache.NewRedisWithOnError(g.redisClient, g.cfg.Redis.Prefix(), func(err error) {
			metrics.CacheErrors.Inc()
		})
	}
	return cache.New()
}

// newHealthChecker builds the active prober for a backend, reporting
// its state to the backend-health metric.
func (g *Gateway) newHealthChecker(be backend.Backend, bcfg config.Backend) *health.Checker {
	return health.New(be, bcfg.HealthCheck, g.logger, func(healthy bool) {
		v := 0.0
		if healthy {
			v = 1
		}
		metrics.BackendHealth.WithLabelValues(bcfg.Name).Set(v)
	})
}

// backendSnapshot is the per-request view of one backend: the config,
// breaker, health checker, and backend client are snapshotted under
// the gateway's read lock, so a config reload mid-request cannot mix
// old and new settings in a single request. A connection-identity
// reload swaps the client under the write lock; a request that
// already holds the old client keeps using it until it finishes.
// The cache store never changes after startup, so its pointer is
// stable.
type backendSnapshot struct {
	cfg      config.Backend
	backend  backend.Backend
	breaker  *breaker.Breaker
	cache    cache.Store
	health   *health.Checker
	serverID string
	tracker  *tenantHealthTracker
}

// snapshotBackend returns one backend's per-request snapshot, or
// false when no backend has that name.
func (g *Gateway) snapshotBackend(backendName string) (backendSnapshot, bool) {
	_, _, snap, ok := g.snapshot(backendName)
	return snap, ok
}

// snapshot returns the authenticator, the current config, and the
// backend's snapshot for one request. It holds only the read lock, so
// concurrent requests are unaffected.
func (g *Gateway) snapshot(backendName string) (*auth.Authenticator, *config.Config, backendSnapshot, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	st, ok := g.backends[backendName]
	if !ok {
		return g.auth, g.cfg, backendSnapshot{}, false
	}
	return g.auth, g.cfg, backendSnapshot{
		cfg:      st.cfg,
		backend:  st.backend,
		breaker:  st.breaker,
		cache:    st.cache,
		health:   st.health,
		serverID: st.serverID,
	}, true
}

// ServeHTTP implements http.Handler.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.handler.ServeHTTP(w, r)
}

// Close shuts down all backends and stops their health probers. In
// cloud mode it also stops the tenant poll loop and closes the
// tenant backend clients. The cloud store belongs to the caller and
// is never closed here.
func (g *Gateway) Close() {
	// Drain the usage buffer first: later closes stop serving, so
	// no new usage can be recorded after this point.
	if g.usageRecorder != nil {
		g.usageRecorder.stop()
	}
	for _, st := range g.backends {
		if st.health != nil {
			st.health.Stop()
		}
		_ = st.backend.Close()
	}
	if g.cloudMode {
		g.tenantStopOnce.Do(func() { close(g.tenantStop) })
		g.mu.RLock()
		tenants := make([]*backendState, 0, len(g.tenantBackends))
		for _, st := range g.tenantBackends {
			tenants = append(tenants, st)
		}
		g.mu.RUnlock()
		for _, st := range tenants {
			if st.health != nil {
				st.health.Stop()
			}
			_ = st.backend.Close()
		}
	}
	if g.redisClient != nil {
		_ = g.redisClient.Close()
	}
}

// setToolsChangedHandler registers the callback invoked after a
// reload that changes the visible tool list. ServeStdio registers a
// sender that writes notifications/tools/list_changed to its client.
// A nil handler clears the registration, so a finished stdio session
// stops receiving notifications.
func (g *Gateway) setToolsChangedHandler(fn func()) {
	g.toolsChangedMu.Lock()
	defer g.toolsChangedMu.Unlock()
	g.onToolsChanged = fn
}

// notifyToolsChanged invokes the registered tools-changed handler, if
// any. Callers invoke it after a successful reload, outside the
// gateway lock: a slow notification sink must not stall reloads or
// requests. A nil handler (the HTTP transport registers none) is a
// no-op.
func (g *Gateway) notifyToolsChanged() {
	g.toolsChangedMu.Lock()
	fn := g.onToolsChanged
	g.toolsChangedMu.Unlock()
	if fn != nil {
		fn()
	}
}

// limiterFor returns (creating if needed) the rate limiter for an API key.
// With Redis configured it is a RedisLimiter shared by every replica;
// otherwise it is the in-process Limiter. cfg is the snapshot the
// caller took, so a reload mid-request cannot change the limit the
// request is judged against.
func (g *Gateway) limiterFor(cfg *config.Config, key config.APIKey) rateLimiter {
	rl := cfg.RateLimitFor(key)
	g.limitersMu.Lock()
	defer g.limitersMu.Unlock()
	if entry, ok := g.limiters[key.Name]; ok && entry.rate == rl.Rate && entry.burst == rl.Burst {
		return entry.limiter
	}
	var l rateLimiter
	if g.redisClient != nil {
		l = ratelimit.NewRedisWithClock(g.redisClient, rl.Rate, rl.Burst, cfg.Redis.Prefix(), time.Now, func(err error) {
			metrics.RateLimitErrors.Inc()
		})
	} else {
		l = ratelimit.New(rl.Rate, rl.Burst)
	}
	g.limiters[key.Name] = cachedLimiter{limiter: l, rate: rl.Rate, burst: rl.Burst}
	return l
}

// newRequestID generates a random hex request ID for log correlation.
func newRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("req-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// handleHealth answers liveness checks.
func (g *Gateway) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

// handleReady answers readiness checks: it reports every backend's circuit
// breaker state and health-check state, so a load balancer or operator can
// tell whether the gateway can currently serve traffic. This is deliberately
// distinct from /healthz (liveness): the process can be alive while every
// backend is down, and that is exactly what readiness must surface.
//
//	GET /readyz → 200 {"status":"ready","backends":{"fake":"closed"},"health":{"fake":"healthy"},"endpoints":{}}
//	           → 503 {"status":"degraded","backends":{"fake":"open"},"health":{"fake":"unhealthy"},"endpoints":{}}
//	           (degraded = no backend configured, or every backend's breaker
//	           is open or health check is failing)
//
// The breaker state names are the breaker's own ("closed", "open",
// "half-open"); a breaker past its cooldown reports "half-open" even before
// a probe arrives. Health is "healthy", "unhealthy", or "disabled" (no
// health checks configured for that backend); a backend is healthy before
// its first probe. Unauthenticated like /healthz: breaker and health states
// carry no secrets.
//
// For pooled backends, "endpoints" maps each backend name to its
// endpoints' rotation state ("up" in rotation, "down" out of rotation
// after consecutive transport failures). Endpoint state is
// informational, not a readiness signal: the pool keeps serving
// through its healthy endpoints, and falls back to round-robin over
// all of them when every endpoint is down, so degraded redundancy
// must not report the gateway as down. It exists so an operator
// polling /readyz can see a half-dead pool without Prometheus —
// before this, the breaker was the only failure signal /readyz
// showed when health checks were disabled. Backends without a pool
// are absent from "endpoints".
func (g *Gateway) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Snapshot breaker and health states under the read lock: a
	// config reload may recreate either object mid-handler.
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.cloudMode {
		// Aggregate view: readiness is "some tenant backend can
		// serve". Per-tenant names are not enumerated on a public
		// endpoint, and with zero tenants the gateway is degraded
		// (503), matching OSS semantics (fly checks /healthz, not
		// /readyz).
		ready := false
		for _, st := range g.tenantBackends {
			s := st.breaker.State()
			healthy := "disabled"
			if st.health != nil {
				healthy = "healthy"
				if !st.health.Healthy() {
					healthy = "unhealthy"
				}
			}
			if s != breaker.Open && healthy != "unhealthy" {
				ready = true
			}
		}
		status := "ready"
		code := http.StatusOK
		if !ready {
			status = "degraded"
			code = http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          status,
			"backends":        map[string]string{},
			"health":          map[string]string{},
			"endpoints":       map[string]map[string]string{},
			"tenant_backends": len(g.tenantBackends),
		})
		return
	}
	states := make(map[string]string, len(g.backends))
	healthStates := make(map[string]string, len(g.backends))
	endpoints := make(map[string]map[string]string, len(g.backends))
	ready := false
	for name, st := range g.backends {
		s := st.breaker.State()
		states[name] = s.String()
		healthStates[name] = "disabled"
		if st.health != nil {
			healthStates[name] = "healthy"
			if !st.health.Healthy() {
				healthStates[name] = "unhealthy"
			}
		}
		if rep, ok := st.backend.(backend.EndpointReporter); ok {
			statuses := rep.EndpointsStatus()
			eps := make(map[string]string, len(statuses))
			for _, es := range statuses {
				state := "up"
				if es.Down {
					state = "down"
				}
				eps[es.URL] = state
			}
			endpoints[name] = eps
		}
		if s != breaker.Open && healthStates[name] != "unhealthy" {
			ready = true
		}
	}
	status := "ready"
	code := http.StatusOK
	if !ready {
		status = "degraded"
		code = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":    status,
		"backends":  states,
		"health":    healthStates,
		"endpoints": endpoints,
	})
}

// handleCacheInvalidate clears backend response caches on demand. POST
// only, authenticated with an API key like every other endpoint.
//
//	POST /admin/cache/invalidate            — every backend's cache
//	POST /admin/cache/invalidate/{backend}  — one backend's cache
//
// In cloud mode only the operator key may call it, and the single
// target is addressed as {user}/{server} (a bare server name is
// ambiguous across tenants). Answers 200 with
// {"status":"ok","backends":[...],"cleared":N}; an unknown backend
// name gets 404. Cache invalidation is an operator action, so it is
// not rate-limited. API key values are never logged.
func (g *Gateway) handleCacheInvalidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Authenticate first, as before: an unauthenticated caller gets
	// 401 even for an unknown backend name, so backend names are not
	// probeable without a key. The target cache stores are snapshotted
	// under the read lock; the clears themselves run outside it,
	// because a Redis-backed clear is a network call and must not
	// stall reloads.
	var keyName string
	if g.cloudMode {
		if !g.authenticateOperator(r) {
			http.Error(w, "missing or invalid operator key", http.StatusUnauthorized)
			return
		}
		keyName = "operator"
	} else {
		g.mu.RLock()
		authn := g.auth
		g.mu.RUnlock()
		apiKey, ok := authn.Authenticate(r)
		if !ok {
			http.Error(w, "missing or invalid API key", http.StatusUnauthorized)
			return
		}
		keyName = apiKey.Name
	}
	g.mu.RLock()
	name := strings.TrimPrefix(
		strings.TrimPrefix(r.URL.Path, "/admin/cache/invalidate"), "/")
	var targets map[string]cache.Store
	if g.cloudMode {
		if name == "" {
			targets = make(map[string]cache.Store, len(g.tenantBackends))
			for k, st := range g.tenantBackends {
				targets[k.userID+"/"+k.server] = st.cache
			}
		} else {
			userID, serverName, ok := parseTenantPath(name)
			if !ok {
				g.mu.RUnlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"unknown backend"}` + "\n"))
				return
			}
			st, ok := g.tenantBackends[tenantKey{userID: userID, server: serverName}]
			if !ok {
				g.mu.RUnlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"unknown backend"}` + "\n"))
				return
			}
			targets = map[string]cache.Store{name: st.cache}
		}
	} else if name == "" {
		targets = make(map[string]cache.Store, len(g.backends))
		for n, st := range g.backends {
			targets[n] = st.cache
		}
	} else {
		st, ok := g.backends[name]
		if !ok {
			g.mu.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"unknown backend"}` + "\n"))
			return
		}
		targets = map[string]cache.Store{name: st.cache}
	}
	g.mu.RUnlock()
	names := make([]string, 0, len(targets))
	cleared := 0
	for n, store := range targets {
		names = append(names, n)
		cleared += store.Clear()
	}
	sort.Strings(names)
	g.logger.Info("cache invalidated",
		"api_key", keyName, "backends", names, "cleared", cleared)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":   "ok",
		"backends": names,
		"cleared":  cleared,
	})
}

// rpcError writes a JSON-RPC error response.
func writeRPCError(w http.ResponseWriter, status int, id any, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	resp := backend.Response{JSONRPC: "2.0", ID: id, Error: &backend.Error{Code: code, Message: message}}
	_ = json.NewEncoder(w).Encode(resp)
}

// wantsSSE reports whether the client asked for a live event stream:
// its Accept header includes text/event-stream. A client that accepts
// both JSON and SSE (the MCP default) gets the stream; a client that
// only accepts JSON keeps the single-response behavior. A bare */*
// does not opt into SSE: it expresses no preference for a stream.
func wantsSSE(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept"), ",") {
		mt, _, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err == nil && mt == "text/event-stream" {
			return true
		}
	}
	return false
}

// writeSSEData writes one SSE event carrying data as its payload,
// splitting multi-line payloads into one data: line each.
func writeSSEData(w http.ResponseWriter, data []byte) {
	for _, line := range bytes.Split(data, []byte("\n")) {
		_, _ = w.Write([]byte("data: "))
		_, _ = w.Write(line)
		_, _ = w.Write([]byte("\n"))
	}
	_, _ = w.Write([]byte("\n"))
}

// sessionHeader is the Streamable HTTP session header (MCP spec).
const sessionHeader = "Mcp-Session-Id"

// maxSessionIDBytes caps an accepted client session ID. Real IDs are
// UUID-sized; a longer header is treated as absent so an abusive
// client cannot bloat the pool's pin table keys.
const maxSessionIDBytes = 256

// relaySessionID sets the client-facing Mcp-Session-Id header when
// sticky sessions are on: the backend's session ID when it sent one
// (it may have issued or rotated it), else the request's, else none.
// It must run before the response header is written.
func relaySessionID(w http.ResponseWriter, sticky bool, fromBackend, fromRequest string) {
	if !sticky {
		return
	}
	if fromBackend != "" {
		w.Header().Set(sessionHeader, fromBackend)
	} else if fromRequest != "" {
		w.Header().Set(sessionHeader, fromRequest)
	}
}

// writeResponse writes one JSON-RPC response, already encoded. When
// sse is true the response goes out as a single SSE data event
// (Content-Type: text/event-stream); otherwise as plain JSON.
// cacheStatus, when non-empty, is reported in X-Cache.
func writeResponse(w http.ResponseWriter, encoded []byte, sse bool, cacheStatus string) {
	if sse {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	if cacheStatus != "" {
		w.Header().Set("X-Cache", cacheStatus)
	}
	if sse {
		writeSSEData(w, encoded)
		return
	}
	_, _ = w.Write(encoded)
}

// parseBody reads and parses one JSON-RPC message. It returns the request,
// its raw id (for error responses), and whether the body held a
// notification (no id, no response expected).
func parseBody(body []byte) (*backend.Request, any, bool, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, nil, false, err
	}
	var req backend.Request
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, nil, false, err
	}
	// Notifications are validated like requests: a notification without a
	// method is a malformed message, not a notification.
	if req.JSONRPC != "2.0" || req.Method == "" {
		return nil, nil, false, fmt.Errorf("invalid json-rpc request")
	}
	if _, hasID := raw["id"]; !hasID {
		return &req, nil, true, nil // notification
	}
	var id any
	_ = json.Unmarshal(raw["id"], &id)
	return &req, id, false, nil
}

// cacheKey builds a cache key from backend, method, and canonical params.
// encoding/json sorts map keys, so marshaling the params map is canonical.
func cacheKey(backendName, method string, params map[string]any) string {
	paramsJSON, _ := json.Marshal(params)
	return backendName + "|" + method + "|" + string(paramsJSON)
}

// toolBlocked reports whether the backend's tool filter bars clients from
// the named tool. Deny wins over Allow; an empty Allow permits every
// tool not denied.
func toolBlocked(f config.ToolFilter, name string) bool {
	for _, d := range f.Deny {
		if d == name {
			return true
		}
	}
	if len(f.Allow) == 0 {
		return false
	}
	for _, a := range f.Allow {
		if a == name {
			return false
		}
	}
	return true
}

// toolScopeDenied reports whether the client's scopes fail the
// per-tool authorization for the named tool: the tool is gated (it
// appears in toolScopes) and the client holds none of the scopes that
// grant it. Tools absent from toolScopes are open to any authenticated
// client, so an empty toolScopes map denies nothing.
func toolScopeDenied(toolScopes map[string][]string, scopes []string, name string) bool {
	required, gated := toolScopes[name]
	if !gated {
		return false
	}
	return !hasAnyScope(scopes, required)
}

// hasAnyScope reports whether the client holds at least one of the
// required scopes.
func hasAnyScope(scopes, required []string) bool {
	for _, r := range required {
		for _, s := range scopes {
			if s == r {
				return true
			}
		}
	}
	return false
}

// filterToolsList removes blocked tools from a tools/list response result
// in place. Malformed results (no "tools" key, wrong types) are left
// untouched; entries without a recognizable name are kept, never dropped.
func filterToolsList(f config.ToolFilter, resp *backend.Response) {
	raw, ok := resp.Result["tools"]
	if !ok {
		return
	}
	list, ok := raw.([]any)
	if !ok {
		return
	}
	kept := make([]any, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		name, ok := m["name"].(string)
		if !ok || name == "" {
			// No recognizable name: the filter cannot judge this
			// entry, so keep it. (A missing name used to decode as
			// "" and match no allow entry, so allow lists silently
			// dropped unnamed entries.)
			kept = append(kept, item)
			continue
		}
		if !toolBlocked(f, name) {
			kept = append(kept, item)
		}
	}
	resp.Result["tools"] = kept
}

// filterToolsListByScope removes scope-gated tools the client may not
// call from a tools/list response result in place. It mirrors
// filterToolsList: malformed results are left untouched and entries
// without a recognizable name are kept. It runs at output time, after
// any cache store or lookup, so a cached payload never carries one
// client's view of gated tools.
func filterToolsListByScope(toolScopes map[string][]string, scopes []string, resp *backend.Response) {
	if len(toolScopes) == 0 {
		return
	}
	raw, ok := resp.Result["tools"]
	if !ok {
		return
	}
	list, ok := raw.([]any)
	if !ok {
		return
	}
	kept := make([]any, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		name, ok := m["name"].(string)
		if !ok || name == "" {
			kept = append(kept, item)
			continue
		}
		if !toolScopeDenied(toolScopes, scopes, name) {
			kept = append(kept, item)
		}
	}
	resp.Result["tools"] = kept
}

// rewriteToolsList applies the backend's schema rewrites to a
// tools/list response result in place: renamed arguments appear under
// their client-facing names and hidden arguments disappear. Like
// filterToolsList it is static per backend, so it runs before the
// response is cached — a cached payload is already rewritten, and the
// cache-hit path needs no extra work. Malformed results are left
// untouched, exactly as the filter leaves them.
// rewriteToolsCallResult applies the backend's response rewrites to
// a tools/call response result in place: renamed fields appear under
// their client-facing names and hidden fields disappear, in
// structuredContent and in JSON text content items. Like
// rewriteToolsList it is static per backend, so it runs before the
// response is cached — a cached payload is already rewritten, and
// the cache-hit path needs no extra work. Malformed results are left
// untouched, exactly as the filter leaves them.
func rewriteToolsCallResult(rewrites []config.ResponseRewrite, tool string, resp *backend.Response) {
	if len(rewrites) == 0 {
		return
	}
	rw, ok := transform.FindResponseRewrite(rewrites, tool)
	if !ok {
		return
	}
	if resp.Result == nil {
		return
	}
	resp.Result = transform.RewriteResult(resp.Result, rw)
}

func rewriteToolsList(rewrites []config.SchemaRewrite, resp *backend.Response) {
	if len(rewrites) == 0 {
		return
	}
	raw, ok := resp.Result["tools"]
	if !ok {
		return
	}
	list, ok := raw.([]any)
	if !ok {
		return
	}
	resp.Result["tools"] = transform.RewriteToolsList(list, rewrites)
}

// cacheTTL returns the TTL for a cacheable request, or 0 if the request
// must not be cached.
func (g *Gateway) cacheTTL(bcfg config.Backend, req *backend.Request) time.Duration {
	switch req.Method {
	case "tools/list":
		return time.Duration(bcfg.Cache.ToolsListTTL)
	case "tools/call":
		if time.Duration(bcfg.Cache.ToolsCallTTL) <= 0 {
			return 0
		}
		name, _ := req.Params["name"].(string)
		for _, t := range bcfg.Cache.CacheableTools {
			if t == name {
				return time.Duration(bcfg.Cache.ToolsCallTTL)
			}
		}
		return 0
	default:
		return 0
	}
}

// handleMCP proxies one JSON-RPC request to the backend named in the path.
func (g *Gateway) handleMCP(w http.ResponseWriter, r *http.Request) {
	requestID := newRequestID()
	reqStart := time.Now()
	log := g.logger.With("request_id", requestID)
	w.Header().Set("X-Request-ID", requestID)

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	backendName := strings.TrimPrefix(r.URL.Path, "/mcp/")
	if backendName == "" {
		writeRPCError(w, http.StatusNotFound, nil, -32601, "unknown backend")
		return
	}

	// Cloud mode resolves /mcp/{user}/{server} against the tenant
	// store: 401 for an unknown or revoked key, then 404 for an
	// unknown user/server, then 403 when the key belongs to another
	// user, then the shared 429 rate limit below. The lookup
	// precedes the owner check (spec §7: 404 for unknown users), so
	// a key for user A probing user B's server gets 404 when B has
	// no such server and 403 when B does. The rest of the flow sees
	// backendName as the server name only, so metric labels and
	// cache keys never carry a user id (spec D3); the log line keeps
	// an explicit tenant field instead.
	var cfg *config.Config
	var snap backendSnapshot
	var backendOK bool
	var apiKey config.APIKey
	var cloudKey *cloud.APIKey
	// usageUserID/usageServerID/usageKeyID identify the usage rows in
	// cloud mode; empty in OSS mode, where nothing is recorded.
	var usageUserID, usageServerID, usageKeyID string
	if g.cloudMode {
		userID, serverName, ok := parseTenantPath(backendName)
		if !ok {
			writeRPCError(w, http.StatusNotFound, nil, -32601, "unknown backend")
			return
		}
		cuser, ckey, ok := g.authenticateCloudKey(r)
		if !ok {
			metrics.CloudRequestsRejected.WithLabelValues("unauthorized").Inc()
			log.Info("request rejected", "reason", "unauthorized", "backend", serverName, "tenant", userID)
			writeRPCError(w, http.StatusUnauthorized, nil, -32001, "missing or invalid API key")
			return
		}
		snap, backendOK = g.snapshotTenant(userID, serverName)
		if !backendOK {
			metrics.CloudRequestsRejected.WithLabelValues("unknown_backend").Inc()
			log.Info("request rejected", "reason", "unknown_backend", "backend", serverName, "tenant", userID)
			writeRPCError(w, http.StatusNotFound, nil, -32601, "unknown backend: "+serverName)
			return
		}
		if ckey.UserID != userID {
			metrics.CloudRequestsRejected.WithLabelValues("wrong_tenant").Inc()
			g.recordKeyRejection(ckey.ID, ckey.UserID, keyRejectionWrongTenant)
			log.Info("request rejected", "reason", "wrong_tenant", "backend", serverName, "tenant", userID)
			writeRPCError(w, http.StatusForbidden, nil, -32001, "API key does not belong to this user")
			return
		}
		// TouchKey after auth + owner check; a failure is logged,
		// not fatal — the request proceeds on its resolved key.
		if err := g.cloudStore.TouchKey(r.Context(), ckey.ID, g.now()); err != nil {
			log.Warn("touch key failed", "error", err)
		}
		plan := cloud.PlanFor(cuser.Plan)
		// Quota check (Slice 3): after auth + owner, before the
		// shared rate limit below. It runs before the body is read,
		// so the method is unknown and every request is gated while
		// the user is over quota — tools/list included, though
		// tools/list itself never consumes quota.
		if g.usageRecorder.checkQuota(r.Context(), userID, plan.MonthlyCallQuota, g.now()) {
			metrics.CloudRequestsRejected.WithLabelValues("quota_exceeded").Inc()
			log.Info("request rejected", "reason", "quota_exceeded", "backend", serverName, "tenant", userID, "plan", plan.ID)
			msg := "quota exceeded — monthly plan limit reached"
			if plan.ID == cloud.PlanFree {
				msg = "quota exceeded — upgrade to Pro in your dashboard for 250,000 calls/month"
			}
			writeRPCError(w, http.StatusTooManyRequests, nil, -32002, msg)
			return
		}
		usageUserID, usageServerID, usageKeyID = userID, snap.serverID, ckey.ID
		cloudKey = ckey
		apiKey = cloudAPIKeyToConfig(cuser, ckey)
		g.mu.RLock()
		cfg = g.cfg
		g.mu.RUnlock()
		backendName = serverName
		log = log.With("api_key", apiKey.Name, "backend", backendName, "tenant", userID)
	} else {
		if strings.Contains(backendName, "/") {
			writeRPCError(w, http.StatusNotFound, nil, -32601, "unknown backend")
			return
		}

		// Snapshot the authenticator, config, and backend state once:
		// the whole request is judged against this one consistent
		// view, even if a config reload lands mid-request. The
		// observable rejection order is unchanged: 401, then 429,
		// then 404 for an unknown backend.
		var authn *auth.Authenticator
		authn, cfg, snap, backendOK = g.snapshot(backendName)

		// 1. Authenticate.
		var ok bool
		apiKey, ok = authn.Authenticate(r)
		if !ok {
			log.Info("request rejected", "reason", "unauthorized", "backend", backendName)
			writeRPCError(w, http.StatusUnauthorized, nil, -32001, "missing or invalid API key")
			return
		}
		log = log.With("api_key", apiKey.Name, "backend", backendName)
	}

	// 2. Rate limit.
	if !g.limiterFor(cfg, apiKey).Allow(apiKey.Name) {
		g.keyTraffic.record(apiKey.Name, true, g.now())
		metrics.RateLimitRejections.WithLabelValues(apiKey.Name).Inc()
		g.recordKeyRejection(usageKeyID, usageUserID, keyRejectionRateLimited)
		log.Info("request rejected", "reason", "rate_limited")
		writeRPCError(w, http.StatusTooManyRequests, nil, -32002, "rate limit exceeded")
		return
	}
	g.keyTraffic.record(apiKey.Name, false, g.now())

	// 3. Backend lookup.
	if !backendOK {
		log.Info("request rejected", "reason", "unknown_backend")
		writeRPCError(w, http.StatusNotFound, nil, -32601, "unknown backend: "+backendName)
		return
	}

	// Session affinity: with sticky sessions on, the client's
	// Mcp-Session-Id rides the request context to the backend (the
	// pool pins on it, the HTTP client forwards it). Set once here,
	// it covers Call, serveStream, and forwardNotification alike.
	// Off, nothing is read or relayed: today's behavior exactly.
	sticky := snap.cfg.StickySessions
	var sessionID string
	if sticky {
		if id := r.Header.Get(sessionHeader); id != "" && len(id) <= maxSessionIDBytes {
			sessionID = id
			r = r.WithContext(backend.ContextWithSessionID(r.Context(), id))
		}
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "failed to read request body")
		return
	}
	req, id, isNotification, err := parseBody(body)
	if err != nil {
		log.Info("request rejected", "reason", "parse_error", "error", err)
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "parse error: invalid JSON-RPC request")
		return
	}
	if isNotification {
		// Enforce server tool filter and per-key cloud policy even on
		// notification-form tools/call payloads (omitting "id") so a
		// caller cannot bypass policy by dropping the JSON-RPC id.
		if req.Method == "tools/call" {
			if name, _ := req.Params["name"].(string); name != "" {
				if toolBlocked(snap.cfg.ToolFilter, name) {
					metrics.RequestsTotal.WithLabelValues(backendName, req.Method, "rejected").Inc()
					log.Info("request rejected", "reason", "tool_blocked", "tool", name)
					writeRPCError(w, http.StatusForbidden, nil, -32602,
						fmt.Sprintf("tool %q is not available", name))
					return
				}
				if g.cloudMode && cloudKey != nil {
					if _, ok := g.enforceCloudToolPolicy(w, r, log, cloudKey, backendName, name, req, nil); !ok {
						return
					}
				}
			}
		}
		// Notifications carry no id and get no response body (202 Accepted
		// per MCP spec). They are forwarded fire-and-forget after auth,
		// rate limiting, and the breaker check; failures are logged and
		// counted, never surfaced to the client.
		g.forwardNotification(r.Context(), log, snap, backendName, req)
		relaySessionID(w, sticky, "", sessionID)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	log = log.With("method", req.Method)

	// 4. Tool filter and per-tool authorization. A tools/call for a
	// filtered tool is rejected here, before any backend, cache, or
	// breaker involvement: the tool simply does not exist for this
	// client. A tools/call for a scope-gated tool is rejected the same
	// way when the client's scopes grant none of the tool's required
	// scopes. tools/list filtering happens on the response path, so
	// cached responses stay filtered too.
	var argSecretFindings []cloud.SecretFinding
	var toolCallName string
	if req.Method == "tools/call" {
		toolCallName, _ = req.Params["name"].(string)
		if toolCallName != "" && toolBlocked(snap.cfg.ToolFilter, toolCallName) {
			metrics.RequestsTotal.WithLabelValues(backendName, req.Method, "rejected").Inc()
			log.Info("request rejected", "reason", "tool_blocked", "tool", toolCallName)
			writeRPCError(w, http.StatusForbidden, id, -32602,
				fmt.Sprintf("tool %q is not available", toolCallName))
			return
		}
		if toolCallName != "" && toolScopeDenied(cfg.ToolScopes, apiKey.Scopes, toolCallName) {
			metrics.RequestsTotal.WithLabelValues(backendName, req.Method, "rejected").Inc()
			log.Info("request rejected", "reason", "tool_scope_denied", "tool", toolCallName)
			writeRPCError(w, http.StatusForbidden, id, -32602,
				fmt.Sprintf("tool %q requires a scope this client does not hold", toolCallName))
			return
		}
		if g.cloudMode && cloudKey != nil && toolCallName != "" {
			var ok bool
			argSecretFindings, ok = g.enforceCloudToolPolicy(w, r, log, cloudKey, backendName, toolCallName, req, id)
			if !ok {
				return
			}
		}
	}

	// Translate client-facing argument names back to the backend's
	// names for tools/call (hidden arguments are stripped). This
	// runs after the tool filter and scope checks — they key on the
	// tool name, not the arguments — and before the breaker, the
	// cache, and the SSE branch, so the cache key and every
	// downstream path see backend names.
	if req.Method == "tools/call" {
		if name, _ := req.Params["name"].(string); name != "" {
			if rw, ok := transform.Find(snap.cfg.SchemaRewrites, name); ok {
				if args, ok := req.Params["arguments"].(map[string]any); ok {
					req.Params["arguments"] = transform.TranslateArguments(args, rw)
				}
			}
		}
	}

	// 5. Circuit breaker.
	if err := snap.breaker.Allow(); err != nil {
		if errors.Is(err, breaker.ErrOpen) {
			metrics.RequestsTotal.WithLabelValues(backendName, req.Method, "rejected").Inc()
			log.Info("request rejected", "reason", "circuit_open")
			// Caveat: the D10 rule engine's 5-minute server_5xx_rate uses the
			// D7 in-memory ring (requests_5m/errors_5xx_5m), not this persisted
			// column; the persisted http_5xx serves month aggregates. A 503
			// increments http_5xx without incrementing calls, so http_5xx can
			// exceed calls by the number of unserved 503s — rates computed from
			// it must account for that.
			g.recordOutcome(snap.tracker, usageUserID, usageServerID, usageKeyID, req.Method, false, http.StatusServiceUnavailable, 0)
			writeRPCError(w, http.StatusServiceUnavailable, id, jsonRPCErrorCodeBackendFailure,
				"backend unavailable: circuit breaker open")
			return
		}
	}
	if g.cloudMode && snap.breaker.State() == breaker.HalfOpen {
		g.syncTenantBreakerMetrics()
	}

	// 5b. Health check. A backend the prober marked unhealthy fails fast
	// like an open breaker: the probe already proved the backend cannot
	// serve, so there is no point timing out a real request against it.
	// Recovery is automatic — the next successful probe reopens traffic.
	if snap.health != nil && !snap.health.Healthy() {
		metrics.RequestsTotal.WithLabelValues(backendName, req.Method, "rejected").Inc()
		log.Info("request rejected", "reason", "backend_unhealthy")
		g.recordOutcome(snap.tracker, usageUserID, usageServerID, usageKeyID, req.Method, false, http.StatusServiceUnavailable, 0)
		writeRPCError(w, http.StatusServiceUnavailable, id, jsonRPCErrorCodeBackendFailure,
			"backend unavailable: health check failing")
		return
	}

	// A client that asked for SSE (Accept: text/event-stream) gets a
	// live stream when the backend can provide one. Streaming skips
	// the cache below: a live stream is not a cacheable snapshot.
	// A backend that cannot stream (stdio) falls through to the
	// normal path, and its single response is encoded as one SSE
	// event instead of plain JSON.
	sse := wantsSSE(r)
	if sse {
		if streamer, ok := snap.backend.(backend.Streamer); ok {
			outcome := g.serveStream(w, r, log, snap, backendName, req, id, streamer, apiKey.Scopes, cfg.ToolScopes, cloudKey, toolCallName, argSecretFindings)
			if outcome.counted {
				g.recordOutcome(snap.tracker, usageUserID, usageServerID, usageKeyID, req.Method, outcome.isError, outcome.httpStatus, outcome.elapsed)
			}
			return
		}
	}

	// 6. Cache lookup. Cached entries store only the result/error payload;
	// the response is re-wrapped with the current request's id on a hit,
	// because JSON-RPC requires the response id to match the request id.
	// tools/list responses are filtered on the way out, so a cached
	// payload always looks the same as a fresh one.
	ttl := g.cacheTTL(snap.cfg, req)
	var key string
	if ttl > 0 {
		key = cacheKey(backendName, req.Method, req.Params)
		if cached, hit := snap.cache.Get(key); hit {
			metrics.CacheHits.WithLabelValues(backendName, req.Method).Inc()
			metrics.RequestsTotal.WithLabelValues(backendName, req.Method, "ok").Inc()
			var payload cachedPayload
			if err := json.Unmarshal(cached, &payload); err == nil {
				log.Info("request served", "cache", "hit")
				resp := backend.Response{
					JSONRPC: "2.0", ID: id, Result: payload.Result, Error: payload.Error,
				}
				if req.Method == "tools/list" && resp.Error == nil && resp.Result != nil {
					filterToolsList(snap.cfg.ToolFilter, &resp)
					filterToolsListByScope(cfg.ToolScopes, apiKey.Scopes, &resp)
				}
				if req.Method == "tools/call" && g.cloudMode && cloudKey != nil && toolCallName != "" {
					if !g.enforceCloudResponseSecrets(w, r, log, cloudKey, backendName, toolCallName, id, argSecretFindings, &resp, false) {
						snap.breaker.ReleaseProbe()
						return
					}
				}
				// A cache hit consumed the breaker probe (the breaker
				// check runs before the cache lookup) but proves
				// nothing about the backend: free the probe slot so a
				// half-open breaker is not wedged by the hit.
				snap.breaker.ReleaseProbe()
				encoded, err := json.Marshal(resp)
				if err != nil {
					log.Error("failed to encode response", "error", err)
					writeRPCError(w, http.StatusInternalServerError, id, -32603, "internal error")
					return
				}
				// Only the request's session is known on a hit: the
				// cache stores the payload, never a session ID.
				relaySessionID(w, sticky, "", sessionID)
				if phase := metrics.HandshakePhase(req.Method); phase != "" {
					metrics.ObserveHandshake(backendName, phase, "cache_hit", time.Since(reqStart).Seconds())
				}
				g.recordOutcome(snap.tracker, usageUserID, usageServerID, usageKeyID, req.Method, payload.Error != nil, http.StatusOK, time.Since(reqStart))
				writeResponse(w, encoded, sse, "HIT")
				return
			}
			// Corrupt cache entry: fall through to the backend.
			log.Error("cached entry corrupt, refetching", "error", err)
		}
		metrics.CacheMisses.WithLabelValues(backendName, req.Method).Inc()
	}

	// 7. Forward to the backend.
	start := time.Now()
	resp, err := snap.backend.Call(r.Context(), req)
	elapsed := time.Since(start)
	observeCallLatency(backendName, req, elapsed, err != nil)
	if err != nil {
		metrics.BackendErrors.WithLabelValues(backendName).Inc()
		metrics.RequestsTotal.WithLabelValues(backendName, req.Method, "backend_error").Inc()
		snap.breaker.RecordFailure()
		metrics.BreakerState.WithLabelValues(backendName).Set(float64(breakerStateValue(snap.breaker.State())))
		g.syncTenantBreakerMetrics()
		log.Error("backend call failed", "error", err, "latency_ms", elapsed.Milliseconds())
		g.recordOutcome(snap.tracker, usageUserID, usageServerID, usageKeyID, req.Method, true, http.StatusBadGateway, elapsed)
		writeRPCError(w, http.StatusBadGateway, id, jsonRPCErrorCodeBackendFailure,
			"backend error: "+err.Error())
		return
	}
	snap.breaker.RecordSuccess()
	metrics.BreakerState.WithLabelValues(backendName).Set(float64(breakerStateValue(snap.breaker.State())))
	g.syncTenantBreakerMetrics()

	status := "ok"
	if resp.Error != nil {
		// A JSON-RPC error from the backend is a valid response, forwarded
		// verbatim. It is not a transport failure, so the breaker stays
		// untouched and the response is not cached.
		status = "rpc_error"
		ttl = 0
	}
	metrics.RequestsTotal.WithLabelValues(backendName, req.Method, status).Inc()
	g.recordOutcome(snap.tracker, usageUserID, usageServerID, usageKeyID, req.Method, resp.Error != nil, http.StatusOK, elapsed)

	resp.JSONRPC = "2.0"
	resp.ID = id // echo the client's id, not the backend's
	if req.Method == "tools/list" && resp.Error == nil && resp.Result != nil {
		// Hide filtered tools from the client. This runs before caching
		// so the cached payload is already filtered (the filter is static
		// per backend, so cache and fresh paths agree). Schema rewrites
		// are static per backend too, so they are applied here as well.
		filterToolsList(snap.cfg.ToolFilter, resp)
		rewriteToolsList(snap.cfg.SchemaRewrites, resp)
	}
	if req.Method == "tools/call" && resp.Error == nil && resp.Result != nil {
		// Response rewrites are static per backend too, so they run
		// before caching for the same reason: the cached payload is
		// already rewritten.
		if name, _ := req.Params["name"].(string); name != "" {
			rewriteToolsCallResult(snap.cfg.ResponseRewrites, name, resp)
		}
	}
	if ttl > 0 {
		// Cache only the payload, not the id (see the lookup path above).
		if payload, err := json.Marshal(cachedPayload{Result: resp.Result, Error: resp.Error}); err == nil {
			snap.cache.Set(key, payload, ttl)
		}
	}
	if req.Method == "tools/list" && resp.Error == nil && resp.Result != nil {
		// Scope filtering runs after the cache store, not before it:
		// which gated tools a client may see depends on its scopes,
		// so baking one client's view into the cache would leak it
		// to (or hide tools from) the next client. The hit path
		// filters the same way, so both paths agree.
		filterToolsListByScope(cfg.ToolScopes, apiKey.Scopes, resp)
	}
	if req.Method == "tools/call" && g.cloudMode && cloudKey != nil && toolCallName != "" {
		if !g.enforceCloudResponseSecrets(w, r, log, cloudKey, backendName, toolCallName, id, argSecretFindings, resp, false) {
			return
		}
	}
	encoded, err := json.Marshal(resp)
	if err != nil {
		log.Error("failed to encode response", "error", err)
		writeRPCError(w, http.StatusInternalServerError, id, -32603, "internal error")
		return
	}
	log.Info("request served", "cache", "miss", "latency_ms", elapsed.Milliseconds(), "status", status)
	cacheStatus := ""
	if ttl > 0 {
		cacheStatus = "MISS"
	}
	relaySessionID(w, sticky, resp.SessionID, sessionID)
	writeResponse(w, encoded, sse, cacheStatus)
}

// recordOutcome counts one MCP request in cloud mode (both the persisted
// usage recorder and the in-memory per-tenant health ring). In OSS mode
// usageUserID is empty and this is a no-op. httpStatus is the HTTP
// status actually sent to the client (200, 502, 503, ...). elapsed is
// the backend latency; for a cache hit it is the request latency so
// far, and 0 for a 503 fast-fail.
func (g *Gateway) recordOutcome(tracker *tenantHealthTracker, userID, serverID, keyID, method string, isError bool, httpStatus int, elapsed time.Duration) {
	if !g.cloudMode || userID == "" {
		return
	}
	now := g.now()
	if tracker != nil {
		tracker.record(httpStatus, now)
	}
	g.usageRecorder.record(userID, serverID, keyID, method, isError, httpStatus, elapsed, now)
}

// recordUsage counts one MCP request in cloud mode without a health tracker.
// In OSS mode it is a no-op.
func (g *Gateway) recordUsage(userID, serverID, keyID, method string, isError bool, httpStatus int, elapsed time.Duration) {
	g.recordOutcome(nil, userID, serverID, keyID, method, isError, httpStatus, elapsed)
}

// recordKeyRejection counts one per-key rejection (rate_limited or
// wrong_tenant) in cloud mode. In OSS mode it is a no-op.
func (g *Gateway) recordKeyRejection(keyID, userID, kind string) {
	if g.cloudMode && keyID != "" && userID != "" {
		g.usageRecorder.recordKeyRejection(keyID, userID, kind, g.now())
	}
}

// streamOutcome is what serveStream reports about the stream it
// relayed, so handleMCP can record usage exactly once: counted is
// false when the client disconnected before any outcome was known
// (nothing was served), and true once a response was relayed or the
// stream failed after starting.
type streamOutcome struct {
	counted    bool
	isError    bool
	httpStatus int
	elapsed    time.Duration
}

// serveStream relays a backend's live event stream to a client that
// asked for SSE (Accept: text/event-stream).
//
// Events arrive in backend order: server notifications (progress,
// logging) are relayed verbatim as they arrive, instead of being
// swallowed while the gateway waits for the response — and relaying
// does not stop at the response: notifications that arrive after
// the matching JSON-RPC response are relayed too, until the backend
// closes the stream, the client disconnects, or the request timeout
// fires. Server requests (a method with an id) are skipped, not
// relayed: the gateway cannot answer them, so relaying them would
// leave the backend waiting for an answer that never comes. A
// tools/list response is filtered exactly like a single response, so
// the tool filter cannot be bypassed by asking for a stream.
// Streaming responses are never cached: a live stream is not a
// snapshot.
//
// If the stream ends or fails before the matching response arrives,
// the client gets a final JSON-RPC error event (-32000) and the
// failure counts against the breaker like any other backend failure.
// Once the response has been relayed, the outcome is already
// recorded, so a late failure or close just ends the stream quietly:
// no error event (the client already has its answer) and no breaker
// change. A client that disconnects mid-stream simply ends the
// relay: the backend request is cancelled and nothing is recorded
// against the breaker, because the backend did not fail.
func (g *Gateway) serveStream(w http.ResponseWriter, r *http.Request, log *slog.Logger, snap backendSnapshot, backendName string, req *backend.Request, id any, streamer backend.Streamer, scopes []string, toolScopes map[string][]string, cloudKey *cloud.APIKey, toolCallName string, argSecretFindings []cloud.SecretFinding) streamOutcome {
	start := time.Now()
	outcome := streamOutcome{}
	stream, err := streamer.Stream(r.Context(), req)
	if err != nil {
		// The stream never started: no SSE headers were sent yet, so
		// a normal 502 JSON error is still possible.
		metrics.BackendErrors.WithLabelValues(backendName).Inc()
		metrics.RequestsTotal.WithLabelValues(backendName, req.Method, "backend_error").Inc()
		snap.breaker.RecordFailure()
		metrics.BreakerState.WithLabelValues(backendName).Set(float64(breakerStateValue(snap.breaker.State())))
		g.syncTenantBreakerMetrics()
		log.Error("backend stream failed", "error", err, "latency_ms", time.Since(start).Milliseconds())
		writeRPCError(w, http.StatusBadGateway, id, jsonRPCErrorCodeBackendFailure, "backend error: "+err.Error())
		outcome = streamOutcome{counted: true, isError: true, httpStatus: http.StatusBadGateway, elapsed: time.Since(start)}
		return outcome
	}
	defer stream.Close()

	flusher, ok := w.(http.Flusher)
	if !ok {
		// Unreachable with net/http, which always provides a
		// Flusher — but without one events could not be pushed
		// live, so fail plainly instead of buffering a stream.
		_ = stream.Close()
		writeRPCError(w, http.StatusInternalServerError, id, -32603, "streaming not supported by this server")
		outcome = streamOutcome{counted: true, isError: true, httpStatus: http.StatusInternalServerError, elapsed: time.Since(start)}
		return outcome
	}
	var backendSessionID string
	if ss, ok := stream.(interface{ SessionID() string }); ok {
		backendSessionID = ss.SessionID()
	}
	relaySessionID(w, snap.cfg.StickySessions, backendSessionID, backend.SessionIDFromContext(r.Context()))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no") // don't let proxies buffer the stream
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	// The server arms its WriteTimeout when the request headers are
	// read, so it would cut this stream off mid-flight once the
	// timeout elapses — even though the stream's real lifetime is
	// the backend's request timeout, the backend closing, or the
	// client going away. Lift the write deadline for this response
	// only; ordinary (non-streaming) responses keep the server's
	// timeout. Best effort: some writers (e.g. test recorders)
	// don't support deadlines, and then the stream just stays
	// under the server's WriteTimeout. This must happen before
	// any long wait: a deadline already exceeded cannot be
	// extended.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil {
		log.Debug("stream write deadline not lifted", "error", err)
	}

	// fail ends a stream that produced no matching response: the
	// failure counts against the breaker, and the client gets a
	// final JSON-RPC error event instead of a silent close. It also
	// marks the stream outcome counted, so the request is recorded
	// once; a client disconnect leaves it uncounted (nothing was
	// served).
	fail := func(err error) {
		if r.Context().Err() != nil {
			// The client went away mid-stream: nothing to send,
			// and the backend did not fail.
			log.Info("stream ended", "reason", "client_disconnected")
			return
		}
		outcome = streamOutcome{counted: true, isError: true, httpStatus: http.StatusOK, elapsed: time.Since(start)}
		metrics.BackendErrors.WithLabelValues(backendName).Inc()
		metrics.RequestsTotal.WithLabelValues(backendName, req.Method, "backend_error").Inc()
		snap.breaker.RecordFailure()
		metrics.BreakerState.WithLabelValues(backendName).Set(float64(breakerStateValue(snap.breaker.State())))
		g.syncTenantBreakerMetrics()
		log.Error("backend stream failed", "error", err, "latency_ms", time.Since(start).Milliseconds())
		errResp := backend.Response{JSONRPC: "2.0", ID: id, Error: &backend.Error{
			Code: jsonRPCErrorCodeBackendFailure, Message: "backend error: " + err.Error(),
		}}
		encoded, encErr := json.Marshal(errResp)
		if encErr != nil {
			return
		}
		writeSSEData(w, encoded)
		flusher.Flush()
	}

	wantID, _ := json.Marshal(id)
	responded := false
	for {
		payload, err := stream.Next()
		if err != nil {
			if !responded {
				if err == io.EOF {
					fail(errors.New("SSE stream had no JSON-RPC response matching the request id"))
				} else {
					fail(err)
				}
				return outcome
			}
			// The response already went out, so the outcome is
			// recorded and the client already has its answer: a
			// late failure or close just ends the stream quietly
			// — no error event, no breaker change.
			if r.Context().Err() != nil {
				log.Info("stream ended", "reason", "client_disconnected")
			} else if err == io.EOF {
				log.Info("stream ended", "reason", "backend_closed")
			} else {
				log.Info("stream ended", "reason", "backend_error", "error", err)
			}
			return outcome
		}
		// Classify the event. Only well-formed JSON-RPC 2.0
		// messages are relayed; anything else is skipped, like
		// the single-response path skips non-matching events.
		var probe struct {
			JSONRPC string `json:"jsonrpc"`
			Method  string `json:"method"`
			ID      any    `json:"id"`
		}
		if err := json.Unmarshal(payload, &probe); err != nil || probe.JSONRPC != "2.0" {
			continue
		}
		if probe.Method != "" {
			if probe.ID != nil {
				continue // server request: never relayed (see doc)
			}
			// Server notification (progress, logging): relay live.
			writeSSEData(w, payload)
			flusher.Flush()
			continue
		}
		if probe.ID == nil {
			continue // neither a response nor a notification; skip
		}
		gotID, err := json.Marshal(probe.ID)
		if err != nil || string(gotID) != string(wantID) {
			continue // a response to some other request; skip
		}
		if responded {
			continue // the request is already answered; a late duplicate is not relayed again
		}
		var resp backend.Response
		if err := json.Unmarshal(payload, &resp); err != nil || resp.JSONRPC != "2.0" {
			continue // malformed response; keep waiting
		}
		// The response: filter tools/list like the single-response
		// path, re-stamp the client's id, and relay it.
		resp.JSONRPC = "2.0"
		resp.ID = id
		if req.Method == "tools/list" && resp.Error == nil && resp.Result != nil {
			filterToolsList(snap.cfg.ToolFilter, &resp)
			rewriteToolsList(snap.cfg.SchemaRewrites, &resp)
			filterToolsListByScope(toolScopes, scopes, &resp)
		}
		if req.Method == "tools/call" && resp.Error == nil && resp.Result != nil {
			if name, _ := req.Params["name"].(string); name != "" {
				rewriteToolsCallResult(snap.cfg.ResponseRewrites, name, &resp)
			}
		}
		if req.Method == "tools/call" && g.cloudMode && cloudKey != nil && toolCallName != "" {
			g.enforceCloudResponseSecrets(w, r, log, cloudKey, backendName, toolCallName, id, argSecretFindings, &resp, true)
		}
		encoded, err := json.Marshal(resp)
		if err != nil {
			log.Error("failed to encode response", "error", err)
			fail(fmt.Errorf("failed to encode response: %w", err))
			return outcome
		}
		writeSSEData(w, encoded)
		flusher.Flush()

		// The response arrived: record the outcome like the
		// single-response path. A JSON-RPC error is a valid
		// response, not a transport failure, so it still counts
		// as a breaker success.
		elapsed := time.Since(start)
		observeCallLatency(backendName, req, elapsed, false)
		snap.breaker.RecordSuccess()
		metrics.BreakerState.WithLabelValues(backendName).Set(float64(breakerStateValue(snap.breaker.State())))
		g.syncTenantBreakerMetrics()
		status := "ok"
		if resp.Error != nil {
			status = "rpc_error"
		}
		metrics.RequestsTotal.WithLabelValues(backendName, req.Method, status).Inc()
		log.Info("request served", "cache", "stream", "latency_ms", elapsed.Milliseconds(), "status", status)
		outcome = streamOutcome{counted: true, isError: resp.Error != nil, httpStatus: http.StatusOK, elapsed: elapsed}
		responded = true
		// Keep draining: notifications that arrive after the
		// response are relayed too (see the doc comment), until
		// the backend closes the stream or the client goes away.
	}
}

// forwardNotification sends a notification to the backend fire-and-forget.
// The client always gets 202 Accepted from handleMCP regardless of the
// outcome here: the client asked for acceptance, not delivery
// confirmation. An open breaker drops the notification (nothing is
// attempted). A forward failure counts against the breaker like any other
// backend failure, and is logged and counted in metrics.
func (g *Gateway) forwardNotification(ctx context.Context, log *slog.Logger, snap backendSnapshot, backendName string, req *backend.Request) {
	log = log.With("method", req.Method)
	if err := snap.breaker.Allow(); err != nil {
		if errors.Is(err, breaker.ErrOpen) {
			metrics.NotificationsTotal.WithLabelValues(backendName, req.Method, "dropped").Inc()
			log.Info("notification dropped", "reason", "circuit_open")
		}
		return
	}
	if snap.health != nil && !snap.health.Healthy() {
		metrics.NotificationsTotal.WithLabelValues(backendName, req.Method, "dropped").Inc()
		log.Info("notification dropped", "reason", "backend_unhealthy")
		return
	}
	if err := snap.backend.Notify(ctx, req.Method, req.Params); err != nil {
		snap.breaker.RecordFailure()
		metrics.BreakerState.WithLabelValues(backendName).Set(float64(breakerStateValue(snap.breaker.State())))
		g.syncTenantBreakerMetrics()
		metrics.NotificationsTotal.WithLabelValues(backendName, req.Method, "failed").Inc()
		log.Error("notification forward failed", "error", err)
		return
	}
	snap.breaker.RecordSuccess()
	metrics.BreakerState.WithLabelValues(backendName).Set(float64(breakerStateValue(snap.breaker.State())))
	g.syncTenantBreakerMetrics()
	metrics.NotificationsTotal.WithLabelValues(backendName, req.Method, "forwarded").Inc()
	log.Info("notification forwarded")
}

// cachedPayload is what the response cache stores: the result/error of a
// backend response, without the request id.
type cachedPayload struct {
	Result map[string]any `json:"result,omitempty"`
	Error  *backend.Error `json:"error,omitempty"`
}

// observeCallLatency records backend call latency, plus the
// per-tool breakdown for tools/call and the handshake breakdown
// for initialize / tools/list.
func observeCallLatency(backendName string, req *backend.Request, elapsed time.Duration, failed bool) {
	metrics.RequestDuration.WithLabelValues(backendName).Observe(elapsed.Seconds())
	if req.Method == "tools/call" {
		name, _ := req.Params["name"].(string)
		metrics.ObserveToolCall(backendName, name, elapsed.Seconds())
	}
	if phase := metrics.HandshakePhase(req.Method); phase != "" {
		outcome := "ok"
		if failed {
			outcome = "error"
		}
		metrics.ObserveHandshake(backendName, phase, outcome, elapsed.Seconds())
	}
}

// breakerStateValue maps a breaker state to its Prometheus gauge value.
func breakerStateValue(s breaker.State) int {
	switch s {
	case breaker.Open:
		return 2
	case breaker.HalfOpen:
		return 1
	default:
		return 0
	}
}
