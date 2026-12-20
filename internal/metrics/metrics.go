// Package metrics exposes Prometheus metrics for the gateway.
//
// Metric names:
//   - mcpgate_requests_total{backend,method,status} — requests by outcome
//     (status: ok, rpc_error, backend_error, rejected)
//   - mcpgate_request_duration_seconds{backend} — backend call latency
//   - mcpgate_tool_call_duration_seconds{backend,tool} — tools/call
//     latency per tool; tool names are client-supplied, so distinct
//     tools per backend are capped (see ObserveToolCall) and overflow
//     folds into tool="_other"
//   - mcpgate_handshake_duration_seconds{backend,phase,outcome} —
//     initialize / tools/list latency (phase: initialize, tools_list;
//     outcome: ok, error, cache_hit). Cache hits are separate so
//     they do not pollute the backend cold-start distribution
//   - mcpgate_cache_hits_total{backend,method} / mcpgate_cache_misses_total
//   - mcpgate_cache_errors_total — Redis-backed cache errors
//     (each failed operation fails open: miss on read, dropped write)
//   - mcpgate_backend_errors_total{backend}
//   - mcpgate_breaker_state{backend} — 0 closed, 1 half-open, 2 open
//   - mcpgate_backend_health{backend} — 1 healthy, 0 unhealthy; only
//     present for backends with health checks enabled
//   - mcpgate_backend_endpoints_healthy{backend} — endpoints currently
//     in rotation; only present for backends with endpoints configured
//   - mcpgate_sticky_pin_total{backend,result} — sticky-session pin
//     lookups by outcome (result: hit, miss, reroute); only counts
//     requests that carried a session ID into a sticky pool
//   - mcpgate_sticky_pins{backend} — active sticky-session pins per
//     pooled backend; only present for sticky pooled backends
//   - mcpgate_rate_limit_rejections_total{key_name}
//   - mcpgate_rate_limit_errors_total — Redis-backed limiter errors
//     (each failed check fails open, so the request is allowed)
//   - mcpgate_notifications_total{backend,method,status} — notifications by
//     outcome (status: forwarded, dropped, failed)
//   - mcpgate_config_reloads_total{result} — config reload attempts by
//     outcome (result: applied, rejected)
//   - mcpgate_cloud_requests_rejected_total{reason} — cloud-mode pre-body
//     rejected requests by reason (unauthorized, unknown_backend,
//     wrong_tenant, quota_exceeded)
//   - mcpgate_cloud_tenant_backends — loaded tenant backends in cloud mode
//   - mcpgate_cloud_tenant_breakers{state} — tenant backend breaker counts by
//     state (closed, half_open, open)
//   - mcpgate_cloud_tenant_breaker_state{user_id,server} — per-tenant-backend
//     breaker state (0 closed, 1 half-open, 2 open)
//   - mcpgate_cloud_usage_flush_total{result} — cloud usage flush attempts by
//     outcome (ok, error)
//   - mcpgate_cloud_usage_pending_calls — buffered unflushed tools/call count
//   - mcpgate_cloud_tenant_refresh_total{trigger,result} — tenant registry
//     refresh attempts by trigger (poke, poll, startup) and outcome (ok, error)
package metrics

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	RequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_requests_total",
		Help: "Total gateway requests by backend, method, and outcome status.",
	}, []string{"backend", "method", "status"})

	RequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "mcpgate_request_duration_seconds",
		Help:    "Backend call latency in seconds.",
		Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	}, []string{"backend"})

	// ToolCallDuration breaks tools/call latency down per tool.
	// Record through ObserveToolCall, never directly: the tool label
	// is client-supplied and needs the cardinality cap.
	ToolCallDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "mcpgate_tool_call_duration_seconds",
		Help:    "tools/call latency in seconds by backend and tool. Tools past the per-backend cap fold into tool=\"_other\".",
		Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	}, []string{"backend", "tool"})

	// HandshakeDuration times the initialize / tools/list phases
	// per backend. Clients that do not wait for MCP servers (e.g.
	// Codex) silently proceed with no tools when the handshake is
	// slow, so this latency needs its own series instead of hiding
	// inside the all-methods request histogram.
	HandshakeDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "mcpgate_handshake_duration_seconds",
		Help:    "initialize/tools/list handshake latency in seconds by backend, phase (initialize, tools_list) and outcome (ok, error, cache_hit).",
		Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	}, []string{"backend", "phase", "outcome"})

	CacheHits = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_cache_hits_total",
		Help: "Cache hits by backend and method.",
	}, []string{"backend", "method"})

	CacheMisses = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_cache_misses_total",
		Help: "Cache misses by backend and method.",
	}, []string{"backend", "method"})

	CacheErrors = promauto.NewCounter(prometheus.CounterOpts{
		Name: "mcpgate_cache_errors_total",
		Help: "Redis-backed cache operations that errored and failed open (miss on read, dropped write).",
	})

	BackendErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_backend_errors_total",
		Help: "Backend transport errors by backend.",
	}, []string{"backend"})

	BreakerState = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mcpgate_breaker_state",
		Help: "Circuit breaker state by backend: 0 closed, 1 half-open, 2 open.",
	}, []string{"backend"})

	BackendHealth = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mcpgate_backend_health",
		Help: "Backend health-check state by backend: 1 healthy, 0 unhealthy. Only set for backends with health checks enabled.",
	}, []string{"backend"})

	EndpointsHealthy = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mcpgate_backend_endpoints_healthy",
		Help: "Endpoints currently in rotation per pooled backend. Only set for backends with endpoints configured.",
	}, []string{"backend"})

	StickyPinTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_sticky_pin_total",
		Help: "Sticky-session pin lookups by backend and outcome (hit, miss, reroute).",
	}, []string{"backend", "result"})

	StickyPins = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mcpgate_sticky_pins",
		Help: "Current number of active sticky-session pins per pooled backend.",
	}, []string{"backend"})

	RateLimitRejections = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_rate_limit_rejections_total",
		Help: "Rate-limited requests by API key name.",
	}, []string{"key_name"})

	RateLimitErrors = promauto.NewCounter(prometheus.CounterOpts{
		Name: "mcpgate_rate_limit_errors_total",
		Help: "Redis-backed rate-limit checks that errored and failed open (request allowed).",
	})

	NotificationsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_notifications_total",
		Help: "Notifications by backend, method, and outcome status (forwarded, dropped, failed).",
	}, []string{"backend", "method", "status"})

	ConfigReloads = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_config_reloads_total",
		Help: "Config reload attempts by outcome (applied, rejected).",
	}, []string{"result"})

	CloudRequestsRejected = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_cloud_requests_rejected_total",
		Help: "Cloud-mode pre-body rejected requests by reason (unauthorized, unknown_backend, wrong_tenant, quota_exceeded).",
	}, []string{"reason"})

	CloudTenantBackends = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "mcpgate_cloud_tenant_backends",
		Help: "Current number of loaded tenant backends in cloud mode.",
	})

	CloudTenantBreakers = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mcpgate_cloud_tenant_breakers",
		Help: "Current number of tenant backends in each circuit breaker state (closed, half_open, open).",
	}, []string{"state"})

	// CloudTenantBreakerState exposes per-tenant-backend circuit breaker state.
	// Deliberate deviation from M1 D3 (which avoided per-user Prometheus labels):
	// mcpgate_breaker_state{backend} is keyed only by server name, so same-named
	// servers across different tenants share one series (spec §0 audit). Keying
	// by (user_id, server) uniquely identifies each tenant backend (enforced by
	// UNIQUE(user_id, name) in the store) while keeping cardinality bounded by
	// tenant backends (<= 5 servers/user, small M1 tenant count).
	CloudTenantBreakerState = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mcpgate_cloud_tenant_breaker_state",
		Help: "Per-tenant-backend circuit breaker state: 0 closed, 1 half-open, 2 open.",
	}, []string{"user_id", "server"})

	CloudUsageFlushTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_cloud_usage_flush_total",
		Help: "Cloud usage buffer flush attempts by outcome (ok, error).",
	}, []string{"result"})

	CloudUsagePendingCalls = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "mcpgate_cloud_usage_pending_calls",
		Help: "Buffered unflushed tools/call count in cloud mode.",
	})

	CloudTenantRefreshTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "mcpgate_cloud_tenant_refresh_total",
		Help: "Tenant registry refresh attempts by trigger (poke, poll, startup) and outcome (ok, error).",
	}, []string{"trigger", "result"})
)

// maxToolSeries caps distinct tool label values per backend in
// ToolCallDuration. Real backends expose far fewer tools than this;
// the cap exists because tool names arrive from clients, and an
// uncapped label would let a client mint unbounded series.
const maxToolSeries = 256

var (
	toolSeriesMu sync.Mutex
	toolSeries   = map[string]map[string]struct{}{}
)

// ObserveToolCall records one tools/call latency sample. The first
// maxToolSeries distinct tools per backend get their own series;
// later tools fold into tool="_other". An empty tool name records
// nothing.
func ObserveToolCall(backend, tool string, seconds float64) {
	if tool == "" {
		return
	}
	toolSeriesMu.Lock()
	seen := toolSeries[backend]
	if seen == nil {
		seen = map[string]struct{}{}
		toolSeries[backend] = seen
	}
	if _, ok := seen[tool]; !ok {
		if len(seen) >= maxToolSeries {
			tool = "_other"
		} else {
			seen[tool] = struct{}{}
		}
	}
	toolSeriesMu.Unlock()
	ToolCallDuration.WithLabelValues(backend, tool).Observe(seconds)
}

// ObserveHandshake records one initialize / tools/list latency
// sample. Phase and outcome are gateway-controlled values
// (initialize|tools_list, ok|error|cache_hit), so no cardinality
// cap is needed.
func ObserveHandshake(backend, phase, outcome string, seconds float64) {
	HandshakeDuration.WithLabelValues(backend, phase, outcome).Observe(seconds)
}

// HandshakePhase maps a JSON-RPC method to its handshake phase, or
// "" for methods that are not part of the handshake.
func HandshakePhase(method string) string {
	switch method {
	case "initialize":
		return "initialize"
	case "tools/list":
		return "tools_list"
	default:
		return ""
	}
}
