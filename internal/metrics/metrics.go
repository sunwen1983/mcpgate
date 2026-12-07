// Package metrics exposes Prometheus metrics for the gateway.
//
// Metric names:
//   - mcpgate_requests_total{backend,method,status} — requests by outcome
//     (status: ok, rpc_error, backend_error, rejected)
//   - mcpgate_request_duration_seconds{backend} — backend call latency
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
package metrics

import (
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
)
