// Per-tenant backend health tracker and loopback health snapshot endpoint
// (dashboards spec §3.3 DA-2, §5.6, Slice D7).
//
// Each tenant backend keeps its recent request/5xx counters in gateway memory
// (a 5×1-minute ring plus lastSuccessAt/lastFailureAt) so the control plane
// can pull per-server health over localhost GET /admin/tenants/health without
// contending on SQLite. The snapshot carries no URLs, headers, or credentials.
package gateway

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/sunwen1983/mcpgate/internal/breaker"
	"github.com/sunwen1983/mcpgate/internal/metrics"
)

const healthWindowMinutes = 5

type healthBucket struct {
	minute       int64
	set          bool
	requests     int
	errors5xx    int
	rejectedOpen int
}

type healthWindowSnapshot struct {
	requests      int
	errors5xx     int
	rejectedOpen  int
	lastSuccessAt time.Time
	lastFailureAt time.Time
}

// tenantHealthTracker maintains in-memory rolling 5-minute health counters
// and last-success/last-failure timestamps for one tenant backend.
type tenantHealthTracker struct {
	mu            sync.Mutex
	lastSuccessAt time.Time
	lastFailureAt time.Time
	buckets       [healthWindowMinutes]healthBucket
}

func newTenantHealthTracker() *tenantHealthTracker {
	return &tenantHealthTracker{}
}

// record updates the 5-minute ring and timestamps for one response whose
// HTTP status was sent to the client. Status >= 500 (502 backend error,
// 503 breaker open/unhealthy, 500 internal) counts as a 5xx error; JSON-RPC
// errors returned over HTTP 200 are NOT 5xx.
func (t *tenantHealthTracker) record(httpStatus int, at time.Time) {
	slot := at.UTC().Truncate(time.Minute).Unix() / 60
	idx := int((slot%healthWindowMinutes + healthWindowMinutes) % healthWindowMinutes)

	t.mu.Lock()
	defer t.mu.Unlock()

	b := &t.buckets[idx]
	if !b.set || b.minute != slot {
		if !b.set || slot > b.minute {
			*b = healthBucket{minute: slot, set: true}
		}
	}
	if b.minute == slot {
		b.requests++
		if httpStatus >= 500 {
			b.errors5xx++
			if httpStatus == http.StatusServiceUnavailable {
				b.rejectedOpen++
			}
		}
	}
	if httpStatus >= 500 {
		if at.After(t.lastFailureAt) {
			t.lastFailureAt = at
		}
	} else {
		if at.After(t.lastSuccessAt) {
			t.lastSuccessAt = at
		}
	}
}

// snapshot sums the buckets falling within the 5-minute window ending at now.
func (t *tenantHealthTracker) snapshot(now time.Time) healthWindowSnapshot {
	nowMin := now.UTC().Truncate(time.Minute).Unix() / 60

	t.mu.Lock()
	defer t.mu.Unlock()

	snap := healthWindowSnapshot{
		lastSuccessAt: t.lastSuccessAt,
		lastFailureAt: t.lastFailureAt,
	}
	for _, b := range t.buckets {
		if !b.set {
			continue
		}
		diff := nowMin - b.minute
		if diff >= 0 && diff < healthWindowMinutes {
			snap.requests += b.requests
			snap.errors5xx += b.errors5xx
			snap.rejectedOpen += b.rejectedOpen
		}
	}
	return snap
}

// syncTenantBreakerMetricsLocked recomputes the aggregate
// mcpgate_cloud_tenant_breakers{state} counts and updates the per-backend
// mcpgate_cloud_tenant_breaker_state{user_id,server} gauges.
// Callers must hold g.mu (read or write).
func (g *Gateway) syncTenantBreakerMetricsLocked() {
	var closedCount, halfOpenCount, openCount int
	for k, st := range g.tenantBackends {
		s := st.breaker.State()
		switch s {
		case breaker.Open:
			openCount++
		case breaker.HalfOpen:
			halfOpenCount++
		default:
			closedCount++
		}
		metrics.CloudTenantBreakerState.WithLabelValues(k.userID, k.server).Set(float64(breakerStateValue(s)))
	}
	metrics.CloudTenantBreakers.WithLabelValues("closed").Set(float64(closedCount))
	metrics.CloudTenantBreakers.WithLabelValues("half_open").Set(float64(halfOpenCount))
	metrics.CloudTenantBreakers.WithLabelValues("open").Set(float64(openCount))
}

// syncTenantBreakerMetrics refreshes cloud tenant breaker gauges.
// No-op in OSS mode.
func (g *Gateway) syncTenantBreakerMetrics() {
	if !g.cloudMode {
		return
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	g.syncTenantBreakerMetricsLocked()
}

type tenantHealthPayload struct {
	AsOf           string               `json:"as_of"`
	TenantBackends int                  `json:"tenant_backends"`
	Servers        []tenantServerHealth `json:"servers"`
}

// tenantServerHealth is the exact §3.3 per-server health JSON shape.
// It deliberately omits URLs, headers, auth config, and credentials.
type tenantServerHealth struct {
	UserID        string  `json:"user_id"`
	ServerID      string  `json:"server_id"`
	Server        string  `json:"server"`
	Breaker       string  `json:"breaker"`
	Requests5m    int     `json:"requests_5m"`
	Errors5xx5m   int     `json:"errors_5xx_5m"`
	LastSuccessAt *string `json:"last_success_at"`
	LastFailureAt *string `json:"last_failure_at"`
}

func formatOptionalRFC3339(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// handleTenantHealth returns per-tenant backend breaker states and 5-minute
// rolling counters from gateway memory. GET only, loopback-only, and
// authenticated with X-Tenant-Reload-Secret (matching handleTenantReload).
//
//	GET /admin/tenants/health → 200 {"as_of":"...","tenant_backends":N,"servers":[...]}
func (g *Gateway) handleTenantHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !isLoopbackAddr(r.RemoteAddr) {
		http.Error(w, "tenant health is localhost-only", http.StatusForbidden)
		return
	}
	if g.tenantReloadSecret == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"tenant health is not configured"}` + "\n"))
		return
	}
	if subtle.ConstantTimeCompare(
		[]byte(r.Header.Get("X-Tenant-Reload-Secret")),
		[]byte(g.tenantReloadSecret),
	) != 1 {
		http.Error(w, "missing or invalid reload secret", http.StatusUnauthorized)
		return
	}

	now := g.now()
	g.mu.RLock()
	g.syncTenantBreakerMetricsLocked()
	servers := make([]tenantServerHealth, 0, len(g.tenantBackends))
	for k, st := range g.tenantBackends {
		var ws healthWindowSnapshot
		if st.tracker != nil {
			ws = st.tracker.snapshot(now)
		}
		servers = append(servers, tenantServerHealth{
			UserID:        k.userID,
			ServerID:      st.serverID,
			Server:        k.server,
			Breaker:       st.breaker.State().String(),
			Requests5m:    ws.requests,
			Errors5xx5m:   ws.errors5xx,
			LastSuccessAt: formatOptionalRFC3339(ws.lastSuccessAt),
			LastFailureAt: formatOptionalRFC3339(ws.lastFailureAt),
		})
	}
	count := len(g.tenantBackends)
	g.mu.RUnlock()

	sort.Slice(servers, func(i, j int) bool {
		if servers[i].UserID != servers[j].UserID {
			return servers[i].UserID < servers[j].UserID
		}
		if servers[i].Server != servers[j].Server {
			return servers[i].Server < servers[j].Server
		}
		return servers[i].ServerID < servers[j].ServerID
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tenantHealthPayload{
		AsOf:           now.UTC().Format(time.RFC3339),
		TenantBackends: count,
		Servers:        servers,
	})
}
