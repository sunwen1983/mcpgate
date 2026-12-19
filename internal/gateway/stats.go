package gateway

// Runtime statistics for the web console (GET /admin/stats).
//
// Per-backend numbers come from the same Prometheus counters /metrics
// exports, gathered in-process so the console and Prometheus can never
// disagree. Per-key traffic is counted here instead: requests_total
// deliberately has no key label (cardinality), so the gateway keeps a
// small in-memory tally keyed by API key name — names only, never key
// values. The tally is per-process and resets on restart, like the
// counters it sits next to.

import (
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// keyTraffic is one API key's in-memory traffic tally.
type keyTraffic struct {
	requests    int64
	rateLimited int64
	lastSeen    time.Time
}

// keyTrafficTracker counts authenticated requests per API key name.
type keyTrafficTracker struct {
	mu   sync.Mutex
	keys map[string]*keyTraffic
}

func newKeyTrafficTracker() *keyTrafficTracker {
	return &keyTrafficTracker{keys: map[string]*keyTraffic{}}
}

func (t *keyTrafficTracker) record(name string, rateLimited bool, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := t.keys[name]
	if k == nil {
		k = &keyTraffic{}
		t.keys[name] = k
	}
	k.requests++
	if rateLimited {
		k.rateLimited++
	}
	k.lastSeen = at
}

type keyStats struct {
	Name        string `json:"name"`
	Requests    int64  `json:"requests"`
	RateLimited int64  `json:"rate_limited"`
	LastSeen    string `json:"last_seen"`
}

func (t *keyTrafficTracker) snapshot() []keyStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]keyStats, 0, len(t.keys))
	for name, k := range t.keys {
		out = append(out, keyStats{
			Name:        name,
			Requests:    k.requests,
			RateLimited: k.rateLimited,
			LastSeen:    k.lastSeen.Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

type backendStats struct {
	Name          string           `json:"name"`
	Requests      map[string]int64 `json:"requests"`
	CacheHits     int64            `json:"cache_hits"`
	CacheMisses   int64            `json:"cache_misses"`
	BackendErrors int64            `json:"backend_errors"`
	AvgLatencyMs  float64          `json:"avg_latency_ms"`
	LatencyCalls  int64            `json:"latency_calls"`
}

// gatherBackendStats folds the Prometheus families the console shows
// into one entry per backend label value.
func gatherBackendStats() ([]backendStats, error) {
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		return nil, err
	}
	byName := map[string]*backendStats{}
	get := func(name string) *backendStats {
		b := byName[name]
		if b == nil {
			b = &backendStats{Name: name, Requests: map[string]int64{}}
			byName[name] = b
		}
		return b
	}
	label := func(m *dto.Metric, name string) string {
		for _, l := range m.Label {
			if l.GetName() == name {
				return l.GetValue()
			}
		}
		return ""
	}
	for _, fam := range families {
		switch fam.GetName() {
		case "mcpgate_requests_total":
			for _, m := range fam.Metric {
				get(label(m, "backend")).Requests[label(m, "status")] += int64(m.Counter.GetValue())
			}
		case "mcpgate_cache_hits_total":
			for _, m := range fam.Metric {
				get(label(m, "backend")).CacheHits += int64(m.Counter.GetValue())
			}
		case "mcpgate_cache_misses_total":
			for _, m := range fam.Metric {
				get(label(m, "backend")).CacheMisses += int64(m.Counter.GetValue())
			}
		case "mcpgate_backend_errors_total":
			for _, m := range fam.Metric {
				get(label(m, "backend")).BackendErrors += int64(m.Counter.GetValue())
			}
		case "mcpgate_request_duration_seconds":
			for _, m := range fam.Metric {
				b := get(label(m, "backend"))
				b.LatencyCalls += int64(m.Histogram.GetSampleCount())
				if b.LatencyCalls > 0 {
					b.AvgLatencyMs = m.Histogram.GetSampleSum() / float64(b.LatencyCalls) * 1000
				}
			}
		}
	}
	out := make([]backendStats, 0, len(byName))
	for _, b := range byName {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// handleAdminStats reports per-backend and per-key traffic counters
// for the web console. GET only; authenticated exactly like
// /admin/status (operator key in cloud mode, any API key otherwise).
//
//	GET /admin/stats → 200 {"status":"ok","backends":[...],"keys":[...]}
func (g *Gateway) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if g.cloudMode {
		if !g.authenticateOperator(r) {
			http.Error(w, "missing or invalid operator key", http.StatusUnauthorized)
			return
		}
	} else {
		g.mu.RLock()
		authn := g.auth
		g.mu.RUnlock()
		if _, ok := authn.Authenticate(r); !ok {
			http.Error(w, "missing or invalid API key", http.StatusUnauthorized)
			return
		}
	}
	backends, err := gatherBackendStats()
	if err != nil {
		g.logger.Warn("gather stats failed", "error", err)
		http.Error(w, "stats unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":   "ok",
		"backends": backends,
		"keys":     g.keyTraffic.snapshot(),
	})
}
