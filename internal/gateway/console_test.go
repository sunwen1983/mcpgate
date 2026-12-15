package gateway_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/sunwen1983/mcpgate/internal/gateway"
)

// The console shell is a static page with no data in it: it must load
// without a key (the browser has nowhere to put one yet) and must not
// leak key values or backend credentials.
func TestConsoleShellServesWithoutKey(t *testing.T) {
	srv := gateway.NewTestServer(t, testConfig(), &fakeBackend{})
	defer srv.Close()

	status, body := get(t, srv, "/admin/console", "")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/console = %d, want 200: %s", status, body)
	}
	html := string(body)
	for _, want := range []string{"mcpgate console", "/admin/status", "/admin/stats", "/admin/cache/invalidate", "/admin/reload"} {
		if !strings.Contains(html, want) {
			t.Errorf("console page missing %q", want)
		}
	}
	if strings.Contains(html, "key-alice") || strings.Contains(html, "key-bob") {
		t.Error("console page leaks an API key value")
	}
}

func TestAdminStatsRequiresKey(t *testing.T) {
	srv := gateway.NewTestServer(t, testConfig(), &fakeBackend{})
	defer srv.Close()

	if status, _ := get(t, srv, "/admin/stats", ""); status != http.StatusUnauthorized {
		t.Errorf("GET /admin/stats without key = %d, want 401", status)
	}
	if status, _ := get(t, srv, "/admin/stats", "wrong"); status != http.StatusUnauthorized {
		t.Errorf("GET /admin/stats with wrong key = %d, want 401", status)
	}
}

type statsResponse struct {
	Status   string `json:"status"`
	Backends []struct {
		Name          string           `json:"name"`
		Requests      map[string]int64 `json:"requests"`
		CacheHits     int64            `json:"cache_hits"`
		CacheMisses   int64            `json:"cache_misses"`
		BackendErrors int64            `json:"backend_errors"`
	} `json:"backends"`
	Keys []struct {
		Name        string `json:"name"`
		Requests    int64  `json:"requests"`
		RateLimited int64  `json:"rate_limited"`
		LastSeen    string `json:"last_seen"`
	} `json:"keys"`
}

func TestAdminStatsReportsPerKeyAndBackendTraffic(t *testing.T) {
	srv := gateway.NewTestServer(t, testConfig(), &fakeBackend{})
	defer srv.Close()

	// Two calls as alice (second tools/list is a cache hit), one as bob.
	for i := 0; i < 2; i++ {
		if status, _, body := post(t, srv, "/mcp/fake", "key-alice",
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); status != http.StatusOK {
			t.Fatalf("alice call %d: status = %d: %s", i, status, body)
		}
	}
	if status, _, body := post(t, srv, "/mcp/fake", "key-bob",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); status != http.StatusOK {
		t.Fatalf("bob call: status = %d: %s", status, body)
	}

	status, body := get(t, srv, "/admin/stats", "key-alice")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/stats = %d: %s", status, body)
	}
	if strings.Contains(string(body), "key-alice") {
		t.Error("/admin/stats leaks an API key value")
	}
	var v statsResponse
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("parse /admin/stats: %v", err)
	}
	keys := map[string]int64{}
	for _, k := range v.Keys {
		keys[k.Name] = k.Requests
		if k.LastSeen == "" {
			t.Errorf("key %s has empty last_seen", k.Name)
		}
	}
	if keys["alice"] != 2 || keys["bob"] != 1 {
		t.Errorf("per-key requests = %v, want alice=2 bob=1", keys)
	}
	var fake *struct {
		Name          string           `json:"name"`
		Requests      map[string]int64 `json:"requests"`
		CacheHits     int64            `json:"cache_hits"`
		CacheMisses   int64            `json:"cache_misses"`
		BackendErrors int64            `json:"backend_errors"`
	}
	for i := range v.Backends {
		if v.Backends[i].Name == "fake" {
			fake = &v.Backends[i]
		}
	}
	if fake == nil {
		t.Fatalf("/admin/stats backends = %+v, want a fake entry", v.Backends)
	}
	if fake.Requests["ok"] < 3 {
		t.Errorf("fake ok requests = %d, want >= 3", fake.Requests["ok"])
	}
	if fake.CacheHits < 1 {
		t.Errorf("fake cache hits = %d, want >= 1 (second tools/list)", fake.CacheHits)
	}
}
