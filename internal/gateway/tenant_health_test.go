package gateway_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
	"github.com/sunwen1983/mcpgate/internal/metrics"
)

// fakeClock is a thread-safe injectable clock for health window and
// breaker cooldown tests.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type tenantHealthResponse struct {
	AsOf           string                     `json:"as_of"`
	TenantBackends int                        `json:"tenant_backends"`
	Servers        []tenantServerHealthRecord `json:"servers"`
}

type tenantServerHealthRecord struct {
	UserID        string  `json:"user_id"`
	ServerID      string  `json:"server_id"`
	Server        string  `json:"server"`
	Breaker       string  `json:"breaker"`
	Requests5m    int     `json:"requests_5m"`
	Errors5xx5m   int     `json:"errors_5xx_5m"`
	LastSuccessAt *string `json:"last_success_at"`
	LastFailureAt *string `json:"last_failure_at"`
}

func (f *cloudFixture) getTenantHealth(t *testing.T, secret string) (int, []byte) {
	t.Helper()
	headers := map[string]string{}
	if secret != "" {
		headers["X-Tenant-Reload-Secret"] = secret
	}
	return f.get(t, "/admin/tenants/health", headers)
}

func decodeTenantHealth(t *testing.T, body []byte) tenantHealthResponse {
	t.Helper()
	var resp tenantHealthResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode /admin/tenants/health: %v (body=%s)", err, string(body))
	}
	return resp
}

// gatherMetricValue reads a single Prometheus gauge or counter value matching
// metricName and exact label key/value pairs from DefaultGatherer.
func gatherMetricValue(t *testing.T, metricName string, wantLabels map[string]string) (float64, bool) {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != metricName {
			continue
		}
		for _, m := range mf.GetMetric() {
			if len(m.GetLabel()) != len(wantLabels) {
				continue
			}
			match := true
			for _, l := range m.GetLabel() {
				if v, ok := wantLabels[l.GetName()]; !ok || v != l.GetValue() {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			if m.GetGauge() != nil {
				return m.GetGauge().GetValue(), true
			}
			if m.GetCounter() != nil {
				return m.GetCounter().GetValue(), true
			}
		}
	}
	return 0, false
}

// assertMetricLabelNames verifies every sample of metricName carries the
// exact sorted set of label names (and never any unexpected label like "key").
func assertMetricLabelNames(t *testing.T, metricName string, wantSorted []string) {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	found := false
	for _, mf := range mfs {
		if mf.GetName() != metricName {
			continue
		}
		found = true
		for _, m := range mf.GetMetric() {
			got := make([]string, 0, len(m.GetLabel()))
			for _, l := range m.GetLabel() {
				got = append(got, l.GetName())
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, wantSorted) {
				t.Fatalf("%s labels = %v, want %v", metricName, got, wantSorted)
			}
		}
	}
	if !found {
		t.Fatalf("%s not found in DefaultGatherer", metricName)
	}
}

// TestCloudTenantHealthBreakerOpenAnd503s is Slice D7 acceptance #1:
// Fake backend failing 5x -> breaker open -> endpoint reports breaker:"open",
// errors_5xx_5m >= 5, and subsequent 503 rejections counted in errors_5xx_5m.
func TestCloudTenantHealthBreakerOpenAnd503s(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	opts := cloudTestOpts()
	opts.Now = clk.Now
	f := newCloudFixture(t, opts)
	userID, key := f.addUser(t, 1, "alice")
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	fb := f.fakes["http://fake-a"]
	fb.err = errors.New("upstream down")

	// 5 failures trip the tenant breaker (threshold = 5).
	for i := 0; i < 5; i++ {
		if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusBadGateway {
			t.Fatalf("failure %d status = %d, want 502", i+1, status)
		}
	}
	// 2 subsequent calls hit the open breaker -> 503.
	for i := 0; i < 2; i++ {
		if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusServiceUnavailable {
			t.Fatalf("open-breaker call %d status = %d, want 503", i+1, status)
		}
	}

	status, body := f.getTenantHealth(t, "reload-secret-123")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/tenants/health = %d, want 200 (%s)", status, string(body))
	}
	resp := decodeTenantHealth(t, body)
	if resp.TenantBackends != 1 || len(resp.Servers) != 1 {
		t.Fatalf("health = %+v, want 1 server", resp)
	}
	s := resp.Servers[0]
	if s.UserID != userID || s.ServerID != srvID || s.Server != "srv" {
		t.Fatalf("server identity = %+v, want user=%s server_id=%s server=srv", s, userID, srvID)
	}
	if s.Breaker != "open" {
		t.Errorf("breaker = %q, want %q", s.Breaker, "open")
	}
	if s.Errors5xx5m != 7 {
		t.Errorf("errors_5xx_5m = %d, want 7 (5x 502 + 2x 503)", s.Errors5xx5m)
	}
	if s.Requests5m != 7 {
		t.Errorf("requests_5m = %d, want 7", s.Requests5m)
	}
	if s.LastFailureAt == nil || *s.LastFailureAt != "2026-12-08T10:00:00Z" {
		t.Errorf("last_failure_at = %v, want 2026-12-08T10:00:00Z", s.LastFailureAt)
	}
	if s.LastSuccessAt != nil {
		t.Errorf("last_success_at = %v, want nil", *s.LastSuccessAt)
	}
}

// TestCloudTenantHealthJSONRPCErrorNot5xx is Slice D7 acceptance #2:
// A JSON-RPC error response (HTTP 200) increments requests_5m but NOT errors_5xx_5m.
func TestCloudTenantHealthJSONRPCErrorNot5xx(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	opts := cloudTestOpts()
	opts.Now = clk.Now
	f := newCloudFixture(t, opts)
	userID, key := f.addUser(t, 1, "alice")
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	fb := f.fakes["http://fake-a"]
	fb.resp = func(req *backend.Request) *backend.Response {
		return &backend.Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &backend.Error{Code: -32602, Message: "invalid params"},
		}
	}

	for i := 0; i < 3; i++ {
		status, rpcResp := f.call(t, key, userID, "srv", callBody)
		if status != http.StatusOK || rpcResp.Error == nil {
			t.Fatalf("call %d = status %d err=%+v, want 200 with JSON-RPC error", i+1, status, rpcResp.Error)
		}
	}

	status, body := f.getTenantHealth(t, "reload-secret-123")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/tenants/health = %d, want 200", status)
	}
	resp := decodeTenantHealth(t, body)
	if len(resp.Servers) != 1 {
		t.Fatalf("servers len = %d, want 1", len(resp.Servers))
	}
	s := resp.Servers[0]
	if s.Requests5m != 3 {
		t.Errorf("requests_5m = %d, want 3", s.Requests5m)
	}
	if s.Errors5xx5m != 0 {
		t.Errorf("errors_5xx_5m = %d, want 0 (JSON-RPC errors are HTTP 200, not 5xx)", s.Errors5xx5m)
	}
	if s.Breaker != "closed" {
		t.Errorf("breaker = %q, want closed", s.Breaker)
	}
	if s.LastSuccessAt == nil {
		t.Errorf("last_success_at = nil, want non-nil")
	}
	if s.LastFailureAt != nil {
		t.Errorf("last_failure_at = %v, want nil", *s.LastFailureAt)
	}
}

// TestCloudTenantHealthWindowExpiresAfter6Minutes is Slice D7 acceptance #3:
// Fake clock advanced 6 minutes -> the 5-minute window counters drop to 0.
func TestCloudTenantHealthWindowExpiresAfter6Minutes(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	opts := cloudTestOpts()
	opts.Now = clk.Now
	f := newCloudFixture(t, opts)
	userID, key := f.addUser(t, 1, "alice")
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	fb := f.fakes["http://fake-a"]

	// 2 successes + 2 failures at t0.
	for i := 0; i < 2; i++ {
		if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusOK {
			t.Fatalf("ok call %d = %d, want 200", i+1, status)
		}
	}
	fb.err = errors.New("boom")
	for i := 0; i < 2; i++ {
		if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusBadGateway {
			t.Fatalf("fail call %d = %d, want 502", i+1, status)
		}
	}

	status, body := f.getTenantHealth(t, "reload-secret-123")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/tenants/health at t0 = %d, want 200", status)
	}
	before := decodeTenantHealth(t, body)
	if before.Servers[0].Requests5m != 4 || before.Servers[0].Errors5xx5m != 2 {
		t.Fatalf("at t0 = %+v, want requests_5m=4 errors_5xx_5m=2", before.Servers[0])
	}

	// Advance fake clock 6 minutes -> window counters drop to 0.
	clk.Advance(6 * time.Minute)
	status, body = f.getTenantHealth(t, "reload-secret-123")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/tenants/health at t0+6m = %d, want 200", status)
	}
	after := decodeTenantHealth(t, body)
	if after.AsOf != "2026-12-08T10:06:00Z" {
		t.Errorf("as_of = %q, want 2026-12-08T10:06:00Z", after.AsOf)
	}
	s := after.Servers[0]
	if s.Requests5m != 0 || s.Errors5xx5m != 0 {
		t.Errorf("after 6m window = requests_5m=%d errors_5xx_5m=%d, want 0 and 0", s.Requests5m, s.Errors5xx5m)
	}
	if s.LastSuccessAt == nil || s.LastFailureAt == nil {
		t.Errorf("timestamps lost after window expiry: last_success_at=%v last_failure_at=%v", s.LastSuccessAt, s.LastFailureAt)
	}

	// Verify ring wraparound & partial window retention: record 1 ok call at
	// +6m, advance 3m (+9m) and record 1 fail call, then at +11m only the +9m
	// fail remains in the 5-minute window.
	fb.err = nil
	if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusOK {
		t.Fatalf("call at +6m = %d, want 200", status)
	}
	clk.Advance(3 * time.Minute)
	fb.err = errors.New("late fail")
	if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusBadGateway {
		t.Fatalf("call at +9m = %d, want 502", status)
	}
	clk.Advance(2 * time.Minute) // now at +11m: +6m (diff=5) expired, +9m (diff=2) active
	status, body = f.getTenantHealth(t, "reload-secret-123")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/tenants/health at t0+11m = %d, want 200", status)
	}
	partial := decodeTenantHealth(t, body)
	if partial.Servers[0].Requests5m != 1 || partial.Servers[0].Errors5xx5m != 1 {
		t.Errorf("at +11m = %+v, want requests_5m=1 errors_5xx_5m=1", partial.Servers[0])
	}
}

// TestCloudTenantHealthAuthAndMethod is Slice D7 acceptance #4:
// Non-loopback RemoteAddr with the correct secret -> 403.
// Loopback + wrong secret -> 401.
// Secret unset -> 503.
// GET only (POST -> 405).
func TestCloudTenantHealthAuthAndMethod(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())

	// Non-loopback with correct secret -> 403.
	req := httptest.NewRequest(http.MethodGet, "/admin/tenants/health", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("X-Tenant-Reload-Secret", "reload-secret-123")
	rec := httptest.NewRecorder()
	f.g.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("non-loopback with right secret = %d, want 403", rec.Code)
	}

	// Loopback + wrong secret -> 401.
	if status, _ := f.getTenantHealth(t, "wrong-secret"); status != http.StatusUnauthorized {
		t.Errorf("loopback + wrong secret = %d, want 401", status)
	}
	// Loopback + missing secret -> 401.
	if status, _ := f.getTenantHealth(t, ""); status != http.StatusUnauthorized {
		t.Errorf("loopback + missing secret = %d, want 401", status)
	}

	// POST -> 405 (GET only).
	postReq, err := http.NewRequest(http.MethodPost, f.srv.URL+"/admin/tenants/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	postReq.Header.Set("X-Tenant-Reload-Secret", "reload-secret-123")
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /admin/tenants/health = %d, want 405", postResp.StatusCode)
	}

	// Loopback + right secret + GET -> 200.
	if status, _ := f.getTenantHealth(t, "reload-secret-123"); status != http.StatusOK {
		t.Errorf("loopback + right secret = %d, want 200", status)
	}

	// Secret unset -> 503.
	fNoSecret := newCloudFixture(t, gateway.CloudOptions{
		OperatorKey:        "op-key-123",
		TenantReloadSecret: "",
		ReloadPollInterval: -1,
	})
	if status, _ := fNoSecret.getTenantHealth(t, "reload-secret-123"); status != http.StatusServiceUnavailable {
		t.Errorf("secret unset = %d, want 503", status)
	}
}

// TestCloudTenantHealthResponseShapeNoSecrets is Slice D7 acceptance #5:
// Response body contains no url, headers, auth, or token fields; decode into
// map[string]any and assert each server entry's key set equals exactly the
// documented fields in spec §3.3.
func TestCloudTenantHealthResponseShapeNoSecrets(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userID, key := f.addUser(t, 1, "alice")
	secretURL := "https://secret-upstream.example.com/mcp?api_token=tok_leak_check"
	f.fakes[secretURL] = toolsBackend("tool-a")
	if _, err := f.store.CreateServer(context.Background(), userID, &cloud.Server{
		Name:      "github",
		URL:       secretURL,
		AuthType:  "bearer",
		AuthToken: "bearer_secret_xyz",
		Headers:   map[string]string{"X-Custom-Auth": "header_secret_abc"},
	}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	if status, _ := f.call(t, key, userID, "github", callBody); status != http.StatusOK {
		t.Fatalf("call = %d, want 200", status)
	}

	status, body := f.getTenantHealth(t, "reload-secret-123")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/tenants/health = %d, want 200", status)
	}
	bodyStr := string(body)
	for _, forbidden := range []string{
		secretURL,
		"secret-upstream.example.com",
		"tok_leak_check",
		"bearer_secret_xyz",
		"X-Custom-Auth",
		"header_secret_abc",
		"reload-secret-123",
	} {
		if strings.Contains(bodyStr, forbidden) {
			t.Errorf("health response leaked %q: %s", forbidden, bodyStr)
		}
	}

	var top map[string]any
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatalf("unmarshal top-level map: %v", err)
	}
	wantTopKeys := []string{"as_of", "servers", "tenant_backends"}
	gotTopKeys := make([]string, 0, len(top))
	for k := range top {
		gotTopKeys = append(gotTopKeys, k)
	}
	sort.Strings(gotTopKeys)
	if !reflect.DeepEqual(gotTopKeys, wantTopKeys) {
		t.Fatalf("top-level keys = %v, want %v", gotTopKeys, wantTopKeys)
	}

	serversRaw, ok := top["servers"].([]any)
	if !ok || len(serversRaw) != 1 {
		t.Fatalf("servers = %#v, want 1 entry", top["servers"])
	}
	entry, ok := serversRaw[0].(map[string]any)
	if !ok {
		t.Fatalf("servers[0] = %T, want map[string]any", serversRaw[0])
	}
	wantEntryKeys := []string{
		"breaker",
		"errors_5xx_5m",
		"last_failure_at",
		"last_success_at",
		"requests_5m",
		"server",
		"server_id",
		"user_id",
	}
	gotEntryKeys := make([]string, 0, len(entry))
	for k := range entry {
		gotEntryKeys = append(gotEntryKeys, k)
	}
	sort.Strings(gotEntryKeys)
	if !reflect.DeepEqual(gotEntryKeys, wantEntryKeys) {
		t.Fatalf("server entry keys = %v, want exact documented keys %v", gotEntryKeys, wantEntryKeys)
	}
}

// TestCloudTenantHealthSameServerNameTwoTenants is Slice D7 acceptance #6:
// Two tenants with the same server name -> two distinct entries by server_id.
// The mcpgate_cloud_tenant_breakers{state="open"} gauge counts both.
func TestCloudTenantHealthSameServerNameTwoTenants(t *testing.T) {
	// Ensure exported Prometheus metrics exist with the right types.
	var _ prometheus.Gauge = metrics.CloudTenantBackends
	var _ *prometheus.GaugeVec = metrics.CloudTenantBreakers

	f := newCloudFixture(t, cloudTestOpts())
	userA, keyA := f.addUser(t, 1, "alice")
	userB, keyB := f.addUser(t, 2, "bob")
	f.addServer(t, userA, "shared", "http://fake-a", "tool-a")
	f.addServer(t, userB, "shared", "http://fake-b", "tool-b")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvA := usageServerID(t, f.store, userA, "shared")
	srvB := usageServerID(t, f.store, userB, "shared")

	// Initially 2 closed tenant backends.
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_backends", nil); !ok || v != 2 {
		t.Fatalf("mcpgate_cloud_tenant_backends = (%v, %v), want 2", v, ok)
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breakers", map[string]string{"state": "closed"}); !ok || v != 2 {
		t.Fatalf("mcpgate_cloud_tenant_breakers{state=closed} = (%v, %v), want 2", v, ok)
	}

	// Trip both breakers open.
	f.fakes["http://fake-a"].err = errors.New("a down")
	f.fakes["http://fake-b"].err = errors.New("b down")
	for i := 0; i < 5; i++ {
		if status, _ := f.call(t, keyA, userA, "shared", callBody); status != http.StatusBadGateway {
			t.Fatalf("A failure %d = %d, want 502", i+1, status)
		}
		if status, _ := f.call(t, keyB, userB, "shared", callBody); status != http.StatusBadGateway {
			t.Fatalf("B failure %d = %d, want 502", i+1, status)
		}
	}

	status, body := f.getTenantHealth(t, "reload-secret-123")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/tenants/health = %d, want 200", status)
	}
	resp := decodeTenantHealth(t, body)
	if resp.TenantBackends != 2 || len(resp.Servers) != 2 {
		t.Fatalf("health = %+v, want 2 servers", resp)
	}
	byServerID := map[string]tenantServerHealthRecord{}
	for _, s := range resp.Servers {
		byServerID[s.ServerID] = s
	}
	if len(byServerID) != 2 {
		t.Fatalf("expected 2 distinct server_ids, got %+v", resp.Servers)
	}
	if got := byServerID[srvA]; got.UserID != userA || got.Server != "shared" || got.Breaker != "open" || got.Errors5xx5m != 5 {
		t.Errorf("tenant A entry = %+v, want user=%s server=shared breaker=open errors_5xx_5m=5", got, userA)
	}
	if got := byServerID[srvB]; got.UserID != userB || got.Server != "shared" || got.Breaker != "open" || got.Errors5xx5m != 5 {
		t.Errorf("tenant B entry = %+v, want user=%s server=shared breaker=open errors_5xx_5m=5", got, userB)
	}

	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breakers", map[string]string{"state": "open"}); !ok || v != 2 {
		t.Errorf("mcpgate_cloud_tenant_breakers{state=open} = (%v, %v), want 2", v, ok)
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breakers", map[string]string{"state": "closed"}); !ok || v != 0 {
		t.Errorf("mcpgate_cloud_tenant_breakers{state=closed} = (%v, %v), want 0", v, ok)
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breakers", map[string]string{"state": "half_open"}); !ok || v != 0 {
		t.Errorf("mcpgate_cloud_tenant_breakers{state=half_open} = (%v, %v), want 0", v, ok)
	}
	assertMetricLabelNames(t, "mcpgate_cloud_tenant_breakers", []string{"state"})
}

// TestCloudTenantBreakerStatePerUserAndServer is Slice D7 acceptance #7 (added):
// Two tenants with the same server name -> two distinct
// mcpgate_cloud_tenant_breaker_state{user_id, server} series, each reflecting
// its own backend's breaker state (open one reads 2, closed one reads 0).
func TestCloudTenantBreakerStatePerUserAndServer(t *testing.T) {
	var _ *prometheus.GaugeVec = metrics.CloudTenantBreakerState

	clk := newFakeClock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	opts := cloudTestOpts()
	opts.Now = clk.Now
	f := newCloudFixture(t, opts)
	userA, keyA := f.addUser(t, 1, "alice")
	userB, keyB := f.addUser(t, 2, "bob")
	f.addServer(t, userA, "shared", "http://fake-a", "tool-a")
	f.addServer(t, userB, "shared", "http://fake-b", "tool-b")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	// Trip ONLY tenant A's "shared" backend open; tenant B succeeds and stays closed.
	f.fakes["http://fake-a"].err = errors.New("a down")
	for i := 0; i < 5; i++ {
		if status, _ := f.call(t, keyA, userA, "shared", callBody); status != http.StatusBadGateway {
			t.Fatalf("A failure %d = %d, want 502", i+1, status)
		}
	}
	if status, _ := f.call(t, keyB, userB, "shared", callBody); status != http.StatusOK {
		t.Fatalf("B call = %d, want 200", status)
	}

	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breaker_state", map[string]string{"user_id": userA, "server": "shared"}); !ok || v != 2 {
		t.Errorf("tenant A breaker_state = (%v, %v), want (2, true)", v, ok)
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breaker_state", map[string]string{"user_id": userB, "server": "shared"}); !ok || v != 0 {
		t.Errorf("tenant B breaker_state = (%v, %v), want (0, true)", v, ok)
	}
	assertMetricLabelNames(t, "mcpgate_cloud_tenant_breaker_state", []string{"server", "user_id"})

	// Advance past the 30s cooldown: scraping /metrics reflects half-open (1) for A, closed (0) for B.
	clk.Advance(31 * time.Second)
	status, _ := f.get(t, "/metrics", map[string]string{"X-API-Key": "op-key-123"})
	if status != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", status)
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breaker_state", map[string]string{"user_id": userA, "server": "shared"}); !ok || v != 1 {
		t.Errorf("tenant A breaker_state after cooldown = (%v, %v), want (1, true)", v, ok)
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breaker_state", map[string]string{"user_id": userB, "server": "shared"}); !ok || v != 0 {
		t.Errorf("tenant B breaker_state after cooldown = (%v, %v), want (0, true)", v, ok)
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breakers", map[string]string{"state": "half_open"}); !ok || v != 1 {
		t.Errorf("mcpgate_cloud_tenant_breakers{state=half_open} = (%v, %v), want 1", v, ok)
	}

	// Removing tenant A's server cleans up its per-(user_id, server) gauge series.
	srvA := usageServerID(t, f.store, userA, "shared")
	if err := f.store.DeleteServer(context.Background(), userA, srvA); err != nil {
		t.Fatalf("DeleteServer: %v", err)
	}
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke after delete = %d, want 200", status)
	}
	if _, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breaker_state", map[string]string{"user_id": userA, "server": "shared"}); ok {
		t.Errorf("deleted tenant A server still present in mcpgate_cloud_tenant_breaker_state")
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_tenant_breaker_state", map[string]string{"user_id": userB, "server": "shared"}); !ok || v != 0 {
		t.Errorf("tenant B breaker_state after A deleted = (%v, %v), want (0, true)", v, ok)
	}
}

// failingStore wraps cloud.Store to inject failures into AllServers and
// RecordUsageDelta for refresh/flush error counter tests.
type failingStore struct {
	cloud.Store
	mu           sync.Mutex
	failRefresh  error
	failFlushRow error
}

func (s *failingStore) AllServers(ctx context.Context) ([]*cloud.Server, error) {
	s.mu.Lock()
	err := s.failRefresh
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.Store.AllServers(ctx)
}

func (s *failingStore) RecordUsageDelta(ctx context.Context, userID, serverID string, day time.Time, delta cloud.UsageDelta) error {
	s.mu.Lock()
	err := s.failFlushRow
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.Store.RecordUsageDelta(ctx, userID, serverID, day, delta)
}

// TestCloudMetricsRefreshFlushAndPendingCalls verifies the remaining D7
// metrics: mcpgate_cloud_tenant_refresh_total{trigger,result},
// mcpgate_cloud_usage_flush_total{result}, and
// mcpgate_cloud_usage_pending_calls.
func TestCloudMetricsRefreshFlushAndPendingCalls(t *testing.T) {
	var _ *prometheus.CounterVec = metrics.CloudUsageFlushTotal
	var _ *prometheus.CounterVec = metrics.CloudTenantRefreshTotal
	var _ prometheus.Gauge = metrics.CloudUsagePendingCalls

	base := cloud.NewMemStore(testCloudEncKey)
	fs := &failingStore{Store: base}
	fakes := map[string]*fakeBackend{}

	beforeStartupOK, _ := gatherMetricValue(t, "mcpgate_cloud_tenant_refresh_total", map[string]string{"trigger": "startup", "result": "ok"})
	beforePokeOK, _ := gatherMetricValue(t, "mcpgate_cloud_tenant_refresh_total", map[string]string{"trigger": "poke", "result": "ok"})
	beforePokeErr, _ := gatherMetricValue(t, "mcpgate_cloud_tenant_refresh_total", map[string]string{"trigger": "poke", "result": "error"})
	beforeFlushOK, _ := gatherMetricValue(t, "mcpgate_cloud_usage_flush_total", map[string]string{"result": "ok"})
	beforeFlushErr, _ := gatherMetricValue(t, "mcpgate_cloud_usage_flush_total", map[string]string{"result": "error"})

	cfg := &config.Config{Listen: ":0", DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100}}
	opts := cloudTestOpts()
	opts.UsageFlushInterval = -1
	opts.UsageFlushMaxCalls = -1
	g := gateway.NewTestCloudGateway(t, cfg, fs, opts, func(c config.Backend) (backend.Backend, error) {
		fb, ok := fakes[c.URL]
		if !ok {
			return nil, fmt.Errorf("no fake for %q", c.URL)
		}
		return fb, nil
	})
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)

	// Startup refresh incremented startup/ok.
	afterStartupOK, _ := gatherMetricValue(t, "mcpgate_cloud_tenant_refresh_total", map[string]string{"trigger": "startup", "result": "ok"})
	if afterStartupOK-beforeStartupOK != 1 {
		t.Errorf("refresh_total{startup,ok} delta = %v, want 1", afterStartupOK-beforeStartupOK)
	}

	// Add user + server, poke ok.
	ctx := context.Background()
	u, err := base.CreateUser(ctx, 1, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, _, err := base.CreateAPIKey(ctx, u.ID, "k1")
	if err != nil {
		t.Fatal(err)
	}
	fakes["http://fake-a"] = toolsBackend("tool-a")
	if _, err := base.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv", URL: "http://fake-a"}); err != nil {
		t.Fatal(err)
	}
	poke := func() int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/admin/tenants/reload", nil)
		req.Header.Set("X-Tenant-Reload-Secret", "reload-secret-123")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}
	if code := poke(); code != http.StatusOK {
		t.Fatalf("poke ok = %d, want 200", code)
	}
	afterPokeOK, _ := gatherMetricValue(t, "mcpgate_cloud_tenant_refresh_total", map[string]string{"trigger": "poke", "result": "ok"})
	if afterPokeOK-beforePokeOK != 1 {
		t.Errorf("refresh_total{poke,ok} delta = %v, want 1", afterPokeOK-beforePokeOK)
	}

	// Failing poke increments poke/error.
	fs.mu.Lock()
	fs.failRefresh = errors.New("db locked")
	fs.mu.Unlock()
	if code := poke(); code != http.StatusInternalServerError {
		t.Fatalf("failing poke = %d, want 500", code)
	}
	fs.mu.Lock()
	fs.failRefresh = nil
	fs.mu.Unlock()
	afterPokeErr, _ := gatherMetricValue(t, "mcpgate_cloud_tenant_refresh_total", map[string]string{"trigger": "poke", "result": "error"})
	if afterPokeErr-beforePokeErr != 1 {
		t.Errorf("refresh_total{poke,error} delta = %v, want 1", afterPokeErr-beforePokeErr)
	}
	assertMetricLabelNames(t, "mcpgate_cloud_tenant_refresh_total", []string{"result", "trigger"})

	// Pending calls gauge: 3 tools/call + 2 tools/list -> pending_calls == 3.
	for i := 0; i < 3; i++ {
		if status, _, _ := post(t, srv, "/mcp/"+u.ID+"/srv", plainKey, callBody); status != http.StatusOK {
			t.Fatalf("tools/call %d = %d, want 200", i+1, status)
		}
	}
	for i := 0; i < 2; i++ {
		if status, _, _ := post(t, srv, "/mcp/"+u.ID+"/srv", plainKey, listBody); status != http.StatusOK {
			t.Fatalf("tools/list %d = %d, want 200", i+1, status)
		}
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_usage_pending_calls", nil); !ok || v != 3 {
		t.Errorf("mcpgate_cloud_usage_pending_calls = (%v, %v), want 3", v, ok)
	}

	// Failed flush increments flush_total{result="error"} and keeps pending_calls == 3.
	fs.mu.Lock()
	fs.failFlushRow = errors.New("disk full")
	fs.mu.Unlock()
	if err := g.FlushUsageForTest(ctx); err == nil {
		t.Fatal("expected flush error, got nil")
	}
	fs.mu.Lock()
	fs.failFlushRow = nil
	fs.mu.Unlock()
	afterFlushErr, _ := gatherMetricValue(t, "mcpgate_cloud_usage_flush_total", map[string]string{"result": "error"})
	if afterFlushErr-beforeFlushErr != 1 {
		t.Errorf("flush_total{error} delta = %v, want 1", afterFlushErr-beforeFlushErr)
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_usage_pending_calls", nil); !ok || v != 3 {
		t.Errorf("pending_calls after failed flush = (%v, %v), want 3", v, ok)
	}

	// Successful flush increments flush_total{result="ok"} and drops pending_calls to 0.
	if err := g.FlushUsageForTest(ctx); err != nil {
		t.Fatalf("FlushUsageForTest: %v", err)
	}
	afterFlushOK, _ := gatherMetricValue(t, "mcpgate_cloud_usage_flush_total", map[string]string{"result": "ok"})
	if afterFlushOK-beforeFlushOK != 1 {
		t.Errorf("flush_total{ok} delta = %v, want 1", afterFlushOK-beforeFlushOK)
	}
	if v, ok := gatherMetricValue(t, "mcpgate_cloud_usage_pending_calls", nil); !ok || v != 0 {
		t.Errorf("pending_calls after ok flush = (%v, %v), want 0", v, ok)
	}
	assertMetricLabelNames(t, "mcpgate_cloud_usage_flush_total", []string{"result"})
}

// TestCloudMetricsPollTrigger verifies mcpgate_cloud_tenant_refresh_total
// increments with trigger="poll" when the background poll fires.
func TestCloudMetricsPollTrigger(t *testing.T) {
	beforePollOK, _ := gatherMetricValue(t, "mcpgate_cloud_tenant_refresh_total", map[string]string{"trigger": "poll", "result": "ok"})
	opts := cloudTestOpts()
	opts.ReloadPollInterval = 15 * time.Millisecond
	_ = newCloudFixture(t, opts)

	deadline := time.Now().Add(2 * time.Second)
	for {
		afterPollOK, _ := gatherMetricValue(t, "mcpgate_cloud_tenant_refresh_total", map[string]string{"trigger": "poll", "result": "ok"})
		if afterPollOK-beforePollOK >= 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("poll refresh never incremented mcpgate_cloud_tenant_refresh_total{trigger=poll,result=ok}")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// TestOSSModeHealthEndpointNotMounted verifies the OSS path is unaffected:
// /admin/tenants/health is not mounted in OSS mode.
func TestOSSModeHealthEndpointNotMounted(t *testing.T) {
	cfg := &config.Config{
		Listen:           ":0",
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
		Backends: []config.Backend{{
			Name:      "local",
			Transport: "http",
			URL:       "http://127.0.0.1:9/echo",
		}},
		APIKeys: []config.APIKey{{Key: "oss-key", Name: "oss"}},
	}
	srv := gateway.NewTestServer(t, cfg, toolsBackend("tool-local"))
	t.Cleanup(srv.Close)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/admin/tenants/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Tenant-Reload-Secret", "reload-secret-123")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("OSS GET /admin/tenants/health = %d, want 404", resp.StatusCode)
	}
}
