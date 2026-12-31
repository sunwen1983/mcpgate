package gateway_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
	"github.com/sunwen1983/mcpgate/internal/metrics"
)

const callBody = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tool-a","arguments":{}}}`
const listBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

// usageServerID returns the store ID of the user's server by name.
func usageServerID(t *testing.T, store *cloud.MemStore, userID, name string) string {
	t.Helper()
	servers, err := store.ServersForUser(context.Background(), userID)
	if err != nil {
		t.Fatalf("ServersForUser: %v", err)
	}
	for _, srv := range servers {
		if srv.Name == name {
			return srv.ID
		}
	}
	t.Fatalf("no server %q for user %s", name, userID)
	return ""
}

// flushUsage drains the gateway's usage buffer into the store.
func (f *cloudFixture) flushUsage(t *testing.T) {
	t.Helper()
	if err := f.g.FlushUsageForTest(context.Background()); err != nil {
		t.Fatalf("FlushUsageForTest: %v", err)
	}
}

// usageDay reads the flushed row for one user/server/day.
func (f *cloudFixture) usageDay(t *testing.T, userID, serverID string, day time.Time) (calls, lists, errs int, ms int64) {
	t.Helper()
	calls, lists, errs, ms, err := f.store.UsageDay(context.Background(), userID, serverID, day)
	if err != nil {
		t.Fatalf("UsageDay: %v", err)
	}
	return calls, lists, errs, ms
}

// rebuildGateway builds a second cloud-mode gateway over the same store
// and fakes, on its own httptest server — simulating a restart: the new
// gateway must re-seed its quota counters from the store.
func (f *cloudFixture) rebuildGateway(t *testing.T) *httptest.Server {
	t.Helper()
	cfg := &config.Config{
		Listen:           ":0",
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
	}
	factory := func(c config.Backend) (backend.Backend, error) {
		fb, ok := f.fakes[c.URL]
		if !ok {
			return nil, fmt.Errorf("no fake backend for URL %q", c.URL)
		}
		return fb, nil
	}
	g := gateway.NewTestCloudGateway(t, cfg, f.store, cloudTestOpts(), factory)
	srv := httptest.NewServer(g)
	t.Cleanup(func() { srv.Close() })
	return srv
}

// TestCloudQuotaExceeded is the spec §7 metering bullet: a user at the
// 10,000 calls/month free-tier cap gets 429 with -32002, and the
// backend is never called.
func TestCloudQuotaExceeded(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userID, key := f.addUser(t, 1, "alice")
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	ctx := context.Background()
	if err := f.store.RecordUsage(ctx, userID, srvID, time.Now(), 10000, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	status, resp := f.call(t, key, userID, "srv", callBody)
	if status != http.StatusTooManyRequests {
		t.Fatalf("over-quota call = %d, want 429", status)
	}
	if resp.Error == nil || resp.Error.Code != -32002 || !strings.Contains(resp.Error.Message, "quota exceeded") {
		t.Fatalf("over-quota error = %+v, want code -32002 'quota exceeded'", resp.Error)
	}
	if n := f.fakes["http://fake-a"].Calls(); n != 0 {
		t.Fatalf("backend got %d calls for an over-quota request, want 0", n)
	}
	// One under the cap still serves.
	if err := f.store.RecordUsage(ctx, userID, srvID, time.Now(), -1, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	// The gateway's in-memory total was seeded at 10,000 on the first
	// check, so the -1 adjustment above is invisible to it; rebuild
	// to re-seed from the store, then one call must serve.
	srv2 := f.rebuildGateway(t)
	status, _, _ = post(t, srv2, "/mcp/"+userID+"/srv", key, callBody)
	if status != http.StatusOK {
		t.Fatalf("call at 9,999/month on a restarted gateway = %d, want 200", status)
	}
	status, _, _ = post(t, srv2, "/mcp/"+userID+"/srv", key, callBody)
	if status != http.StatusTooManyRequests {
		t.Fatalf("call at 10,000/month on a restarted gateway = %d, want 429", status)
	}
}

// TestCloudQuotaToolsListNeverCounts: tools/list is rate-limited but
// never counts toward quota; tools/call does.
func TestCloudQuotaToolsListNeverCounts(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userID, key := f.addUser(t, 1, "alice")
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	for i := 0; i < 5; i++ {
		if status, _ := f.listTools(t, key, userID, "srv"); status != http.StatusOK {
			t.Fatalf("tools/list %d = %d, want 200", i, status)
		}
	}
	f.flushUsage(t)
	now := time.Now()
	if calls, _ := f.store.QuotaForUser(context.Background(), userID, now); calls != 0 {
		t.Fatalf("quota after 5 tools/list = %d, want 0", calls)
	}
	calls, lists, _, _ := f.usageDay(t, userID, srvID, now)
	if calls != 0 || lists != 5 {
		t.Fatalf("usage row after 5 tools/list = calls %d lists %d, want 0 and 5", calls, lists)
	}
	for i := 0; i < 3; i++ {
		if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusOK {
			t.Fatalf("tools/call %d = %d, want 200", i, status)
		}
	}
	f.flushUsage(t)
	if calls, _ := f.store.QuotaForUser(context.Background(), userID, now); calls != 3 {
		t.Fatalf("quota after 3 tools/call = %d, want 3", calls)
	}
}

// TestCloudUsageFlushAggregates: N calls → flush → the usage_daily row
// has exactly N calls with the right error split.
func TestCloudUsageFlushAggregates(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userID, key := f.addUser(t, 1, "alice")
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	fb := f.fakes["http://fake-a"]
	// tools/call "bad" answers with a JSON-RPC error; everything else
	// succeeds. The error split must survive the flush.
	fb.resp = func(req *backend.Request) *backend.Response {
		if req.Method == "tools/list" {
			return &backend.Response{JSONRPC: "2.0", ID: req.ID,
				Result: map[string]any{"tools": []any{map[string]any{"name": "tool-a"}}}}
		}
		if req.Method == "tools/call" {
			if name, _ := req.Params["name"].(string); name == "bad" {
				return &backend.Response{JSONRPC: "2.0", ID: req.ID,
					Error: &backend.Error{Code: -32602, Message: "no such tool"}}
			}
			return &backend.Response{JSONRPC: "2.0", ID: req.ID,
				Result: map[string]any{"ok": true, "tool": req.Params["name"]}}
		}
		return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true}}
	}
	badBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bad","arguments":{}}}`
	for i := 0; i < 5; i++ {
		if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusOK {
			t.Fatalf("ok call %d = %d, want 200", i, status)
		}
	}
	for i := 0; i < 2; i++ {
		if status, _ := f.call(t, key, userID, "srv", badBody); status != http.StatusOK {
			t.Fatalf("rpc-error call %d = %d, want 200 (JSON-RPC error is a 200)", i, status)
		}
	}
	// A transport failure is a backend error, not a JSON-RPC error.
	fb.err = errors.New("boom")
	if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusBadGateway {
		t.Fatalf("backend-error call = %d, want 502", status)
	}
	fb.err = nil
	if status, _ := f.listTools(t, key, userID, "srv"); status != http.StatusOK {
		t.Fatalf("tools/list = %d, want 200", status)
	}
	f.flushUsage(t)
	calls, lists, errs, _ := f.usageDay(t, userID, srvID, time.Now())
	if calls != 8 || lists != 1 || errs != 3 {
		t.Fatalf("usage row = calls %d lists %d errors %d, want 8, 1, 3", calls, lists, errs)
	}
	// total_ms is not asserted here: the fake backend answers in
	// under a millisecond, so its elapsed truncates to 0. The
	// aggregation itself is covered precisely (100ms + 150ms = 250ms)
	// by TestUsageRecorderFlushAggregates in usage_test.go.
	// A second flush with nothing pending writes nothing new.
	f.flushUsage(t)
	calls, lists, errs, _ = f.usageDay(t, userID, srvID, time.Now())
	if calls != 8 || lists != 1 || errs != 3 {
		t.Fatalf("usage row after empty flush = calls %d lists %d errors %d, want 8, 1, 3", calls, lists, errs)
	}
}

// TestCloudQuotaMonthRollover: usage from last month does not count
// toward this month's quota.
func TestCloudQuotaMonthRollover(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userID, key := f.addUser(t, 1, "alice")
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	// First day of the previous UTC month (usage buckets are UTC
	// months). AddDate(0, -1, 0) is wrong on the 29th-31st: Go
	// normalizes e.g. Dec 31 minus one month (Nov 31) to Dec 1,
	// landing the fixture in the current month.
	now := time.Now().UTC()
	lastMonth := time.Date(now.Year(), now.Month()-1, 1, 0, 0, 0, 0, time.UTC)
	if err := f.store.RecordUsage(context.Background(), userID, srvID, lastMonth, 10000, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusOK {
		t.Fatalf("call with last month at cap = %d, want 200 (rollover resets)", status)
	}
}

// TestCloudQuotaSurvivesRestart: counters are re-read from the store,
// so a gateway restart does not reset the month total.
func TestCloudQuotaSurvivesRestart(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userID, key := f.addUser(t, 1, "alice")
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	if err := f.store.RecordUsage(context.Background(), userID, srvID, time.Now(), 9999, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if status, _ := f.call(t, key, userID, "srv", callBody); status != http.StatusOK {
		t.Fatalf("call at 9,999/month = %d, want 200", status)
	}
	// The 10,000th call was recorded in memory only; flush it so the
	// restart can see it in the store.
	f.flushUsage(t)
	srv2 := f.rebuildGateway(t)
	if status, _, _ := post(t, srv2, "/mcp/"+userID+"/srv", key, callBody); status != http.StatusTooManyRequests {
		t.Fatalf("call at 10,000/month after restart = %d, want 429", status)
	}
}

// TestCloudSSEUsageCounted: a tools/call served as an SSE stream counts
// exactly once, like the single-response path.
func TestCloudSSEUsageCounted(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userID, key := f.addUser(t, 1, "alice")
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	fb := f.fakes["http://fake-a"]
	fb.streamEvents = [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true,"tool":"tool-a"}}`),
	}
	status, _, data := postAccept(t, f.srv, "/mcp/"+userID+"/srv", key, callBody, "text/event-stream")
	if status != http.StatusOK {
		t.Fatalf("SSE tools/call = %d, want 200", status)
	}
	if !strings.Contains(string(data), "tool-a") {
		t.Fatalf("SSE body = %s, want it to contain the tool result", data)
	}
	fb.waitStreamClosed(t)
	f.flushUsage(t)
	calls, _, errs, _ := f.usageDay(t, userID, srvID, time.Now())
	if calls != 1 || errs != 0 {
		t.Fatalf("usage row after 1 SSE call = calls %d errors %d, want 1, 0", calls, errs)
	}
}

// TestCloudSSRFRefreshSkipsBadServer: a server whose URL fails the SSRF
// check is skipped at refresh with a warning, and must not break other
// tenants' servers.
func TestCloudSSRFRefreshSkipsBadServer(t *testing.T) {
	opts := cloudTestOpts()
	opts.SSRFLookup = func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "ok.example.com":
			return []net.IP{net.ParseIP("93.184.215.14")}, nil
		case "evil.example.com":
			return []net.IP{net.ParseIP("10.0.0.5")}, nil
		default:
			return nil, errors.New("dns: no such host")
		}
	}
	f := newCloudFixture(t, opts)
	userA, keyA := f.addUser(t, 1, "alice")
	userB, keyB := f.addUser(t, 2, "bob")
	f.addServer(t, userA, "good", "http://ok.example.com", "tool-a")
	f.addServer(t, userA, "evil-dns", "http://evil.example.com", "tool-evil")
	f.addServer(t, userA, "evil-literal", "http://127.0.0.1:9/bad", "tool-bad")
	f.addServer(t, userB, "srv", "http://fake-b", "tool-b")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke with bad servers = %d, want 200 (one bad server must not break the refresh)", status)
	}
	if status, tools := f.listTools(t, keyA, userA, "good"); status != http.StatusOK || len(tools) != 1 || tools[0] != "tool-a" {
		t.Fatalf("good server list = %d %v, want 200 [tool-a]", status, tools)
	}
	// The rejected servers are not in the registry at all.
	if status, _, _ := post(t, f.srv, "/mcp/"+userA+"/evil-dns", keyA, listBody); status != http.StatusNotFound {
		t.Fatalf("POST to evil-dns server = %d, want 404", status)
	}
	if status, _, _ := post(t, f.srv, "/mcp/"+userA+"/evil-literal", keyA, listBody); status != http.StatusNotFound {
		t.Fatalf("POST to evil-literal server = %d, want 404", status)
	}
	// The other tenant is unaffected.
	if status, tools := f.listTools(t, keyB, userB, "srv"); status != http.StatusOK || len(tools) != 1 || tools[0] != "tool-b" {
		t.Fatalf("other tenant list = %d %v, want 200 [tool-b]", status, tools)
	}
}

// TestCloudSSRFRefreshKeepsOSSPath: the SSRF guard never touches the OSS
// YAML path — a localhost URL in YAML still serves.
func TestCloudSSRFRefreshKeepsOSSPath(t *testing.T) {
	// The OSS gateway builds backends from YAML with no DialContext:
	// a localhost backend must serve exactly as before. The fake
	// factory stands in for the HTTP client here; the dial-level
	// proof is TestHTTPBackendDialContext in internal/backend.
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
	status, _, data := post(t, srv, "/mcp/local", "oss-key", listBody)
	if status != http.StatusOK {
		t.Fatalf("OSS localhost backend = %d, want 200", status)
	}
	if !strings.Contains(string(data), "tool-local") {
		t.Fatalf("OSS localhost body = %s, want tool-local", data)
	}
}

// keyUsageByID reads flushed key_usage_daily rows for userID on today's
// UTC day, indexed by key ID.
func (f *cloudFixture) keyUsageByID(t *testing.T, userID string, day time.Time) map[string]cloud.KeyUsageRow {
	t.Helper()
	rows, err := f.store.KeyUsageForUser(context.Background(), userID, day, day)
	if err != nil {
		t.Fatalf("KeyUsageForUser: %v", err)
	}
	out := make(map[string]cloud.KeyUsageRow, len(rows))
	for _, r := range rows {
		out[r.KeyID] = r
	}
	return out
}

// TestCloudKeyUsageAttribution is Slice D5 acceptance #1:
// 7 tools/call + 2 tools/list with key K1 and 3 tools/call with K2 →
// after flush, K1 has calls=7, list_calls=2 and K2 has calls=3;
// usage_daily totals are unchanged (calls=10, list_calls=2).
func TestCloudKeyUsageAttribution(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, 1, "alice", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	plain1, k1, err := f.store.CreateAPIKey(ctx, u.ID, "k1")
	if err != nil {
		t.Fatalf("CreateAPIKey k1: %v", err)
	}
	plain2, k2, err := f.store.CreateAPIKey(ctx, u.ID, "k2")
	if err != nil {
		t.Fatalf("CreateAPIKey k2: %v", err)
	}
	f.addServer(t, u.ID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, u.ID, "srv")

	for i := 0; i < 7; i++ {
		if status, _ := f.call(t, plain1, u.ID, "srv", callBody); status != http.StatusOK {
			t.Fatalf("K1 call %d = %d, want 200", i, status)
		}
	}
	for i := 0; i < 2; i++ {
		if status, _ := f.listTools(t, plain1, u.ID, "srv"); status != http.StatusOK {
			t.Fatalf("K1 list %d = %d, want 200", i, status)
		}
	}
	for i := 0; i < 3; i++ {
		if status, _ := f.call(t, plain2, u.ID, "srv", callBody); status != http.StatusOK {
			t.Fatalf("K2 call %d = %d, want 200", i, status)
		}
	}

	f.flushUsage(t)
	now := time.Now()
	byKey := f.keyUsageByID(t, u.ID, now)
	r1 := byKey[k1.ID]
	if r1.Calls != 7 || r1.ListCalls != 2 || r1.Errors != 0 || r1.RateLimited != 0 || r1.WrongTenant != 0 {
		t.Fatalf("K1 key_usage_daily = %+v, want calls=7 list_calls=2", r1)
	}
	r2 := byKey[k2.ID]
	if r2.Calls != 3 || r2.ListCalls != 0 || r2.Errors != 0 || r2.RateLimited != 0 || r2.WrongTenant != 0 {
		t.Fatalf("K2 key_usage_daily = %+v, want calls=3 list_calls=0", r2)
	}
	calls, lists, errs, _ := f.usageDay(t, u.ID, srvID, now)
	if calls != 10 || lists != 2 || errs != 0 {
		t.Fatalf("usage_daily = calls %d lists %d errors %d, want 10, 2, 0", calls, lists, errs)
	}
}

// TestCloudKeyUsageWrongTenant is Slice D5 acceptance #2:
// Key of user A on B's existing server → 403, and key_usage_daily for
// A's key has wrong_tenant=1. B's rows are untouched.
func TestCloudKeyUsageWrongTenant(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	userA, keyA := f.addUser(t, 1, "alice")
	userB, _ := f.addUser(t, 2, "bob")
	f.addServer(t, userB, "srv", "http://fake-b", "tool-b")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	_, keyRecA, err := f.store.UserByKeyHash(ctx, cloud.HashAPIKey(keyA))
	if err != nil {
		t.Fatalf("UserByKeyHash: %v", err)
	}
	srvB := usageServerID(t, f.store, userB, "srv")

	if status, _ := f.call(t, keyA, userB, "srv", callBody); status != http.StatusForbidden {
		t.Fatalf("A's key on B's server = %d, want 403", status)
	}

	f.flushUsage(t)
	now := time.Now()
	byKeyA := f.keyUsageByID(t, userA, now)
	rA := byKeyA[keyRecA.ID]
	if rA.WrongTenant != 1 || rA.Calls != 0 || rA.ListCalls != 0 || rA.RateLimited != 0 {
		t.Fatalf("A's key_usage_daily = %+v, want wrong_tenant=1 only", rA)
	}
	if byKeyB := f.keyUsageByID(t, userB, now); len(byKeyB) != 0 {
		t.Fatalf("B's key_usage_daily = %+v, want empty (untouched)", byKeyB)
	}
	if calls, lists, errs, _ := f.usageDay(t, userB, srvB, now); calls != 0 || lists != 0 || errs != 0 {
		t.Fatalf("B's usage_daily = (%d, %d, %d), want all zeros", calls, lists, errs)
	}
}

// TestCloudKeyUsageRateLimited is Slice D5 acceptance #3:
// Exhausting the rate limit (burst 20 + 1) → rate_limited >= 1 for that key id.
func TestCloudKeyUsageRateLimited(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	userA, keyA := f.addUser(t, 1, "alice")
	f.addServer(t, userA, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	_, keyRecA, err := f.store.UserByKeyHash(ctx, cloud.HashAPIKey(keyA))
	if err != nil {
		t.Fatalf("UserByKeyHash: %v", err)
	}

	got429 := 0
	for i := 0; i < 21; i++ {
		status, _ := f.call(t, keyA, userA, "srv", listBody)
		if status == http.StatusTooManyRequests {
			got429++
		}
	}
	if got429 < 1 {
		t.Fatalf("got %d 429s in 21 rapid calls (burst 20), want >= 1", got429)
	}

	f.flushUsage(t)
	byKey := f.keyUsageByID(t, userA, time.Now())
	if r := byKey[keyRecA.ID]; r.RateLimited < 1 {
		t.Fatalf("key_usage_daily for %s = %+v, want rate_limited >= 1", keyRecA.ID, r)
	}
}

// TestCloudKeyUsageQuotaExceededNotRateLimited is Slice D5 acceptance #4:
// Quota-exceeded 429s do NOT increment rate_limited.
func TestCloudKeyUsageQuotaExceededNotRateLimited(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	userA, keyA := f.addUser(t, 1, "alice")
	f.addServer(t, userA, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userA, "srv")
	if err := f.store.RecordUsage(ctx, userA, srvID, time.Now(), 10_000, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	_, keyRecA, err := f.store.UserByKeyHash(ctx, cloud.HashAPIKey(keyA))
	if err != nil {
		t.Fatalf("UserByKeyHash: %v", err)
	}

	status, resp := f.call(t, keyA, userA, "srv", callBody)
	if status != http.StatusTooManyRequests || resp.Error == nil || !strings.Contains(resp.Error.Message, "quota exceeded") {
		t.Fatalf("over-quota call = %d %+v, want 429 quota exceeded", status, resp.Error)
	}

	f.flushUsage(t)
	byKey := f.keyUsageByID(t, userA, time.Now())
	if r := byKey[keyRecA.ID]; r.RateLimited != 0 {
		t.Fatalf("quota-exceeded incremented rate_limited to %d, want 0", r.RateLimited)
	}
}

// cloudRejectedCount reads the current value of
// mcpgate_cloud_requests_rejected_total{reason=...} from the default
// Prometheus gatherer (0 if not yet emitted).
func cloudRejectedCount(t *testing.T, reason string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "mcpgate_cloud_requests_rejected_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "reason" && l.GetValue() == reason {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// TestCloudRejectionCounterLabels is Slice D5 acceptance #5:
// mcpgate_cloud_requests_rejected_total{reason} increments for each of
// 401/404/403/quota, does not increment for rate limits, and carries
// only the "reason" label (no user or key label).
func TestCloudRejectionCounterLabels(t *testing.T) {
	// Ensure the exported CounterVec exists in internal/metrics.
	var _ *prometheus.CounterVec = metrics.CloudRequestsRejected

	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	userA, keyA := f.addUser(t, 1, "alice")
	userB, keyB := f.addUser(t, 2, "bob")
	f.addServer(t, userA, "srv", "http://fake-a", "tool-a")
	f.addServer(t, userB, "srv", "http://fake-b", "tool-b")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	reasons := []string{"unauthorized", "unknown_backend", "wrong_tenant", "quota_exceeded"}
	before := make(map[string]float64, len(reasons))
	for _, r := range reasons {
		before[r] = cloudRejectedCount(t, r)
	}

	// 401 unauthorized
	if status, _ := f.call(t, "mgk_invalid0000000000000000000000", userA, "srv", callBody); status != http.StatusUnauthorized {
		t.Fatalf("401 test got %d, want 401", status)
	}
	// 404 unknown_backend
	if status, _ := f.call(t, keyA, userA, "no-such-server", callBody); status != http.StatusNotFound {
		t.Fatalf("404 test got %d, want 404", status)
	}
	// 403 wrong_tenant
	if status, _ := f.call(t, keyA, userB, "srv", callBody); status != http.StatusForbidden {
		t.Fatalf("403 test got %d, want 403", status)
	}
	// 429 quota_exceeded
	srvB := usageServerID(t, f.store, userB, "srv")
	if err := f.store.RecordUsage(ctx, userB, srvB, time.Now(), 10_000, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if status, _ := f.call(t, keyB, userB, "srv", callBody); status != http.StatusTooManyRequests {
		t.Fatalf("quota 429 test got %d, want 429", status)
	}

	// 429 rate_limited (must NOT increment any CloudRequestsRejected reason)
	for i := 0; i < 21; i++ {
		f.call(t, keyA, userA, "srv", listBody)
	}

	for _, r := range reasons {
		got := cloudRejectedCount(t, r) - before[r]
		if got != 1 {
			t.Errorf("mcpgate_cloud_requests_rejected_total{reason=%q} delta = %v, want 1", r, got)
		}
	}

	// Assert the exact label set: only "reason", never "user" or "key".
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	found := false
	for _, mf := range mfs {
		if mf.GetName() != "mcpgate_cloud_requests_rejected_total" {
			continue
		}
		found = true
		if len(mf.GetMetric()) == 0 {
			t.Fatal("mcpgate_cloud_requests_rejected_total has no metric samples")
		}
		for _, m := range mf.GetMetric() {
			labels := m.GetLabel()
			if len(labels) != 1 || labels[0].GetName() != "reason" {
				t.Fatalf("unexpected label set on mcpgate_cloud_requests_rejected_total: %v (want only [reason])", labels)
			}
		}
	}
	if !found {
		t.Fatal("mcpgate_cloud_requests_rejected_total not found in DefaultGatherer")
	}
}

// TestOSSModeNoRecorderOrCloudCounters is Slice D5 acceptance #6:
// OSS mode makes no recorder calls and increments no new cloud counters.
func TestOSSModeNoRecorderOrCloudCounters(t *testing.T) {
	cfg := &config.Config{
		Listen:           ":0",
		DefaultRateLimit: config.RateLimit{Rate: 1, Burst: 1},
		Backends: []config.Backend{{
			Name:      "local",
			Transport: "http",
			URL:       "http://127.0.0.1:9/echo",
		}},
		APIKeys: []config.APIKey{{Key: "oss-key", Name: "oss"}},
	}
	g := gateway.NewTestGateway(t, cfg, func(c config.Backend) (backend.Backend, error) {
		return toolsBackend("tool-local"), nil
	})
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)

	reasons := []string{"unauthorized", "unknown_backend", "wrong_tenant", "quota_exceeded"}
	before := make(map[string]float64, len(reasons))
	for _, r := range reasons {
		before[r] = cloudRejectedCount(t, r)
	}

	// 401 unauthorized
	if status, _, _ := post(t, srv, "/mcp/local", "wrong-key", callBody); status != http.StatusUnauthorized {
		t.Fatalf("OSS 401 = %d, want 401", status)
	}
	// 200 ok (consumes the 1-token burst)
	if status, _, _ := post(t, srv, "/mcp/local", "oss-key", callBody); status != http.StatusOK {
		t.Fatalf("OSS 200 = %d, want 200", status)
	}
	// 429 rate limited
	if status, _, _ := post(t, srv, "/mcp/local", "oss-key", callBody); status != http.StatusTooManyRequests {
		t.Fatalf("OSS 429 = %d, want 429", status)
	}
	// 404 unknown backend (use a separate key with burst)
	cfg2 := &config.Config{
		Listen:           ":0",
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
		Backends:         cfg.Backends,
		APIKeys:          cfg.APIKeys,
	}
	srv2 := gateway.NewTestServer(t, cfg2, toolsBackend("tool-local"))
	t.Cleanup(srv2.Close)
	if status, _, _ := post(t, srv2, "/mcp/does-not-exist", "oss-key", listBody); status != http.StatusNotFound {
		t.Fatalf("OSS 404 = %d, want 404", status)
	}

	// FlushUsageForTest is a safe no-op when no recorder exists.
	if err := g.FlushUsageForTest(context.Background()); err != nil {
		t.Fatalf("OSS FlushUsageForTest: %v", err)
	}

	for _, r := range reasons {
		if delta := cloudRejectedCount(t, r) - before[r]; delta != 0 {
			t.Errorf("OSS mode incremented mcpgate_cloud_requests_rejected_total{reason=%q} by %v, want 0", r, delta)
		}
	}
}

// usageRowForDay reads the single flushed usage_daily row for userID/serverID
// on day via UsageRange (including Http5xx).
func (f *cloudFixture) usageRowForDay(t *testing.T, userID, serverID string, day time.Time) cloud.UsageRow {
	t.Helper()
	rows, err := f.store.UsageRange(context.Background(), userID, serverID, day, day)
	if err != nil {
		t.Fatalf("UsageRange: %v", err)
	}
	if len(rows) == 0 {
		return cloud.UsageRow{ServerID: serverID, Day: day.UTC().Format("2006-01-02")}
	}
	return rows[0]
}

// TestCloudUsageJSONRPCErrorNot5xx is Slice D5b acceptance #1 + #4:
// a JSON-RPC error response (HTTP 200) increments errors=1 with http_5xx=0
// in both usage_daily and key_usage_daily.
func TestCloudUsageJSONRPCErrorNot5xx(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	userID, key := f.addUser(t, 1, "alice")
	_, keyRec, err := f.store.UserByKeyHash(ctx, cloud.HashAPIKey(key))
	if err != nil {
		t.Fatalf("UserByKeyHash: %v", err)
	}
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	fb := f.fakes["http://fake-a"]
	fb.resp = func(req *backend.Request) *backend.Response {
		return &backend.Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &backend.Error{Code: -32602, Message: "invalid params"},
		}
	}

	status, resp := f.call(t, key, userID, "srv", callBody)
	if status != http.StatusOK {
		t.Fatalf("JSON-RPC error status = %d, want 200", status)
	}
	if resp.Error == nil {
		t.Fatal("expected JSON-RPC error payload, got nil")
	}

	f.flushUsage(t)
	now := time.Now()
	row := f.usageRowForDay(t, userID, srvID, now)
	if row.Calls != 1 || row.Errors != 1 || row.Http5xx != 0 {
		t.Fatalf("usage_daily = %+v, want calls=1 errors=1 http_5xx=0", row)
	}
	byKey := f.keyUsageByID(t, userID, now)
	krow := byKey[keyRec.ID]
	if krow.Calls != 1 || krow.Errors != 1 || krow.Http5xx != 0 {
		t.Fatalf("key_usage_daily = %+v, want calls=1 errors=1 http_5xx=0", krow)
	}
}

// TestCloudUsageBackend502CountsErrorsAnd5xx is Slice D5b acceptance #2 + #4:
// a backend transport error (HTTP 502) increments errors=1 AND http_5xx=1
// in both usage_daily and key_usage_daily.
func TestCloudUsageBackend502CountsErrorsAnd5xx(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	userID, key := f.addUser(t, 1, "alice")
	_, keyRec, err := f.store.UserByKeyHash(ctx, cloud.HashAPIKey(key))
	if err != nil {
		t.Fatalf("UserByKeyHash: %v", err)
	}
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	f.fakes["http://fake-a"].err = errors.New("connection refused")

	status, _ := f.call(t, key, userID, "srv", callBody)
	if status != http.StatusBadGateway {
		t.Fatalf("backend error status = %d, want 502", status)
	}

	f.flushUsage(t)
	now := time.Now()
	row := f.usageRowForDay(t, userID, srvID, now)
	if row.Calls != 1 || row.Errors != 1 || row.Http5xx != 1 {
		t.Fatalf("usage_daily = %+v, want calls=1 errors=1 http_5xx=1", row)
	}
	byKey := f.keyUsageByID(t, userID, now)
	krow := byKey[keyRec.ID]
	if krow.Calls != 1 || krow.Errors != 1 || krow.Http5xx != 1 {
		t.Fatalf("key_usage_daily = %+v, want calls=1 errors=1 http_5xx=1", krow)
	}
}

// TestCloudUsageBreakerOpen503AndKeyAttribution is Slice D5b acceptance #3 + #4:
// 5 backend failures trip the breaker open; a subsequent call returns 503 and
// records http_5xx+1 ONLY (calls, errors, and QuotaForUser are unchanged),
// attributed to the calling key's row in key_usage_daily.
func TestCloudUsageBreakerOpen503AndKeyAttribution(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, 1, "alice", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	plain1, k1, err := f.store.CreateAPIKey(ctx, u.ID, "k1")
	if err != nil {
		t.Fatalf("CreateAPIKey k1: %v", err)
	}
	plain2, k2, err := f.store.CreateAPIKey(ctx, u.ID, "k2")
	if err != nil {
		t.Fatalf("CreateAPIKey k2: %v", err)
	}
	f.addServer(t, u.ID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, u.ID, "srv")
	f.fakes["http://fake-a"].err = errors.New("upstream down")

	// 5 failures with K1 trip the tenant breaker (threshold=5).
	for i := 0; i < 5; i++ {
		status, _ := f.call(t, plain1, u.ID, "srv", callBody)
		if status != http.StatusBadGateway {
			t.Fatalf("failure %d status = %d, want 502", i+1, status)
		}
	}
	f.flushUsage(t)
	now := time.Now()
	beforeRow := f.usageRowForDay(t, u.ID, srvID, now)
	if beforeRow.Calls != 5 || beforeRow.Errors != 5 || beforeRow.Http5xx != 5 {
		t.Fatalf("before 503 usage_daily = %+v, want calls=5 errors=5 http_5xx=5", beforeRow)
	}
	beforeQuota, err := f.store.QuotaForUser(ctx, u.ID, now)
	if err != nil || beforeQuota != 5 {
		t.Fatalf("before 503 QuotaForUser = (%d, %v), want 5", beforeQuota, err)
	}

	// 6th call (K1) hits the open breaker -> 503.
	if status, _ := f.call(t, plain1, u.ID, "srv", callBody); status != http.StatusServiceUnavailable {
		t.Fatalf("open-breaker call with K1 = %d, want 503", status)
	}
	f.flushUsage(t)
	afterK1 := f.usageRowForDay(t, u.ID, srvID, now)
	if afterK1.Http5xx != beforeRow.Http5xx+1 {
		t.Fatalf("after K1 503 http_5xx = %d, want %d", afterK1.Http5xx, beforeRow.Http5xx+1)
	}
	if afterK1.Errors != beforeRow.Errors {
		t.Fatalf("after K1 503 errors = %d, want unchanged %d", afterK1.Errors, beforeRow.Errors)
	}
	if afterK1.Calls != beforeRow.Calls {
		t.Fatalf("after K1 503 calls = %d, want unchanged %d", afterK1.Calls, beforeRow.Calls)
	}
	afterQuota, err := f.store.QuotaForUser(ctx, u.ID, now)
	if err != nil || afterQuota != beforeQuota {
		t.Fatalf("after K1 503 QuotaForUser = (%d, %v), want unchanged %d", afterQuota, err, beforeQuota)
	}
	byKey := f.keyUsageByID(t, u.ID, now)
	if r := byKey[k1.ID]; r.Calls != 5 || r.Errors != 5 || r.Http5xx != 6 {
		t.Fatalf("K1 key_usage_daily after 503 = %+v, want calls=5 errors=5 http_5xx=6", r)
	}

	// 7th call (K2) hits the open breaker -> 503 lands on K2's row ONLY.
	if status, _ := f.call(t, plain2, u.ID, "srv", callBody); status != http.StatusServiceUnavailable {
		t.Fatalf("open-breaker call with K2 = %d, want 503", status)
	}
	f.flushUsage(t)
	afterK2 := f.usageRowForDay(t, u.ID, srvID, now)
	if afterK2.Calls != 5 || afterK2.Errors != 5 || afterK2.Http5xx != 7 {
		t.Fatalf("after K2 503 usage_daily = %+v, want calls=5 errors=5 http_5xx=7", afterK2)
	}
	afterQuota2, err := f.store.QuotaForUser(ctx, u.ID, now)
	if err != nil || afterQuota2 != beforeQuota {
		t.Fatalf("after K2 503 QuotaForUser = (%d, %v), want unchanged %d", afterQuota2, err, beforeQuota)
	}
	byKey = f.keyUsageByID(t, u.ID, now)
	if r := byKey[k2.ID]; r.Calls != 0 || r.ListCalls != 0 || r.Errors != 0 || r.Http5xx != 1 {
		t.Fatalf("K2 key_usage_daily after 503 = %+v, want calls=0 list_calls=0 errors=0 http_5xx=1", r)
	}
}

// TestCloudUsageSSE502AndJSONRPCError checks the SSE streaming call sites:
// a stream that fails to start returns 502 (errors+1, http_5xx+1), whereas a
// JSON-RPC error delivered over an established 200 SSE stream increments
// errors+1 without incrementing http_5xx.
func TestCloudUsageSSE502AndJSONRPCError(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	userID, key := f.addUser(t, 1, "alice")
	_, keyRec, err := f.store.UserByKeyHash(ctx, cloud.HashAPIKey(key))
	if err != nil {
		t.Fatalf("UserByKeyHash: %v", err)
	}
	f.addServer(t, userID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	srvID := usageServerID(t, f.store, userID, "srv")
	fb := f.fakes["http://fake-a"]

	// 1. Stream fails to start -> HTTP 502.
	fb.err = errors.New("dial failed")
	status, _, _ := postAccept(t, f.srv, "/mcp/"+userID+"/srv", key, callBody, "text/event-stream")
	if status != http.StatusBadGateway {
		t.Fatalf("SSE start error status = %d, want 502", status)
	}
	fb.err = nil

	// 2. Stream succeeds with HTTP 200 carrying a JSON-RPC error payload.
	fb.streamEvents = [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad args"}}`),
	}
	status, _, _ = postAccept(t, f.srv, "/mcp/"+userID+"/srv", key, callBody, "text/event-stream")
	if status != http.StatusOK {
		t.Fatalf("SSE JSON-RPC error status = %d, want 200", status)
	}
	fb.waitStreamClosed(t)

	f.flushUsage(t)
	now := time.Now()
	row := f.usageRowForDay(t, userID, srvID, now)
	if row.Calls != 2 || row.Errors != 2 || row.Http5xx != 1 {
		t.Fatalf("usage_daily after SSE 502 + SSE 200 rpc_error = %+v, want calls=2 errors=2 http_5xx=1", row)
	}
	byKey := f.keyUsageByID(t, userID, now)
	if krow := byKey[keyRec.ID]; krow.Calls != 2 || krow.Errors != 2 || krow.Http5xx != 1 {
		t.Fatalf("key_usage_daily after SSE 502 + SSE 200 rpc_error = %+v, want calls=2 errors=2 http_5xx=1", krow)
	}
}

// TestCloudSSRFAllowsOnlyDemoEchoLoopback verifies that the built-in
// demo-echo server at http://127.0.0.1:9000 is allowed through the SSRF
// guard, while other loopback URLs or server names remain rejected.
func TestCloudSSRFAllowsOnlyDemoEchoLoopback(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userA, keyA := f.addUser(t, 1, "alice")
	userB, keyB := f.addUser(t, 2, "bob")

	f.addServer(t, userA, "demo-echo", "http://127.0.0.1:9000", "echo")
	if _, err := f.store.CreateServer(context.Background(), userA, &cloud.Server{
		Name:      "not-demo",
		Transport: "http",
		URL:       "http://127.0.0.1:9000",
		TimeoutMS: 5000,
	}); err != nil {
		t.Fatalf("CreateServer(not-demo): %v", err)
	}
	f.addServer(t, userB, "demo-echo", "http://127.0.0.1:8080", "admin")

	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	if status, tools := f.listTools(t, keyA, userA, "demo-echo"); status != http.StatusOK || len(tools) != 1 || tools[0] != "echo" {
		t.Fatalf("demo-echo list = %d %v, want 200 [echo]", status, tools)
	}
	if status, _, _ := post(t, f.srv, "/mcp/"+userA+"/not-demo", keyA, listBody); status != http.StatusNotFound {
		t.Fatalf("not-demo loopback status = %d, want 404 (SSRF rejected)", status)
	}
	if status, _, _ := post(t, f.srv, "/mcp/"+userB+"/demo-echo", keyB, listBody); status != http.StatusNotFound {
		t.Fatalf("demo-echo wrong port status = %d, want 404 (SSRF rejected)", status)
	}
}
