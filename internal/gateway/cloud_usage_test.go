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

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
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
	lastMonth := time.Now().AddDate(0, -1, 0)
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
