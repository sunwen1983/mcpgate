package gateway_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

// testCloudEncKey is a fixed 32-byte encryption key for cloud tests.
// It protects nothing real; the stores under test are throwaway.
var testCloudEncKey = []byte("0123456789abcdef0123456789abcdef")

// cloudTestOpts returns CloudOptions for tests: operator key and reload
// secret set, the 60s poll disabled (tests drive refresh via poke),
// unless a test overrides ReloadPollInterval.
func cloudTestOpts() gateway.CloudOptions {
	return gateway.CloudOptions{
		OperatorKey:        "op-key-123",
		TenantReloadSecret: "reload-secret-123",
		ReloadPollInterval: -1,
	}
}

// cloudFixture is a cloud-mode gateway over a memstore, with one fake
// backend per registered server URL.
type cloudFixture struct {
	g     *gateway.Gateway
	srv   *httptest.Server
	store *cloud.MemStore
	fakes map[string]*fakeBackend // keyed by server URL
}

func newCloudFixture(t *testing.T, opts gateway.CloudOptions) *cloudFixture {
	t.Helper()
	f := &cloudFixture{store: cloud.NewMemStore(testCloudEncKey), fakes: map[string]*fakeBackend{}}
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
	f.g = gateway.NewTestCloudGateway(t, cfg, f.store, opts, factory)
	f.srv = httptest.NewServer(f.g)
	t.Cleanup(func() {
		f.srv.Close()
		f.g.Close()
	})
	return f
}

// addUser creates a user and one API key, returning the user ID and the
// plaintext key (shown once, as the control plane would show it).
func (f *cloudFixture) addUser(t *testing.T, githubID int64, login string) (string, string) {
	t.Helper()
	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, githubID, login, "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	plain, _, err := f.store.CreateAPIKey(ctx, u.ID, "default")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	return u.ID, plain
}

// addServer registers a server for the user and wires a fake backend
// whose tools/list exposes exactly tools.
func (f *cloudFixture) addServer(t *testing.T, userID, name, url string, tools ...string) {
	t.Helper()
	f.fakes[url] = toolsBackend(tools...)
	if _, err := f.store.CreateServer(context.Background(), userID, &cloud.Server{Name: name, URL: url}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
}

// toolsBackend returns a fake whose tools/list exposes exactly tools and
// whose tools/call echoes the tool name.
func toolsBackend(tools ...string) *fakeBackend {
	return &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		if req.Method == "tools/list" {
			list := make([]any, 0, len(tools))
			for _, name := range tools {
				list = append(list, map[string]any{"name": name})
			}
			return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": list}}
		}
		if req.Method == "tools/call" {
			name, _ := req.Params["name"].(string)
			return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true, "tool": name}}
		}
		return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true}}
	}}
}

// poke POSTs to /admin/tenants/reload with the given secret and returns
// the HTTP status.
func (f *cloudFixture) poke(t *testing.T, secret string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.srv.URL+"/admin/tenants/reload", nil)
	if err != nil {
		t.Fatal(err)
	}
	if secret != "" {
		req.Header.Set("X-Tenant-Reload-Secret", secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	return resp.StatusCode
}

// call posts one JSON-RPC request to a tenant path and returns the HTTP
// status and the parsed response.
func (f *cloudFixture) call(t *testing.T, key, userID, server, body string) (int, backend.Response) {
	t.Helper()
	status, _, data := post(t, f.srv, "/mcp/"+userID+"/"+server, key, body)
	return status, parseRPC(t, data)
}

// listTools returns the HTTP status and the tool names a tools/list call
// sees at a tenant path.
func (f *cloudFixture) listTools(t *testing.T, key, userID, server string) (int, []string) {
	t.Helper()
	status, resp := f.call(t, key, userID, server, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK {
		return status, nil
	}
	return status, toolNames(t, resp)
}

// get performs a GET with the given headers and returns the status and body.
func (f *cloudFixture) get(t *testing.T, path string, headers map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// TestCloudTenantIsolation is the spec §7 isolation matrix: a key only
// reaches its own user's servers.
func TestCloudTenantIsolation(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userA, keyA := f.addUser(t, 1, "alice")
	userB, keyB := f.addUser(t, 2, "bob")
	f.addServer(t, userA, "srv", "http://fake-a", "tool-a")
	f.addServer(t, userB, "srv", "http://fake-b", "tool-b")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	callBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tool-a","arguments":{}}}`

	// A's key reaches A's own server.
	if status, _ := f.call(t, keyA, userA, "srv", callBody); status != http.StatusOK {
		t.Errorf("A's key to A's server = %d, want 200", status)
	}
	// A's key must not reach B's server, even though the server name matches.
	if status, _ := f.call(t, keyA, userB, "srv", callBody); status != http.StatusForbidden {
		t.Errorf("A's key to B's server = %d, want 403", status)
	}
	// B's key reaches B's server and not A's.
	if status, _ := f.call(t, keyB, userB, "srv", callBody); status != http.StatusOK {
		t.Errorf("B's key to B's server = %d, want 200", status)
	}
	if status, _ := f.call(t, keyB, userA, "srv", callBody); status != http.StatusForbidden {
		t.Errorf("B's key to A's server = %d, want 403", status)
	}
	// Unknown and missing keys are 401.
	if status, _ := f.call(t, "mgk_00000000000000000000000000000000", userA, "srv", callBody); status != http.StatusUnauthorized {
		t.Errorf("unknown key = %d, want 401", status)
	}
	if status, _ := f.call(t, "", userA, "srv", callBody); status != http.StatusUnauthorized {
		t.Errorf("missing key = %d, want 401", status)
	}
	// Unknown user and unknown server are 404, not 403: the lookup
	// fails before the owner check.
	if status, _ := f.call(t, keyA, "u_doesnotexist", "srv", callBody); status != http.StatusNotFound {
		t.Errorf("unknown user = %d, want 404", status)
	}
	if status, _ := f.call(t, keyA, userA, "nosuchserver", callBody); status != http.StatusNotFound {
		t.Errorf("unknown server = %d, want 404", status)
	}
	// A single-segment path is not a tenant path.
	if status, _ := f.call(t, keyA, "srv", "", callBody); status != http.StatusNotFound {
		t.Errorf("single-segment path = %d, want 404", status)
	}
	// Revocation takes effect immediately, without a poke: auth reads
	// the store live.
	_, keyRec, err := f.store.UserByKeyHash(context.Background(), cloud.HashAPIKey(keyA))
	if err != nil {
		t.Fatalf("UserByKeyHash: %v", err)
	}
	if err := f.store.RevokeAPIKey(context.Background(), userA, keyRec.ID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if status, _ := f.call(t, keyA, userA, "srv", callBody); status != http.StatusUnauthorized {
		t.Errorf("revoked key = %d, want 401", status)
	}
	// The other user's key is untouched by the revocation.
	if status, _ := f.call(t, keyB, userB, "srv", callBody); status != http.StatusOK {
		t.Errorf("B's key after A's revocation = %d, want 200", status)
	}
}

// TestCloudToolsListIsolation checks that tools/list never exposes
// another tenant's tools, even when both tenants use the same server
// name.
func TestCloudToolsListIsolation(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userA, keyA := f.addUser(t, 1, "alice")
	userB, keyB := f.addUser(t, 2, "bob")
	f.addServer(t, userA, "shared", "http://fake-a", "tool-a")
	f.addServer(t, userB, "shared", "http://fake-b", "tool-b")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	status, names := f.listTools(t, keyA, userA, "shared")
	if status != http.StatusOK {
		t.Fatalf("A's tools/list = %d, want 200", status)
	}
	if !equalStrings(names, []string{"tool-a"}) {
		t.Errorf("A's tools/list = %v, want [tool-a]", names)
	}
	status, names = f.listTools(t, keyB, userB, "shared")
	if status != http.StatusOK {
		t.Fatalf("B's tools/list = %d, want 200", status)
	}
	if !equalStrings(names, []string{"tool-b"}) {
		t.Errorf("B's tools/list = %v, want [tool-b]", names)
	}
	// The calls reached different backends: each fake saw exactly one call.
	if n := f.fakes["http://fake-a"].Calls(); n != 1 {
		t.Errorf("fake-a calls = %d, want 1", n)
	}
	if n := f.fakes["http://fake-b"].Calls(); n != 1 {
		t.Errorf("fake-b calls = %d, want 1", n)
	}
}

// TestCloudNoTenants covers the empty gateway: /healthz is 200,
// /readyz is degraded, and no MCP request can authenticate.
func TestCloudNoTenants(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	status, _ := f.get(t, "/healthz", nil)
	if status != http.StatusOK {
		t.Errorf("GET /healthz = %d, want 200", status)
	}
	status, _ = f.get(t, "/readyz", nil)
	if status != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz with no tenants = %d, want 503", status)
	}
	status, _ = f.call(t, "mgk_00000000000000000000000000000000", "u_nobody", "srv",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusUnauthorized {
		t.Errorf("request with no tenants = %d, want 401", status)
	}
}

// TestCloudPokeReload checks that a control-plane write only takes
// effect after a poke, and that the poke requires the shared secret
// from the loopback interface.
func TestCloudPokeReload(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userA, keyA := f.addUser(t, 1, "alice")
	callBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tool-a","arguments":{}}}`
	// No server yet: the lookup fails.
	if status, _ := f.call(t, keyA, userA, "srv", callBody); status != http.StatusNotFound {
		t.Fatalf("call before the server exists = %d, want 404", status)
	}
	f.addServer(t, userA, "srv", "http://fake-a", "tool-a")
	// The write alone does not make the server serve.
	if status, _ := f.call(t, keyA, userA, "srv", callBody); status != http.StatusNotFound {
		t.Fatalf("call before poke = %d, want 404", status)
	}
	// The poke requires the secret.
	if status := f.poke(t, ""); status != http.StatusUnauthorized {
		t.Errorf("poke without a secret = %d, want 401", status)
	}
	if status := f.poke(t, "wrong-secret"); status != http.StatusUnauthorized {
		t.Errorf("poke with the wrong secret = %d, want 401", status)
	}
	// The poke is localhost-only: a non-loopback source is refused
	// even with the right secret.
	req := httptest.NewRequest(http.MethodPost, "/admin/tenants/reload", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("X-Tenant-Reload-Secret", "reload-secret-123")
	rec := httptest.NewRecorder()
	f.g.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("poke from a non-loopback address = %d, want 403", rec.Code)
	}
	// The right secret from loopback reloads the tenants.
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke with the secret = %d, want 200", status)
	}
	if status, _ := f.call(t, keyA, userA, "srv", callBody); status != http.StatusOK {
		t.Errorf("call after poke = %d, want 200", status)
	}
}

// TestCloudPollBackstop checks that the 60s poll (here shortened)
// picks up a control-plane write with no poke at all.
func TestCloudPollBackstop(t *testing.T) {
	opts := cloudTestOpts()
	opts.ReloadPollInterval = 20 * time.Millisecond
	f := newCloudFixture(t, opts)
	userA, keyA := f.addUser(t, 1, "alice")
	f.addServer(t, userA, "srv", "http://fake-a", "tool-a")
	callBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	deadline := time.Now().Add(2 * time.Second)
	for {
		status, _ := f.call(t, keyA, userA, "srv", callBody)
		if status == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server never became reachable via the poll (last status %d)", status)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestCloudRestartRereads checks that a gateway restart re-reads the
// SQLite store and serves existing tenants, through the real HTTP
// backend (a stub MCP server) rather than a fake.
func TestCloudRestartRereads(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "cloud.db")

	// A stub MCP server answering tools/list over Streamable HTTP.
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID any `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req.ID,
			"result": map[string]any{"tools": []any{map[string]any{"name": "tool-a"}}},
		})
	}))
	defer stub.Close()

	store, err := cloud.Open(path, testCloudEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	u, err := store.CreateUser(ctx, 1, "alice", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	plain, _, err := store.CreateAPIKey(ctx, u.ID, "default")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if _, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv", URL: stub.URL}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("store Close: %v", err)
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := &config.Config{Listen: ":0", DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100}}
	opts := cloudTestOpts()
	// The stub serves on 127.0.0.1, which the SSRF guard rejects by
	// default. This test deliberately runs a real local backend, so
	// it opts into the loopback exemption (operator-only knob).
	opts.AllowLoopbackUpstreams = true

	// First gateway: loads the tenants at startup.
	store1, err := cloud.Open(path, testCloudEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	g1, err := gateway.NewCloud(cfg, logger, "", store1, opts)
	if err != nil {
		t.Fatalf("NewCloud: %v", err)
	}
	srv1 := httptest.NewServer(g1)
	status, _, data := post(t, srv1, "/mcp/"+u.ID+"/srv", plain, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK {
		t.Fatalf("first gateway tools/list = %d, want 200", status)
	}
	if names := toolNames(t, parseRPC(t, data)); !equalStrings(names, []string{"tool-a"}) {
		t.Fatalf("first gateway tools = %v, want [tool-a]", names)
	}
	srv1.Close()
	g1.Close()
	if err := store1.Close(); err != nil {
		t.Fatalf("store1 Close: %v", err)
	}

	// Second gateway over the same file: serves the same tenants
	// without any poke or control-plane write.
	store2, err := cloud.Open(path, testCloudEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	g2, err := gateway.NewCloud(cfg, logger, "", store2, opts)
	if err != nil {
		t.Fatalf("NewCloud: %v", err)
	}
	srv2 := httptest.NewServer(g2)
	defer func() {
		srv2.Close()
		g2.Close()
		_ = store2.Close()
	}()
	status, _, data = post(t, srv2, "/mcp/"+u.ID+"/srv", plain, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK {
		t.Fatalf("restarted gateway tools/list = %d, want 200", status)
	}
	if names := toolNames(t, parseRPC(t, data)); !equalStrings(names, []string{"tool-a"}) {
		t.Fatalf("restarted gateway tools = %v, want [tool-a]", names)
	}
}

// TestCloudOperatorOnlyAdmin checks D6: /admin/* and /metrics accept
// only the operator key; tenant keys get 401. /healthz stays public.
func TestCloudOperatorOnlyAdmin(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userA, keyA := f.addUser(t, 1, "alice")
	f.addServer(t, userA, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	tenant := map[string]string{"X-API-Key": keyA}
	operator := map[string]string{"X-API-Key": "op-key-123"}

	if status, _ := f.get(t, "/healthz", tenant); status != http.StatusOK {
		t.Errorf("GET /healthz with a tenant key = %d, want 200", status)
	}
	if status, _ := f.get(t, "/admin/status", tenant); status != http.StatusUnauthorized {
		t.Errorf("GET /admin/status with a tenant key = %d, want 401", status)
	}
	if status, _ := f.get(t, "/admin/status", operator); status != http.StatusOK {
		t.Errorf("GET /admin/status with the operator key = %d, want 200", status)
	}
	if status, _ := f.get(t, "/admin/stats", tenant); status != http.StatusUnauthorized {
		t.Errorf("GET /admin/stats with a tenant key = %d, want 401", status)
	}
	if status, body := f.get(t, "/admin/stats", operator); status != http.StatusOK {
		t.Errorf("GET /admin/stats with the operator key = %d, want 200", status)
	} else if strings.Contains(string(body), keyA) {
		t.Error("/admin/stats leaks the tenant key value")
	}
	if status, _ := f.get(t, "/metrics", tenant); status != http.StatusUnauthorized {
		t.Errorf("GET /metrics with a tenant key = %d, want 401", status)
	}
	if status, _ := f.get(t, "/metrics", operator); status != http.StatusOK {
		t.Errorf("GET /metrics with the operator key = %d, want 200", status)
	}
	// The operator response names the tenant backend without
	// exposing any key value.
	if status, body := f.get(t, "/admin/status", operator); status == http.StatusOK {
		var v struct {
			Backends []struct {
				Name string `json:"name"`
			} `json:"backends"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("parse /admin/status: %v", err)
		}
		if len(v.Backends) != 1 || !strings.Contains(v.Backends[0].Name, "srv") {
			t.Errorf("/admin/status backends = %+v, want one entry naming srv", v.Backends)
		}
		if strings.Contains(string(body), keyA) {
			t.Error("/admin/status leaks the tenant key value")
		}
	}

	// With no operator key configured, the operator endpoints are
	// closed to everyone.
	f2 := newCloudFixture(t, gateway.CloudOptions{
		OperatorKey:        "",
		TenantReloadSecret: "reload-secret-123",
		ReloadPollInterval: -1,
	})
	if status, _ := f2.get(t, "/admin/status", map[string]string{"X-API-Key": "op-key-123"}); status != http.StatusUnauthorized {
		t.Errorf("GET /admin/status with no operator key configured = %d, want 401", status)
	}
	if status, _ := f2.get(t, "/metrics", map[string]string{"X-API-Key": "op-key-123"}); status != http.StatusUnauthorized {
		t.Errorf("GET /metrics with no operator key configured = %d, want 401", status)
	}
}

// TestCloudRateLimitPerKeyID checks D5: the limiter is keyed by key
// id, not key name — two keys that share a name get separate buckets.
func TestCloudRateLimitPerKeyID(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, 1, "alice", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	// Two keys with the same name: the store permits it, and the
	// limiter must still treat them as different keys.
	plain1, _, err := f.store.CreateAPIKey(ctx, u.ID, "shared-name")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	plain2, _, err := f.store.CreateAPIKey(ctx, u.ID, "shared-name")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	f.addServer(t, u.ID, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	// The store's default limit is 10 rps / burst 20: 20 instant
	// calls pass, the 21st within the same second is rejected. The
	// whole burst takes well under a second, so no refill can save
	// the 21st call.
	listBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for i := 0; i < 20; i++ {
		if status, _ := f.call(t, plain1, u.ID, "srv", listBody); status != http.StatusOK {
			t.Fatalf("call %d with key 1 = %d, want 200", i, status)
		}
	}
	if status, _ := f.call(t, plain1, u.ID, "srv", listBody); status != http.StatusTooManyRequests {
		t.Fatalf("21st call with key 1 = %d, want 429", status)
	}
	// Key 2 shares the name but not the bucket: it still serves.
	if status, _ := f.call(t, plain2, u.ID, "srv", listBody); status != http.StatusOK {
		t.Errorf("first call with key 2 = %d, want 200 (separate limiter)", status)
	}
}

// TestCloudOSSPathUntouched checks that a cloud-mode gateway rejects
// single-segment OSS paths: tenant mode serves /mcp/{user}/{server}
// only.
func TestCloudOSSPathUntouched(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	userA, keyA := f.addUser(t, 1, "alice")
	f.addServer(t, userA, "srv", "http://fake-a", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	// The OSS one-segment form must not resolve a tenant server.
	status, _, _ := post(t, f.srv, "/mcp/srv", keyA, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusNotFound {
		t.Errorf("POST /mcp/srv in cloud mode = %d, want 404", status)
	}
	// A three-segment path is not a tenant path either.
	status, _, _ = post(t, f.srv, "/mcp/"+userA+"/srv/extra", keyA, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusNotFound {
		t.Errorf("POST /mcp/{user}/{server}/extra = %d, want 404", status)
	}
}

// TestCloudPokeDisabledWithoutSecret checks that the poke endpoint
// answers 503 when no reload secret is configured (the poll backstop
// still works).
func TestCloudPokeDisabledWithoutSecret(t *testing.T) {
	f := newCloudFixture(t, gateway.CloudOptions{
		OperatorKey:        "op-key-123",
		TenantReloadSecret: "",
		ReloadPollInterval: -1,
	})
	if status := f.poke(t, "reload-secret-123"); status != http.StatusServiceUnavailable {
		t.Errorf("poke with no secret configured = %d, want 503", status)
	}
}
