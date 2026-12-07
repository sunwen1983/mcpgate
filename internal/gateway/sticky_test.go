package gateway_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

// stickyConfig is testConfig with sticky_sessions on for the fake
// backend.
func stickyConfig() *config.Config {
	cfg := testConfig()
	cfg.Backends[0].StickySessions = true
	return cfg
}

// postSession posts body with the given Mcp-Session-Id (omitted when
// empty) and an optional Accept header.
func postSession(t *testing.T, srv *httptest.Server, sessionID, accept, body string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp/fake", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "key-alice")
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, data
}

// sessionResponder answers every call with ok and the given backend
// session ID ("" for none).
func sessionResponder(sessionID string) func(req *backend.Request) *backend.Response {
	return func(req *backend.Request) *backend.Response {
		return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true}, SessionID: sessionID}
	}
}

const initializeBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`

// headerValues returns every Mcp-Session-Id value on h, so a test can
// tell "absent" from "present but empty" and catch duplicates.
func headerValues(h http.Header) []string {
	return h.Values("Mcp-Session-Id")
}

func TestStickySessionPlumbing(t *testing.T) {
	cases := []struct {
		name        string
		sticky      bool
		reqSession  string
		respSession string
		wantSeen    string
		wantHeader  []string
	}{
		{"backend session wins over the request's", true, "s1", "xyz", "s1", []string{"xyz"}},
		{"initialize without a session gets the backend's", true, "", "xyz", "", []string{"xyz"}},
		{"request session echoed when the backend sends none", true, "s1", "", "s1", []string{"s1"}},
		{"no session either way sends no header", true, "", "", "", nil},
		{"sticky off forwards and relays nothing", false, "s1", "xyz", "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Backends[0].StickySessions = tc.sticky
			fake := &fakeBackend{resp: sessionResponder(tc.respSession)}
			srv := gateway.NewTestServer(t, cfg, fake)
			defer srv.Close()

			status, hdr, body := postSession(t, srv, tc.reqSession, "", initializeBody)
			if status != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body %s)", status, body)
			}
			if got := fake.SessionIDs(); len(got) != 1 || got[0] != tc.wantSeen {
				t.Errorf("backend saw session %q, want [%q]", got, tc.wantSeen)
			}
			if got := headerValues(hdr); !equalStrings(got, tc.wantHeader) {
				t.Errorf("response Mcp-Session-Id = %q, want %q", got, tc.wantHeader)
			}
			if strings.Contains(string(body), "xyz") {
				t.Errorf("body %s leaks the session ID; it belongs in the header only", body)
			}
		})
	}
}

// TestStickySessionIDLengthCap: session IDs over 256 bytes are
// treated as absent — neither forwarded nor echoed.
func TestStickySessionIDLengthCap(t *testing.T) {
	cases := []struct {
		name     string
		id       string
		wantSeen string
	}{
		{"256 bytes accepted", strings.Repeat("a", 256), strings.Repeat("a", 256)},
		{"257 bytes ignored", strings.Repeat("a", 257), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeBackend{resp: sessionResponder("")}
			srv := gateway.NewTestServer(t, stickyConfig(), fake)
			defer srv.Close()

			status, hdr, body := postSession(t, srv, tc.id, "", initializeBody)
			if status != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body %s)", status, body)
			}
			if got := fake.SessionIDs(); len(got) != 1 || got[0] != tc.wantSeen {
				t.Errorf("backend saw a %d-byte session, want %d bytes", len(got[0]), len(tc.wantSeen))
			}
			if got := hdr.Get("Mcp-Session-Id"); got != tc.wantSeen {
				t.Errorf("response echoed a %d-byte session, want %d bytes", len(got), len(tc.wantSeen))
			}
		})
	}
}

// TestStickyCacheHitEchoesRequestSession: a cache hit has no backend
// response, so it can only echo the request's session ID — and the
// backend's session from the original miss must not be cached.
func TestStickyCacheHitEchoesRequestSession(t *testing.T) {
	fake := &fakeBackend{resp: sessionResponder("xyz")}
	srv := gateway.NewTestServer(t, stickyConfig(), fake)
	defer srv.Close()
	const list = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`

	_, hdr, _ := postSession(t, srv, "s1", "", list)
	if got := hdr.Get("X-Cache"); got != "MISS" {
		t.Fatalf("first X-Cache = %q, want MISS", got)
	}
	if got := headerValues(hdr); !equalStrings(got, []string{"xyz"}) {
		t.Errorf("miss Mcp-Session-Id = %q, want [xyz]", got)
	}

	_, hdr, _ = postSession(t, srv, "s2", "", list)
	if got := hdr.Get("X-Cache"); got != "HIT" {
		t.Fatalf("second X-Cache = %q, want HIT", got)
	}
	if got := headerValues(hdr); !equalStrings(got, []string{"s2"}) {
		t.Errorf("hit Mcp-Session-Id = %q, want [s2]", got)
	}

	_, hdr, _ = postSession(t, srv, "", "", list)
	if got := hdr.Get("X-Cache"); got != "HIT" {
		t.Fatalf("third X-Cache = %q, want HIT", got)
	}
	if got := headerValues(hdr); got != nil {
		t.Errorf("hit without a session: Mcp-Session-Id = %q, want absent", got)
	}
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1", fake.Calls())
	}
}

// TestStickyNotificationEchoesSession: a notification is forwarded
// with the client's session and the 202 echoes it.
func TestStickyNotificationEchoesSession(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, stickyConfig(), fake)
	defer srv.Close()

	status, hdr, _ := postSession(t, srv, "s1", "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if status != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", status)
	}
	if got := headerValues(hdr); !equalStrings(got, []string{"s1"}) {
		t.Errorf("202 Mcp-Session-Id = %q, want [s1]", got)
	}
	if got := fake.SessionIDs(); len(got) != 1 || got[0] != "s1" {
		t.Errorf("backend Notify saw session %q, want [s1]", got)
	}
}

func TestStickyStreamSessionRelay(t *testing.T) {
	cases := []struct {
		name          string
		sticky        bool
		reqSession    string
		streamSession string
		wantSeen      string
		wantHeader    []string
	}{
		{"stream backend session wins over request's", true, "s1", "xyz", "s1", []string{"xyz"}},
		{"stream without request session relays backend's", true, "", "xyz", "", []string{"xyz"}},
		{"stream without backend session echoes request's", true, "s1", "", "s1", []string{"s1"}},
		{"stream sticky off relays nothing", false, "s1", "xyz", "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Backends[0].StickySessions = tc.sticky
			fake := &fakeBackend{
				streamEvents:  [][]byte{[]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)},
				streamSession: tc.streamSession,
			}
			srv := gateway.NewTestServer(t, cfg, fake)
			defer srv.Close()

			status, hdr, body := postSession(t, srv, tc.reqSession, "text/event-stream", initializeBody)
			if status != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body %s)", status, body)
			}
			if !strings.HasPrefix(hdr.Get("Content-Type"), "text/event-stream") {
				t.Fatalf("Content-Type = %q, want text/event-stream", hdr.Get("Content-Type"))
			}
			if got := fake.SessionIDs(); len(got) != 1 || got[0] != tc.wantSeen {
				t.Errorf("backend Stream saw session %q, want [%q]", got, tc.wantSeen)
			}
			if got := headerValues(hdr); !equalStrings(got, tc.wantHeader) {
				t.Errorf("SSE response Mcp-Session-Id = %q, want %q", got, tc.wantHeader)
			}
		})
	}
}

// TestStickyInitializeNotificationAndCallFollowPin verifies the full
// MCP stateful session lifecycle through the gateway onto a real
// 2-endpoint pool: initialize (no session header) pins the session
// issued by replica A, and the subsequent notifications/initialized
// and tools/call carrying that session ID both land on replica A.
func TestStickyInitializeNotificationAndCallFollowPin(t *testing.T) {
	type replica struct {
		srv     *httptest.Server
		mu      sync.Mutex
		methods []string
		sids    []string
	}
	newReplica := func(name, issuedSession string) *replica {
		rep := &replica{}
		rep.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req backend.Request
			_ = json.NewDecoder(r.Body).Decode(&req)
			rep.mu.Lock()
			rep.methods = append(rep.methods, req.Method)
			rep.sids = append(rep.sids, r.Header.Get("Mcp-Session-Id"))
			rep.mu.Unlock()
			if req.ID == nil {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if req.Method == "initialize" {
				w.Header().Set("Mcp-Session-Id", issuedSession)
			}
			_ = json.NewEncoder(w).Encode(backend.Response{
				JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"replica": name},
			})
		}))
		t.Cleanup(rep.srv.Close)
		return rep
	}

	a := newReplica("a", "s1")
	b := newReplica("b", "s2")
	cfg := stickyConfig()
	cfg.Backends[0].URL = ""
	cfg.Backends[0].Endpoints = []string{a.srv.URL, b.srv.URL}
	cfg.Backends[0].Timeout = config.Duration(5 * time.Second)
	g := gateway.NewTestGateway(t, cfg, backend.New)
	srv := httptest.NewServer(g)
	defer srv.Close()

	// 1. initialize without a session header -> routed to a, issues s1.
	status, hdr, body := postSession(t, srv, "", "", initializeBody)
	if status != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200 (body %s)", status, body)
	}
	if got := headerValues(hdr); !equalStrings(got, []string{"s1"}) {
		t.Fatalf("initialize Mcp-Session-Id = %q, want [s1]", got)
	}

	// 2. notifications/initialized with s1 -> routed to a, 202 echoes s1.
	status, hdr, _ = postSession(t, srv, "s1", "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if status != http.StatusAccepted {
		t.Fatalf("notification status = %d, want 202", status)
	}
	if got := headerValues(hdr); !equalStrings(got, []string{"s1"}) {
		t.Errorf("notification 202 Mcp-Session-Id = %q, want [s1]", got)
	}

	// 3. tools/call with s1 -> routed to a.
	status, hdr, body = postSession(t, srv, "s1", "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`)
	if status != http.StatusOK {
		t.Fatalf("tools/call status = %d, want 200 (body %s)", status, body)
	}
	if got := headerValues(hdr); !equalStrings(got, []string{"s1"}) {
		t.Errorf("tools/call Mcp-Session-Id = %q, want [s1]", got)
	}

	a.mu.Lock()
	gotMethods := append([]string(nil), a.methods...)
	gotSids := append([]string(nil), a.sids...)
	a.mu.Unlock()
	b.mu.Lock()
	bCount := len(b.methods)
	b.mu.Unlock()

	wantMethods := []string{"initialize", "notifications/initialized", "tools/call"}
	wantSids := []string{"", "s1", "s1"}
	if !equalStrings(gotMethods, wantMethods) {
		t.Errorf("replica a methods = %q, want %q", gotMethods, wantMethods)
	}
	if !equalStrings(gotSids, wantSids) {
		t.Errorf("replica a sessions = %q, want %q", gotSids, wantSids)
	}
	if bCount != 0 {
		t.Errorf("replica b received %d requests, want 0", bCount)
	}
}

// TestStickyReloadRebuildsBackend verifies that flipping
// sticky_sessions or changing sticky_session_ttl and calling
// POST /admin/reload rebuilds the backend client (closing the old one).
func TestStickyReloadRebuildsBackend(t *testing.T) {
	yamlFor := func(sticky bool, ttl string) string {
		extra := ""
		if sticky {
			extra += "    sticky_sessions: true\n"
		}
		if ttl != "" {
			extra += "    sticky_session_ttl: " + ttl + "\n"
		}
		return fmt.Sprintf(`listen: ":8080"
api_keys:
  - key: "key-alice"
    name: "alice"
default_rate_limit:
  requests_per_second: 100
  burst: 100
backends:
  - name: "fake"
    transport: "http"
    url: "http://127.0.0.1:9999/mcp"
%s`, extra)
	}

	fake := &fakeBackend{}
	srv, rewrite := newReloadTestServerWithFake(t, yamlFor(false, ""), fake)
	defer srv.Close()

	// Flip sticky_sessions off -> on: backend client must be rebuilt.
	rewrite(yamlFor(true, ""))
	status, body := reload(t, srv, "key-alice")
	if status != http.StatusOK {
		t.Fatalf("reload 1 status = %d, want 200 (body %v)", status, body)
	}
	if fake.Closes() != 1 {
		t.Errorf("fake.Closes() after enabling sticky = %d, want 1", fake.Closes())
	}

	// Change sticky_session_ttl: backend client must be rebuilt again.
	rewrite(yamlFor(true, "5m"))
	status, body = reload(t, srv, "key-alice")
	if status != http.StatusOK {
		t.Fatalf("reload 2 status = %d, want 200 (body %v)", status, body)
	}
	if fake.Closes() != 2 {
		t.Errorf("fake.Closes() after changing TTL = %d, want 2", fake.Closes())
	}
}

// TestStickyReloadDropsPins verifies that reloading a pooled backend
// with a sticky setting change rebuilds the pool and drops existing
// pins so previously pinned sessions are picked fresh.
func TestStickyReloadDropsPins(t *testing.T) {
	newStub := func(name string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req backend.Request
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(backend.Response{
				JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"replica": name},
			})
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	a := newStub("a")
	b := newStub("b")

	yamlFor := func(sticky bool, ttl string) string {
		extra := ""
		if sticky {
			extra += "    sticky_sessions: true\n"
		}
		if ttl != "" {
			extra += "    sticky_session_ttl: " + ttl + "\n"
		}
		return fmt.Sprintf(`listen: ":8080"
api_keys:
  - key: "key-alice"
    name: "alice"
default_rate_limit:
  requests_per_second: 100
  burst: 100
backends:
  - name: "fake"
    transport: "http"
    endpoints:
      - %q
      - %q
%s`, a.URL, b.URL, extra)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yamlFor(true, "30m")), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	gw := gateway.NewTestGatewayWithConfigPath(t, cfg, backend.New, path)
	srv := httptest.NewServer(gw)
	defer srv.Close()

	callReplica := func(sid string) string {
		t.Helper()
		status, _, body := postSession(t, srv, sid, "", initializeBody)
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %s)", status, body)
		}
		var resp backend.Response
		if err := json.Unmarshal(body, &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		rep, _ := resp.Result["replica"].(string)
		return rep
	}

	// s1 pins to a, s2 pins to b; repeating s2 stays on b.
	if got := callReplica("s1"); got != "a" {
		t.Fatalf("s1 = %q, want a", got)
	}
	if got := callReplica("s2"); got != "b" {
		t.Fatalf("s2 = %q, want b", got)
	}
	if got := callReplica("s2"); got != "b" {
		t.Fatalf("s2 repeat = %q, want b (pinned)", got)
	}

	// Reload with a new sticky_session_ttl: the pool is rebuilt, pins
	// are gone, and the fresh pool's round-robin starts back at a.
	if err := os.WriteFile(path, []byte(yamlFor(true, "15m")), 0o600); err != nil {
		t.Fatal(err)
	}
	status, body := reload(t, srv, "key-alice")
	if status != http.StatusOK {
		t.Fatalf("reload status = %d, want 200 (body %v)", status, body)
	}
	if got := callReplica("s2"); got != "a" {
		t.Errorf("s2 after reload = %q, want a (old pin to b must be dropped)", got)
	}
}
