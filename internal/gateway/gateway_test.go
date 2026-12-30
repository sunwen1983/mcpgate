package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
	"github.com/sunwen1983/mcpgate/internal/testoidc"
)

// fakeBackend is a scriptable Backend for gateway tests.
type fakeBackend struct {
	mu    sync.Mutex
	calls int
	err   error
	resp  func(req *backend.Request) *backend.Response
	// closed counts Close calls.
	closed int
	// sessionIDs records backend.SessionIDFromContext for every
	// Call and Notify, in arrival order ("" when absent).
	sessionIDs []string

	notifyErr  error
	notified   []notif
	notifCount int

	// streamEvents are the SSE payloads Stream yields, in order;
	// streamErr, when set, is returned by Next once the events are
	// exhausted (simulating a mid-stream failure). streamBlock, when
	// set, makes Next wait for the channel to close before returning
	// EOF (simulating a stream held open by the backend).
	// streamCalls counts Stream invocations. A fake with neither set
	// still implements Streamer; use noStreamBackend for the
	// non-streaming case.
	streamEvents [][]byte
	streamErr    error
	streamBlock  chan struct{}
	streamCalls  int
	lastStream   *sliceStream
	// streamDelays waits before yielding the matching event:
	// streamDelays[i] delays streamEvents[i]. A test uses it to
	// hold a stream open past a deadline (e.g. the server's
	// WriteTimeout) without blocking on a channel.
	streamDelays []time.Duration
	// streamSession, when non-empty, wraps the returned EventStream
	// so it exposes SessionID() == streamSession.
	streamSession string
}

// fakeSessionStream wraps an EventStream to expose SessionID() like
// backend's sessionStream does.
type fakeSessionStream struct {
	backend.EventStream
	id string
}

func (s *fakeSessionStream) SessionID() string { return s.id }

// sliceStream is an EventStream over canned payloads.
type sliceStream struct {
	events [][]byte
	delays []time.Duration
	err    error
	block  <-chan struct{}
	ctx    context.Context
	i      int

	closeOnce sync.Once
	done      chan struct{} // closed by Close, so tests can wait for the handler to finish
}

func (s *sliceStream) Next() ([]byte, error) {
	if s.i < len(s.events) {
		if s.i < len(s.delays) && s.delays[s.i] > 0 {
			// A held-open stream unblocks when the request
			// context goes away (client disconnect), like a
			// real backend stream, instead of sleeping past it.
			select {
			case <-time.After(s.delays[s.i]):
			case <-s.ctx.Done():
				return nil, s.ctx.Err()
			}
		}
		ev := s.events[s.i]
		s.i++
		return ev, nil
	}
	if s.block != nil {
		// Like a real backend stream, a held-open stream unblocks
		// when the request context goes away (client disconnect):
		// waiting on the block channel alone would hang the
		// handler until the test releases it, past the disconnect.
		select {
		case <-s.block:
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		}
	}
	if s.err != nil {
		return nil, s.err
	}
	return nil, io.EOF
}

func (s *sliceStream) Close() error {
	s.closeOnce.Do(func() { close(s.done) })
	return nil
}

func (f *fakeBackend) Stream(ctx context.Context, _ *backend.Request) (backend.EventStream, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.streamCalls++
	f.sessionIDs = append(f.sessionIDs, backend.SessionIDFromContext(ctx))
	if f.err != nil {
		return nil, f.err
	}
	s := &sliceStream{events: f.streamEvents, delays: f.streamDelays, err: f.streamErr, block: f.streamBlock, ctx: ctx, done: make(chan struct{})}
	f.lastStream = s
	if f.streamSession != "" {
		return &fakeSessionStream{EventStream: s, id: f.streamSession}, nil
	}
	return s, nil
}

// waitStreamClosed waits for the most recent stream's Close — i.e.
// for the handler to finish — so the test can assert on the
// breaker's state without racing the handler's failure recording.
func (f *fakeBackend) waitStreamClosed(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	s := f.lastStream
	f.mu.Unlock()
	if s == nil {
		t.Fatal("no stream started")
	}
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not close")
	}
}

// setStreamBlock replaces the channel Next waits on when the canned
// events are exhausted; the test closes it to release the handler.
func (f *fakeBackend) setStreamBlock(ch chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.streamBlock = ch
}

func (f *fakeBackend) StreamCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.streamCalls
}

// noStreamBackend is a Backend that does NOT implement Streamer, for
// the fallback path (single SSE event for the whole response).
type noStreamBackend struct {
	resp *backend.Response
}

func (b *noStreamBackend) Name() string { return "fake" }

func (b *noStreamBackend) Call(_ context.Context, req *backend.Request) (*backend.Response, error) {
	return b.resp, nil
}

func (b *noStreamBackend) Notify(_ context.Context, _ string, _ map[string]any) error { return nil }
func (b *noStreamBackend) Close() error                                               { return nil }

type notif struct {
	method string
	params map[string]any
}

func (f *fakeBackend) Name() string { return "fake" }

func (f *fakeBackend) Call(ctx context.Context, req *backend.Request) (*backend.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.sessionIDs = append(f.sessionIDs, backend.SessionIDFromContext(ctx))
	if f.err != nil {
		return nil, f.err
	}
	if f.resp != nil {
		return f.resp(req), nil
	}
	return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true}}, nil
}

func (f *fakeBackend) Notify(ctx context.Context, method string, params map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notifCount++
	f.sessionIDs = append(f.sessionIDs, backend.SessionIDFromContext(ctx))
	if f.notifyErr != nil {
		return f.notifyErr
	}
	f.notified = append(f.notified, notif{method: method, params: params})
	return nil
}

func (f *fakeBackend) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	return nil
}

// Closes counts Close calls, so tests can assert the old client was
// released after a connection-identity reload.
func (f *fakeBackend) Closes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *fakeBackend) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// SessionIDs returns the session ID each Call/Notify saw on its
// context, in arrival order.
func (f *fakeBackend) SessionIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sessionIDs...)
}

func (f *fakeBackend) Notifications() []notif {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]notif(nil), f.notified...)
}

func (f *fakeBackend) NotificationCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.notifCount
}

func (f *fakeBackend) LastNotification() backend.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.notified) == 0 {
		return backend.Request{}
	}
	last := f.notified[len(f.notified)-1]
	return backend.Request{Method: last.method, Params: last.params}
}

func testConfig() *config.Config {
	return &config.Config{
		Listen: ":0",
		APIKeys: []config.APIKey{
			{Key: "key-alice", Name: "alice"},
			{Key: "key-bob", Name: "bob", RateLimit: &config.RateLimit{Rate: 1, Burst: 1}},
		},
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
		Backends: []config.Backend{
			{
				Name:      "fake",
				Transport: "http",
				URL:       "http://localhost:1/unused",
				Timeout:   config.Duration(5 * time.Second),
				Cache: config.CacheConfig{
					ToolsListTTL:   config.Duration(time.Minute),
					ToolsCallTTL:   config.Duration(time.Minute),
					CacheableTools: []string{"echo"},
				},
				Breaker: config.BreakerConfig{FailureThreshold: 2, Cooldown: config.Duration(time.Minute)},
			},
		},
	}
}

func post(t *testing.T, srv *httptest.Server, path, apiKey, body string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, data
}

func parseRPC(t *testing.T, data []byte) backend.Response {
	t.Helper()
	var resp backend.Response
	if err := json.Unmarshal(data, &resp); err != nil {
		t.Fatalf("parse response %s: %v", data, err)
	}
	return resp
}

func postAccept(t *testing.T, srv *httptest.Server, path, apiKey, body, accept string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, data
}

// postSSE posts with Accept: text/event-stream, asking the gateway
// for a live relay.
func postSSE(t *testing.T, srv *httptest.Server, path, apiKey, body string) (int, http.Header, []byte) {
	t.Helper()
	return postAccept(t, srv, path, apiKey, body, "text/event-stream")
}

// parseSSEEvents splits an SSE body into its data payloads, one per
// event (multi-line data fields joined with "\n").
func parseSSEEvents(t *testing.T, body []byte) []string {
	t.Helper()
	var events []string
	for _, block := range strings.Split(string(body), "\n\n") {
		if strings.Trim(block, "\n") == "" {
			continue
		}
		var lines []string
		for _, line := range strings.Split(strings.TrimSuffix(block, "\n"), "\n") {
			if !strings.HasPrefix(line, "data: ") {
				t.Fatalf("SSE block %q: want only data: lines", block)
			}
			lines = append(lines, strings.TrimPrefix(line, "data: "))
		}
		events = append(events, strings.Join(lines, "\n"))
	}
	return events
}

func parseSSEEvent(t *testing.T, payload string) backend.Response {
	t.Helper()
	var resp backend.Response
	if err := json.Unmarshal([]byte(payload), &resp); err != nil {
		t.Fatalf("parse SSE event %s: %v", payload, err)
	}
	return resp
}

func TestAuthRequired(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, _, _ := post(t, srv, "/mcp/fake", "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusUnauthorized {
		t.Errorf("no key: status = %d, want 401", status)
	}
	status, _, _ = post(t, srv, "/mcp/fake", "wrong-key", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusUnauthorized {
		t.Errorf("wrong key: status = %d, want 401", status)
	}
	if fake.Calls() != 0 {
		t.Errorf("unauthorized requests reached backend: %d calls", fake.Calls())
	}
}

func TestBearerAuth(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/fake", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer key-alice")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("bearer auth: status = %d, want 200", resp.StatusCode)
	}
}

func TestUnknownBackend(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, _, body := post(t, srv, "/mcp/nope", "key-alice", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusNotFound {
		t.Errorf("status = %d, want 404", status)
	}
	if resp := parseRPC(t, body); resp.Error == nil || resp.Error.Code != -32601 {
		t.Errorf("error = %+v, want -32601", resp.Error)
	}
}

func TestRateLimit(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	// bob's limiter: burst 1, refill 1/sec.
	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	status, _, _ := post(t, srv, "/mcp/fake", "key-bob", body)
	if status != http.StatusOK {
		t.Fatalf("first request: status = %d, want 200", status)
	}
	status, _, _ = post(t, srv, "/mcp/fake", "key-bob", body)
	if status != http.StatusTooManyRequests {
		t.Errorf("second request: status = %d, want 429", status)
	}
}

func TestRateLimitRedisSharedAcrossGateways(t *testing.T) {
	s, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis.Run: %v", err)
	}
	t.Cleanup(s.Close)

	// Two gateway replicas sharing one Redis must share one budget
	// for the same API key: the second replica sees the token the
	// first replica consumed.
	cfg := testConfig()
	cfg.Redis = &config.RedisConfig{Addr: s.Addr()}

	fake := &fakeBackend{}
	srv1 := gateway.NewTestServer(t, cfg, fake)
	defer srv1.Close()
	srv2 := gateway.NewTestServer(t, cfg, fake)
	defer srv2.Close()

	// bob's limiter: burst 1, refill 1/sec.
	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	status, _, _ := post(t, srv1, "/mcp/fake", "key-bob", body)
	if status != http.StatusOK {
		t.Fatalf("replica 1 first request: status = %d, want 200", status)
	}
	status, _, _ = post(t, srv2, "/mcp/fake", "key-bob", body)
	if status != http.StatusTooManyRequests {
		t.Errorf("replica 2 second request: status = %d, want 429", status)
	}
}

func TestRateLimitRedisUnreachableFallsBack(t *testing.T) {
	// Redis configured but unreachable: the gateway must still start
	// and still rate-limit, using in-process limiters.
	cfg := testConfig()
	cfg.Redis = &config.RedisConfig{Addr: "127.0.0.1:1"}

	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	status, _, _ := post(t, srv, "/mcp/fake", "key-bob", body)
	if status != http.StatusOK {
		t.Fatalf("first request: status = %d, want 200", status)
	}
	status, _, _ = post(t, srv, "/mcp/fake", "key-bob", body)
	if status != http.StatusTooManyRequests {
		t.Errorf("second request: status = %d, want 429", status)
	}
}

func TestCacheRedisSharedAcrossGateways(t *testing.T) {
	s, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis.Run: %v", err)
	}
	t.Cleanup(s.Close)

	// Two gateway replicas sharing one Redis must share cached
	// responses: the second replica serves a HIT without calling the
	// backend again, and invalidating on one replica clears the entry
	// for the other.
	cfg := testConfig()
	cfg.Redis = &config.RedisConfig{Addr: s.Addr()}

	fake := &fakeBackend{}
	srv1 := gateway.NewTestServer(t, cfg, fake)
	defer srv1.Close()
	srv2 := gateway.NewTestServer(t, cfg, fake)
	defer srv2.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	status, hdr, _ := post(t, srv1, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("replica 1 first: status = %d", status)
	}
	if hdr.Get("X-Cache") != "MISS" {
		t.Errorf("replica 1 first: X-Cache = %q, want MISS", hdr.Get("X-Cache"))
	}
	if fake.Calls() != 1 {
		t.Fatalf("backend calls = %d, want 1", fake.Calls())
	}
	status, hdr, _ = post(t, srv2, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("replica 2: status = %d", status)
	}
	if hdr.Get("X-Cache") != "HIT" {
		t.Errorf("replica 2: X-Cache = %q, want HIT (shared cache)", hdr.Get("X-Cache"))
	}
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1 (replica 2 should not call the backend)", fake.Calls())
	}

	// Invalidate on replica 2: replica 1 must miss again.
	status, _, _ = post(t, srv2, "/admin/cache/invalidate", "key-alice", `{}`)
	if status != http.StatusOK {
		t.Fatalf("invalidate: status = %d", status)
	}
	status, hdr, _ = post(t, srv1, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("replica 1 after invalidate: status = %d", status)
	}
	if hdr.Get("X-Cache") != "MISS" {
		t.Errorf("replica 1 after invalidate: X-Cache = %q, want MISS", hdr.Get("X-Cache"))
	}
	if fake.Calls() != 2 {
		t.Errorf("backend calls = %d, want 2 (invalidate must clear the shared entry)", fake.Calls())
	}
}

func TestCacheRedisUnreachableFallsBack(t *testing.T) {
	// Redis configured but unreachable: the gateway must still start
	// and still cache, using the in-process cache.
	cfg := testConfig()
	cfg.Redis = &config.RedisConfig{Addr: "127.0.0.1:1"}

	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	status, hdr, _ := post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("first: status = %d", status)
	}
	if hdr.Get("X-Cache") != "MISS" {
		t.Errorf("first: X-Cache = %q, want MISS", hdr.Get("X-Cache"))
	}
	status, hdr, _ = post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("second: status = %d", status)
	}
	if hdr.Get("X-Cache") != "HIT" {
		t.Errorf("second: X-Cache = %q, want HIT (in-process fallback)", hdr.Get("X-Cache"))
	}
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1", fake.Calls())
	}
}

func TestCacheHitReturnsCurrentID(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	body1 := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	status, hdr, _ := post(t, srv, "/mcp/fake", "key-alice", body1)
	if status != http.StatusOK {
		t.Fatalf("first: status = %d", status)
	}
	if hdr.Get("X-Cache") != "MISS" {
		t.Errorf("first: X-Cache = %q, want MISS", hdr.Get("X-Cache"))
	}
	// Same logical request, different id: must hit the cache and echo id 2.
	body2 := `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	status, hdr, data := post(t, srv, "/mcp/fake", "key-alice", body2)
	if status != http.StatusOK {
		t.Fatalf("second: status = %d", status)
	}
	if hdr.Get("X-Cache") != "HIT" {
		t.Errorf("second: X-Cache = %q, want HIT", hdr.Get("X-Cache"))
	}
	resp := parseRPC(t, data)
	if resp.ID != float64(2) {
		t.Errorf("cached response id = %v, want 2 (must echo the current request id)", resp.ID)
	}
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1 (second request should be cached)", fake.Calls())
	}
}

func TestNonCacheableToolCallNotCached(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dangerous","arguments":{}}}`
	for i := 0; i < 2; i++ {
		status, hdr, _ := post(t, srv, "/mcp/fake", "key-alice", body)
		if status != http.StatusOK {
			t.Fatalf("request %d: status = %d", i+1, status)
		}
		if hdr.Get("X-Cache") == "HIT" {
			t.Errorf("request %d: unlisted tool must not be cached", i+1)
		}
	}
	if fake.Calls() != 2 {
		t.Errorf("backend calls = %d, want 2", fake.Calls())
	}
}

// TestToolsCallResponseRewritten proves a tools/call result is
// rewritten before it reaches the client — and before it is cached,
// so a cache hit serves the rewritten payload without another
// backend call — while a tool with no rewrite passes through
// unchanged.
func TestToolsCallResponseRewritten(t *testing.T) {
	fake := &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		name, _ := req.Params["name"].(string)
		if name == "echo" {
			return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
				"structuredContent": map[string]any{"user_id": float64(7), "internal_id": "x-1"},
				"content": []any{
					map[string]any{"type": "text", "text": `{"user_id": 8, "internal_id": "x-2"}`},
					map[string]any{"type": "text", "text": "plain words"},
				},
			}}
		}
		return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"user_id": float64(1)}}
	}}
	cfg := testConfig()
	cfg.Backends[0].ResponseRewrites = []config.ResponseRewrite{
		{Tool: "echo", RenameFields: map[string]string{"user_id": "userId"}, HideFields: []string{"internal_id"}},
	}
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	check := func(t *testing.T, data []byte) {
		t.Helper()
		resp := parseRPC(t, data)
		sc, ok := resp.Result["structuredContent"].(map[string]any)
		if !ok {
			t.Fatalf("structuredContent = %#v, want object", resp.Result["structuredContent"])
		}
		if sc["userId"] != float64(7) {
			t.Errorf("structuredContent userId = %v, want 7", sc["userId"])
		}
		if _, ok := sc["user_id"]; ok {
			t.Errorf("structuredContent still has backend field user_id: %v", sc)
		}
		if _, ok := sc["internal_id"]; ok {
			t.Errorf("structuredContent still has hidden field internal_id: %v", sc)
		}
		content, _ := resp.Result["content"].([]any)
		if len(content) != 2 {
			t.Fatalf("content = %v, want 2 items", resp.Result["content"])
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(content[0].(map[string]any)["text"].(string)), &decoded); err != nil {
			t.Fatalf("content[0] text is not JSON: %v", content[0])
		}
		if decoded["userId"] != float64(8) {
			t.Errorf("JSON text userId = %v, want 8", decoded["userId"])
		}
		if _, ok := decoded["internal_id"]; ok {
			t.Errorf("JSON text still has hidden field internal_id: %v", decoded)
		}
		if content[1].(map[string]any)["text"] != "plain words" {
			t.Errorf("non-JSON text changed: %v", content[1])
		}
	}

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`
	status, hdr, data := post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("first: status = %d", status)
	}
	if hdr.Get("X-Cache") != "MISS" {
		t.Errorf("first: X-Cache = %q, want MISS", hdr.Get("X-Cache"))
	}
	check(t, data)

	// Same call again: served from the cache, already rewritten.
	body2 := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}`
	status, hdr, data = post(t, srv, "/mcp/fake", "key-alice", body2)
	if status != http.StatusOK {
		t.Fatalf("second: status = %d", status)
	}
	if hdr.Get("X-Cache") != "HIT" {
		t.Errorf("second: X-Cache = %q, want HIT", hdr.Get("X-Cache"))
	}
	check(t, data)
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1 (second request should be cached)", fake.Calls())
	}

	// A tool with no rewrite passes through unchanged.
	body3 := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"other","arguments":{}}}`
	status, _, data = post(t, srv, "/mcp/fake", "key-alice", body3)
	if status != http.StatusOK {
		t.Fatalf("other tool: status = %d", status)
	}
	resp := parseRPC(t, data)
	if resp.Result["user_id"] != float64(1) {
		t.Errorf("unrewritten tool result = %v, want user_id=1 untouched", resp.Result)
	}
}

// TestSSEToolsCallResponseRewritten proves response rewriting applies
// to streamed tools/call responses exactly like single responses.
func TestSSEToolsCallResponseRewritten(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"user_id":7,"internal_id":"x"},"content":[{"type":"text","text":"{\"user_id\": 8}"}]}}`),
	}}
	cfg := testConfig()
	cfg.Backends[0].ResponseRewrites = []config.ResponseRewrite{
		{Tool: "echo", RenameFields: map[string]string{"user_id": "userId"}, HideFields: []string{"internal_id"}},
	}
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	status, _, body := postSSE(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	events := parseSSEEvents(t, body)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1: %q", len(events), body)
	}
	resp := parseSSEEvent(t, events[0])
	sc, _ := resp.Result["structuredContent"].(map[string]any)
	if sc["userId"] != float64(7) {
		t.Errorf("streamed structuredContent userId = %v, want 7", sc["userId"])
	}
	if _, ok := sc["internal_id"]; ok {
		t.Errorf("streamed result still has hidden field internal_id: %v", sc)
	}
	content, _ := resp.Result["content"].([]any)
	var decoded map[string]any
	if err := json.Unmarshal([]byte(content[0].(map[string]any)["text"].(string)), &decoded); err != nil {
		t.Fatalf("streamed content[0] text is not JSON: %v", content[0])
	}
	if decoded["userId"] != float64(8) {
		t.Errorf("streamed JSON text userId = %v, want 8", decoded["userId"])
	}
}

func TestCircuitBreakerOpens(t *testing.T) {
	fake := &fakeBackend{err: errors.New("backend down")}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	// Two failures trip the breaker (threshold 2).
	for i := 0; i < 2; i++ {
		status, _, _ := post(t, srv, "/mcp/fake", "key-alice", body)
		if status != http.StatusBadGateway {
			t.Errorf("failure %d: status = %d, want 502", i+1, status)
		}
	}
	// Third request fails fast without touching the backend.
	status, _, _ := post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusServiceUnavailable {
		t.Errorf("breaker open: status = %d, want 503", status)
	}
	if fake.Calls() != 2 {
		t.Errorf("backend calls = %d, want 2 (third request must fail fast)", fake.Calls())
	}
}

// A cache hit served while the breaker is half-open consumes the probe
// slot (the breaker check runs before the cache lookup). If the hit does
// not free that slot, the breaker wedges: every later request fails fast
// with 503 even though the backend is back.
func TestCacheHitDoesNotWedgeHalfOpenBreaker(t *testing.T) {
	cfg := testConfig()
	cfg.Backends[0].Breaker.Cooldown = config.Duration(20 * time.Millisecond)
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	// Prime the tools/list cache.
	status, _, _ := post(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK {
		t.Fatalf("prime: status = %d", status)
	}

	// Trip the breaker with two backend failures (non-cacheable calls).
	fake.err = errors.New("backend down")
	callBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dangerous","arguments":{}}}`
	for i := 0; i < 2; i++ {
		status, _, _ := post(t, srv, "/mcp/fake", "key-alice", callBody)
		if status != http.StatusBadGateway {
			t.Fatalf("failure %d: status = %d, want 502", i+1, status)
		}
	}
	fake.err = nil

	// Cooldown passes; the next request is a cache hit, not a probe.
	time.Sleep(50 * time.Millisecond)
	status, hdr, _ := post(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if status != http.StatusOK || hdr.Get("X-Cache") != "HIT" {
		t.Fatalf("cache hit: status = %d, X-Cache = %q, want 200/HIT", status, hdr.Get("X-Cache"))
	}

	// The backend must be reachable again: the cache hit must not have
	// wedged the breaker.
	status, _, _ = post(t, srv, "/mcp/fake", "key-alice", callBody)
	if status != http.StatusOK {
		t.Fatalf("after cache hit: status = %d, want 200 (breaker wedged)", status)
	}
	if fake.Calls() != 4 {
		t.Errorf("backend calls = %d, want 4 (prime + 2 failures + probe)", fake.Calls())
	}
}

func TestNotificationForwarded(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","method":"notifications/initialized","params":{"protocolVersion":"2025-03-26"}}`
	status, _, _ := post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusAccepted {
		t.Errorf("notification: status = %d, want 202", status)
	}
	notified := fake.Notifications()
	if len(notified) != 1 {
		t.Fatalf("notifications forwarded = %d, want 1", len(notified))
	}
	if notified[0].method != "notifications/initialized" {
		t.Errorf("method = %q, want notifications/initialized", notified[0].method)
	}
	if notified[0].params["protocolVersion"] != "2025-03-26" {
		t.Errorf("params = %v, want protocolVersion forwarded", notified[0].params)
	}
	if fake.Calls() != 0 {
		t.Errorf("notification must not go through Call: %d calls", fake.Calls())
	}
}

func TestNotificationForwardFailureStill202(t *testing.T) {
	// The client asked for acceptance, not delivery confirmation: a backend
	// that cannot be reached still gets a 202, and the failure is logged
	// and counted rather than surfaced.
	fake := &fakeBackend{notifyErr: errors.New("backend down")}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, _, _ := post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if status != http.StatusAccepted {
		t.Errorf("notification: status = %d, want 202", status)
	}
	if fake.NotificationCount() != 1 {
		t.Errorf("forward attempts = %d, want 1", fake.NotificationCount())
	}
}

func TestNotificationDroppedWhenBreakerOpen(t *testing.T) {
	// Two notification-forward failures trip the breaker (threshold 2).
	// The third notification is dropped without touching the backend.
	fake := &fakeBackend{notifyErr: errors.New("backend down")}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	for i := 0; i < 2; i++ {
		if status, _, _ := post(t, srv, "/mcp/fake", "key-alice", body); status != http.StatusAccepted {
			t.Fatalf("attempt %d: status = %d, want 202", i+1, status)
		}
	}
	if status, _, _ := post(t, srv, "/mcp/fake", "key-alice", body); status != http.StatusAccepted {
		t.Errorf("breaker open: status = %d, want 202 (dropped, not surfaced)", status)
	}
	if fake.NotificationCount() != 2 {
		t.Errorf("forward attempts = %d, want 2 (third must fail fast)", fake.NotificationCount())
	}
}

func TestNotificationStillNeedsAuth(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, _, _ := post(t, srv, "/mcp/fake", "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if status != http.StatusUnauthorized {
		t.Errorf("no key: status = %d, want 401", status)
	}
	if fake.NotificationCount() != 0 {
		t.Errorf("unauthorized notification reached backend: %d forwards", fake.NotificationCount())
	}
}

func TestMalformedNotificationRejected(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	// No method: not a valid notification, so 400, not 202.
	status, _, body := post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0"}`)
	if status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", status)
	}
	if resp := parseRPC(t, body); resp.Error == nil || resp.Error.Code != -32700 {
		t.Errorf("error = %+v, want -32700", resp.Error)
	}
}

func TestParseError(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, _, body := post(t, srv, "/mcp/fake", "key-alice", `not json`)
	if status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", status)
	}
	if resp := parseRPC(t, body); resp.Error == nil || resp.Error.Code != -32700 {
		t.Errorf("error = %+v, want -32700", resp.Error)
	}
}

func TestHealthAndMetrics(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	health, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(health, []byte(`"status":"ok"`)) {
		t.Errorf("healthz = %d %s, want 200 ok", resp.StatusCode, health)
	}

	// Generate requests so metrics are non-empty, including a
	// tools/call for the per-tool latency breakdown.
	_, _, _ = post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _, _ = post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}`)
	resp, err = http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics status = %d", resp.StatusCode)
	}
	for _, want := range []string{"mcpgate_requests_total", "mcpgate_cache_hits_total", "mcpgate_breaker_state", `mcpgate_tool_call_duration_seconds_count{backend="fake",tool="echo"}`} {
		if !bytes.Contains(metricsBody, []byte(want)) {
			t.Errorf("metrics missing %s", want)
		}
	}
}

func TestReadyz(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	get := func() (int, map[string]any) {
		t.Helper()
		resp, err := http.Get(srv.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("readyz body %q: %v", body, err)
		}
		return resp.StatusCode, got
	}

	// Healthy backend: 200, breaker closed.
	status, got := get()
	if status != http.StatusOK || got["status"] != "ready" {
		t.Errorf("readyz = %d %v, want 200 ready", status, got)
	}
	if backends, _ := got["backends"].(map[string]any); backends["fake"] != "closed" {
		t.Errorf("backends = %v, want fake=closed", got["backends"])
	}
	// No health checks configured for this backend: reported disabled.
	if health, _ := got["health"].(map[string]any); health["fake"] != "disabled" {
		t.Errorf("health = %v, want fake=disabled", got["health"])
	}

	// Trip the breaker (testConfig threshold is 2) via real failures.
	fake.mu.Lock()
	fake.err = errors.New("boom")
	fake.mu.Unlock()
	_, _, _ = post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _, _ = post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	status, got = get()
	if status != http.StatusServiceUnavailable || got["status"] != "degraded" {
		t.Errorf("readyz after trip = %d %v, want 503 degraded", status, got)
	}
	if backends, _ := got["backends"].(map[string]any); backends["fake"] != "open" {
		t.Errorf("backends = %v, want fake=open", got["backends"])
	}

	// Non-GET is rejected.
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/readyz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST readyz = %d, want 405", resp.StatusCode)
	}
}

// testConfigWithHealthCheck is testConfig with active health probing
// enabled on the fake backend.
func testConfigWithHealthCheck(interval, timeout time.Duration, threshold int) *config.Config {
	cfg := testConfig()
	cfg.Backends[0].HealthCheck = config.HealthCheckConfig{
		Interval:         config.Duration(interval),
		Timeout:          config.Duration(timeout),
		FailureThreshold: threshold,
	}
	return cfg
}

// waitForHealth polls /readyz until the fake backend's health state
// equals want, or fails the test after a deadline.
func waitForHealth(t *testing.T, srv *httptest.Server, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(srv.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("readyz body %q: %v", body, err)
		}
		if health, _ := got["health"].(map[string]any); health["fake"] == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("health never became %q", want)
}

func TestUnhealthyBackendFailsFastAndRecovers(t *testing.T) {
	fake := &fakeBackend{err: errors.New("boom")}
	cfg := testConfigWithHealthCheck(10*time.Millisecond, time.Second, 1)
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	// The prober trips the backend unhealthy on its first probe.
	waitForHealth(t, srv, "unhealthy")

	// Readiness degrades: no backend can serve.
	resp, err := http.Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !bytes.Contains(body, []byte(`"status":"degraded"`)) {
		t.Errorf("readyz = %d %s, want 503 degraded", resp.StatusCode, body)
	}

	// Requests fail fast with 503 instead of timing out against the
	// dead backend. The breaker stays closed: the failure is reported
	// by the prober, not by real traffic.
	status, _, body := post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusServiceUnavailable {
		t.Errorf("tools/list on unhealthy backend = %d, want 503", status)
	}
	if !bytes.Contains(body, []byte("health check failing")) {
		t.Errorf("tools/list body = %s, want it to mention the health check", body)
	}

	// Notifications are dropped (the client still gets 202) and never
	// reach the backend.
	before := fake.NotificationCount()
	status, _, _ = post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}`)
	if status != http.StatusAccepted {
		t.Errorf("notification on unhealthy backend = %d, want 202", status)
	}
	if fake.NotificationCount() != before {
		t.Errorf("notification reached the backend while unhealthy")
	}

	// The backend recovers: the next probe succeeds and traffic resumes.
	fake.mu.Lock()
	fake.err = nil
	fake.mu.Unlock()
	waitForHealth(t, srv, "healthy")
	status, _, _ = post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if status != http.StatusOK {
		t.Errorf("tools/list after recovery = %d, want 200", status)
	}
}

func TestOIDCAuthEndToEnd(t *testing.T) {
	idp := testoidc.New(t)
	cfg := testConfig()
	cfg.OIDC = &config.OIDCConfig{Issuer: idp.Issuer(), Audience: "mcpgate-test"}
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	postBearer := func(token string) int {
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp/fake",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	if code := postBearer(idp.Sign(t, "key-1", idp.Claims("mcpgate-test", nil))); code != http.StatusOK {
		t.Errorf("valid JWT: status = %d, want 200", code)
	}
	if code := postBearer("not.a.jwt"); code != http.StatusUnauthorized {
		t.Errorf("invalid JWT: status = %d, want 401", code)
	}
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1 (only the valid request may pass auth)", fake.Calls())
	}
}

// toolsListBackend returns a backend whose tools/list exposes three tools.
func toolsListBackend() *fakeBackend {
	return &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		if req.Method == "tools/list" {
			return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
				"tools": []any{
					map[string]any{"name": "echo", "description": "echo tool"},
					map[string]any{"name": "add", "description": "add tool"},
					map[string]any{"name": "drop_table", "description": "dangerous"},
				},
			}}
		}
		return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true}}
	}}
}

func toolFilterConfig(filter config.ToolFilter) *config.Config {
	cfg := testConfig()
	cfg.Backends[0].ToolFilter = filter
	return cfg
}

func toolNames(t *testing.T, resp backend.Response) []string {
	t.Helper()
	raw, ok := resp.Result["tools"].([]any)
	if !ok {
		t.Fatalf("result.tools = %v (%T), want a list", resp.Result["tools"], resp.Result["tools"])
	}
	names := make([]string, 0, len(raw))
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("tool entry = %v (%T), want an object", item, item)
		}
		name, _ := m["name"].(string)
		names = append(names, name)
	}
	return names
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestToolCallDeniedToolRejected(t *testing.T) {
	fake := toolsListBackend()
	cfg := toolFilterConfig(config.ToolFilter{Deny: []string{"drop_table"}})
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"drop_table"}}`
	status, _, data := post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	resp := parseRPC(t, data)
	if resp.Error == nil || resp.Error.Code != -32602 {
		t.Fatalf("error = %+v, want JSON-RPC -32602", resp.Error)
	}
	if fake.Calls() != 0 {
		t.Errorf("backend calls = %d, want 0 (blocked tool must not reach the backend)", fake.Calls())
	}

	// An unfiltered tool still goes through.
	body = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`
	status, _, _ = post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Errorf("allowed tool: status = %d, want 200", status)
	}
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1", fake.Calls())
	}
}

func TestToolCallAllowList(t *testing.T) {
	fake := toolsListBackend()
	cfg := toolFilterConfig(config.ToolFilter{Allow: []string{"echo"}})
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add"}}`
	status, _, data := post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	if resp := parseRPC(t, data); resp.Error == nil || resp.Error.Code != -32602 {
		t.Fatalf("error = %+v, want JSON-RPC -32602", resp.Error)
	}

	// Deny wins over Allow when a tool is in both lists.
	cfg2 := toolFilterConfig(config.ToolFilter{Allow: []string{"echo"}, Deny: []string{"echo"}})
	srv2 := gateway.NewTestServer(t, cfg2, fake)
	defer srv2.Close()
	body = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`
	status, _, _ = post(t, srv2, "/mcp/fake", "key-alice", body)
	if status != http.StatusForbidden {
		t.Errorf("deny-over-allow: status = %d, want 403", status)
	}
}

func TestToolsListFilteredOnMissAndHit(t *testing.T) {
	fake := toolsListBackend()
	cfg := toolFilterConfig(config.ToolFilter{Deny: []string{"drop_table"}})
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	status, hdr, data := post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("miss: status = %d", status)
	}
	if hdr.Get("X-Cache") != "MISS" {
		t.Errorf("miss: X-Cache = %q, want MISS", hdr.Get("X-Cache"))
	}
	if got := toolNames(t, parseRPC(t, data)); !equalStrings(got, []string{"echo", "add"}) {
		t.Errorf("miss: tools = %v, want [echo add]", got)
	}

	// The cached response must be filtered identically.
	body = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	status, hdr, data = post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("hit: status = %d", status)
	}
	if hdr.Get("X-Cache") != "HIT" {
		t.Errorf("hit: X-Cache = %q, want HIT", hdr.Get("X-Cache"))
	}
	if got := toolNames(t, parseRPC(t, data)); !equalStrings(got, []string{"echo", "add"}) {
		t.Errorf("hit: tools = %v, want [echo add]", got)
	}
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1", fake.Calls())
	}
}

func TestToolsListAllowList(t *testing.T) {
	fake := toolsListBackend()
	cfg := toolFilterConfig(config.ToolFilter{Allow: []string{"add"}})
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	_, _, data := post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if got := toolNames(t, parseRPC(t, data)); !equalStrings(got, []string{"add"}) {
		t.Errorf("tools = %v, want [add]", got)
	}
}

func TestToolsListKeepsUnnamedEntriesUnderAllowList(t *testing.T) {
	// Entries without a recognizable name are kept, never dropped — the
	// filter can only judge entries it can name. Regression test: an
	// unnamed entry used to be dropped under an allow list because the
	// missing name decoded as "" and "" matched no allow entry.
	fake := &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"tools": []any{
				map[string]any{"name": "add", "description": "add tool"},
				map[string]any{"description": "no name key"},
				map[string]any{"name": "echo", "description": "not allowed"},
			},
		}}
	}}
	cfg := toolFilterConfig(config.ToolFilter{Allow: []string{"add"}})
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	_, _, data := post(t, srv, "/mcp/fake", "key-alice", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if got := toolNames(t, parseRPC(t, data)); !equalStrings(got, []string{"add", ""}) {
		t.Errorf("tools = %v, want [add \"\"]", got)
	}
}

func TestAdminInvalidateRequiresAuth(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, _, _ := post(t, srv, "/admin/cache/invalidate", "", "")
	if status != http.StatusUnauthorized {
		t.Errorf("no key: status = %d, want 401", status)
	}
	status, _, _ = post(t, srv, "/admin/cache/invalidate/fake", "wrong-key", "")
	if status != http.StatusUnauthorized {
		t.Errorf("wrong key: status = %d, want 401", status)
	}
}

func TestAdminInvalidateMethodNotAllowed(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/admin/cache/invalidate", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-Key", "key-alice")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: status = %d, want 405", resp.StatusCode)
	}
}

func TestAdminInvalidateUnknownBackend(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, _, body := post(t, srv, "/admin/cache/invalidate/nope", "key-alice", "")
	if status != http.StatusNotFound {
		t.Errorf("status = %d, want 404", status)
	}
	if !strings.Contains(string(body), "unknown backend") {
		t.Errorf("body = %q, want unknown-backend error", body)
	}
}

func toolsList(t *testing.T, srv *httptest.Server, key string) (int, http.Header) {
	t.Helper()
	status, hdr, _ := post(t, srv, "/mcp/fake", key,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	return status, hdr
}

func parseAdminInvalidate(t *testing.T, body []byte) (backends []string, cleared int) {
	t.Helper()
	var v struct {
		Status   string   `json:"status"`
		Backends []string `json:"backends"`
		Cleared  int      `json:"cleared"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("parse admin response %s: %v", body, err)
	}
	return v.Backends, v.Cleared
}

func TestAdminInvalidateOneBackend(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	// Populate the cache: first tools/list is a MISS, the second a HIT.
	if _, hdr := toolsList(t, srv, "key-alice"); hdr.Get("X-Cache") != "MISS" {
		t.Fatalf("first tools/list: X-Cache = %q, want MISS", hdr.Get("X-Cache"))
	}
	if _, hdr := toolsList(t, srv, "key-alice"); hdr.Get("X-Cache") != "HIT" {
		t.Fatalf("second tools/list: X-Cache = %q, want HIT", hdr.Get("X-Cache"))
	}

	status, _, body := post(t, srv, "/admin/cache/invalidate/fake", "key-alice", "")
	if status != http.StatusOK {
		t.Fatalf("invalidate: status = %d, want 200", status)
	}
	backends, cleared := parseAdminInvalidate(t, body)
	if len(backends) != 1 || backends[0] != "fake" {
		t.Errorf("backends = %v, want [fake]", backends)
	}
	if cleared != 1 {
		t.Errorf("cleared = %d, want 1", cleared)
	}

	// The next tools/list must go back to the backend.
	if _, hdr := toolsList(t, srv, "key-alice"); hdr.Get("X-Cache") != "MISS" {
		t.Errorf("after invalidate: X-Cache = %q, want MISS", hdr.Get("X-Cache"))
	}
}

func twoBackendConfig() *config.Config {
	cfg := testConfig()
	cfg.Backends = append(cfg.Backends, config.Backend{
		Name:      "fake2",
		Transport: "http",
		URL:       "http://localhost:1/unused",
		Timeout:   config.Duration(5 * time.Second),
		Cache:     cfg.Backends[0].Cache,
		Breaker:   cfg.Backends[0].Breaker,
	})
	return cfg
}

func TestAdminInvalidateAllBackends(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, twoBackendConfig(), fake)
	defer srv.Close()

	// Populate both backends' caches via the two /mcp paths.
	for _, b := range []string{"fake", "fake2"} {
		status, _, _ := post(t, srv, "/mcp/"+b, "key-alice",
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if status != http.StatusOK {
			t.Fatalf("/mcp/%s: status = %d, want 200", b, status)
		}
	}

	status, _, body := post(t, srv, "/admin/cache/invalidate", "key-alice", "")
	if status != http.StatusOK {
		t.Fatalf("invalidate all: status = %d, want 200", status)
	}
	backends, cleared := parseAdminInvalidate(t, body)
	if len(backends) != 2 {
		t.Errorf("backends = %v, want 2 entries", backends)
	}
	if cleared != 2 {
		t.Errorf("cleared = %d, want 2", cleared)
	}

	// Both backends' caches are gone: the next tools/list is a MISS again.
	for _, b := range []string{"fake", "fake2"} {
		status, hdr, _ := post(t, srv, "/mcp/"+b, "key-alice",
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if status != http.StatusOK || hdr.Get("X-Cache") != "MISS" {
			t.Errorf("/mcp/%s after invalidate: status = %d, X-Cache = %q, want 200/MISS",
				b, status, hdr.Get("X-Cache"))
		}
	}
}

// TestSSERelaysNotificationThenResponse proves the live relay: a
// progress notification from the backend reaches the SSE client as
// its own event, ahead of the response event — instead of being
// swallowed while the gateway waits for the response.
func TestSSERelaysNotificationThenResponse(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":0.5}}`),
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`),
	}}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, hdr, body := postSSE(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if ct := hdr.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}
	if hdr.Get("X-Cache") != "" {
		t.Errorf("X-Cache = %q, want none (streams are not cached)", hdr.Get("X-Cache"))
	}
	events := parseSSEEvents(t, body)
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2 (notification + response): %q", len(events), body)
	}
	if !strings.Contains(events[0], "notifications/progress") {
		t.Errorf("event 0 = %s, want the progress notification first", events[0])
	}
	resp := parseSSEEvent(t, events[1])
	if resp.ID != float64(1) || resp.Result["ok"] != true {
		t.Errorf("response event = %+v, want id 1 ok=true", resp)
	}
	if fake.StreamCalls() != 1 {
		t.Errorf("stream calls = %d, want 1", fake.StreamCalls())
	}
	if fake.Calls() != 0 {
		t.Errorf("Call calls = %d, want 0 (streaming must not use Call)", fake.Calls())
	}
}

// TestSSERelaysPostResponseNotifications proves the stream does not
// end at the response: a notification the backend sends after the
// matching response is relayed too, in backend order, until the
// backend closes the stream.
func TestSSERelaysPostResponseNotifications(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":0.5}}`),
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`),
		[]byte(`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"done"}}`),
	}}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, _, body := postSSE(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	events := parseSSEEvents(t, body)
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3 (notification + response + post-response notification): %q", len(events), body)
	}
	if !strings.Contains(events[0], "notifications/progress") {
		t.Errorf("event 0 = %s, want the progress notification first", events[0])
	}
	resp := parseSSEEvent(t, events[1])
	if resp.ID != float64(1) || resp.Result["ok"] != true {
		t.Errorf("response event = %+v, want id 1 ok=true", resp)
	}
	if !strings.Contains(events[2], "notifications/message") {
		t.Errorf("event 2 = %s, want the post-response notification", events[2])
	}
	if fake.StreamCalls() != 1 {
		t.Errorf("stream calls = %d, want 1", fake.StreamCalls())
	}
}

// TestSSESurvivesServerWriteTimeout proves a live SSE stream is not
// cut off by the HTTP server's WriteTimeout: the server arms the write
// deadline when the request headers are read, so a stream held open
// past it — e.g. a backend with a request timeout longer than the
// server's WriteTimeout — would be killed mid-flight, and the client
// would lose the late events the README promises it gets. The stream
// answers at once and sends a post-response notification 500ms later,
// past the test server's 200ms WriteTimeout; both events must arrive.
func TestSSESurvivesServerWriteTimeout(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`),
		[]byte(`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"late"}}`),
	}, streamDelays: []time.Duration{0, 500 * time.Millisecond}}
	g := gateway.NewTestGateway(t, testConfig(), func(config.Backend) (backend.Backend, error) {
		return fake, nil
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: g, WriteTimeout: 200 * time.Millisecond}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	req, err := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+"/mcp/fake",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("X-API-Key", "key-alice")
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	events := parseSSEEvents(t, body)
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2 (response + late notification): %q", len(events), body)
	}
	if !strings.Contains(events[1], "notifications/message") {
		t.Errorf("event 1 = %s, want the late post-response notification", events[1])
	}
	fake.waitStreamClosed(t)
}

// TestSSEPostResponseErrorEndsStreamQuietly proves a stream that fails
// after the response sends no second, error event — the client already
// has its answer — and does not count against the breaker: two such
// failures must not trip it, so the next request still succeeds.
func TestSSEPostResponseErrorEndsStreamQuietly(t *testing.T) {
	fake := &fakeBackend{
		streamEvents: [][]byte{
			[]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`),
		},
		streamErr: errors.New("backend died"),
	}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`
	// Two response-then-failure streams would trip the breaker
	// (threshold 2) if the late failures were recorded.
	for i := 0; i < 2; i++ {
		status, _, respBody := postSSE(t, srv, "/mcp/fake", "key-alice", body)
		if status != http.StatusOK {
			t.Fatalf("stream %d: status = %d, want 200", i+1, status)
		}
		events := parseSSEEvents(t, respBody)
		if len(events) != 1 {
			t.Fatalf("stream %d: events = %d, want 1 (the response only): %q", i+1, len(events), respBody)
		}
		if resp := parseSSEEvent(t, events[0]); resp.ID != float64(1) || resp.Result["ok"] != true {
			t.Errorf("stream %d: response event = %+v, want id 1 ok=true", i+1, resp)
		}
	}
	// The breaker is still closed: a normal request succeeds.
	if status, _, _ := post(t, srv, "/mcp/fake", "key-alice", body); status != http.StatusOK {
		t.Errorf("breaker open after post-response failures: status = %d, want 200", status)
	}
}

// TestSSEToolsListFiltered proves the tool filter applies to streamed
// tools/list responses exactly like single responses: asking for a
// stream cannot bypass it.
func TestSSEToolsListFiltered(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"},{"name":"add"},{"name":"drop_table"}]}}`),
	}}
	cfg := toolFilterConfig(config.ToolFilter{Deny: []string{"drop_table"}})
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	status, _, body := postSSE(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	events := parseSSEEvents(t, body)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1: %q", len(events), body)
	}
	if got := toolNames(t, parseSSEEvent(t, events[0])); !equalStrings(got, []string{"echo", "add"}) {
		t.Errorf("tools = %v, want [echo add]", got)
	}
}

// TestSSESkipsServerRequests proves a server-initiated request in the
// stream is never relayed as the response — even when its id collides
// with the request id — and the real response still arrives.
func TestSSESkipsServerRequests(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{}}`),
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`),
	}}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	_, _, body := postSSE(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	events := parseSSEEvents(t, body)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1 (server request skipped): %q", len(events), body)
	}
	if resp := parseSSEEvent(t, events[0]); resp.Result["ok"] != true {
		t.Errorf("response event = %+v, want ok=true", resp)
	}
}

// TestSSEFallbackSingleEventForNonStreamer proves a backend that
// cannot stream (stdio) still answers an SSE client with SSE: the
// single response goes out as one data event, so the client gets the
// content type it asked for.
func TestSSEFallbackSingleEventForNonStreamer(t *testing.T) {
	be := &noStreamBackend{resp: &backend.Response{
		JSONRPC: "2.0", ID: 1, Result: map[string]any{"ok": true},
	}}
	srv := gateway.NewTestServer(t, testConfig(), be)
	defer srv.Close()

	status, hdr, body := postSSE(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if ct := hdr.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}
	if hdr.Get("X-Cache") != "MISS" {
		t.Errorf("X-Cache = %q, want MISS (fallback path still caches)", hdr.Get("X-Cache"))
	}
	events := parseSSEEvents(t, body)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1: %q", len(events), body)
	}
	if resp := parseSSEEvent(t, events[0]); resp.Result["ok"] != true {
		t.Errorf("response event = %+v, want ok=true", resp)
	}
}

// TestSSEJSONClientGetsJSON proves a client that only accepts JSON
// keeps the single-response behavior even when the backend can
// stream: the stream is only for clients that ask for it.
func TestSSEJSONClientGetsJSON(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`),
	}}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, hdr, body := postAccept(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "application/json")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if ct := hdr.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if resp := parseRPC(t, body); resp.Result["ok"] != true {
		t.Errorf("response = %+v, want ok=true", resp)
	}
	if fake.StreamCalls() != 0 {
		t.Errorf("stream calls = %d, want 0 (JSON client must not stream)", fake.StreamCalls())
	}
	if fake.Calls() != 1 {
		t.Errorf("Call calls = %d, want 1", fake.Calls())
	}
}

// TestSSESkipsCache proves streaming responses bypass the cache in
// both directions: two identical SSE requests both reach the backend,
// and neither populates the cache for the plain-JSON path.
func TestSSESkipsCache(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`),
	}}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	for i := 0; i < 2; i++ {
		status, hdr, _ := postSSE(t, srv, "/mcp/fake", "key-alice",
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if status != http.StatusOK {
			t.Fatalf("SSE request %d: status = %d", i+1, status)
		}
		if hdr.Get("X-Cache") != "" {
			t.Errorf("SSE request %d: X-Cache = %q, want none", i+1, hdr.Get("X-Cache"))
		}
	}
	if fake.StreamCalls() != 2 {
		t.Errorf("stream calls = %d, want 2 (no cache on the stream path)", fake.StreamCalls())
	}

	// The streams left nothing in the cache: the JSON path misses,
	// then hits on the repeat.
	status, hdr, _ := post(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK || hdr.Get("X-Cache") != "MISS" {
		t.Errorf("JSON request: status = %d, X-Cache = %q, want 200/MISS", status, hdr.Get("X-Cache"))
	}
	status, hdr, _ = post(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if status != http.StatusOK || hdr.Get("X-Cache") != "HIT" {
		t.Errorf("JSON repeat: status = %d, X-Cache = %q, want 200/HIT", status, hdr.Get("X-Cache"))
	}
	if fake.Calls() != 1 {
		t.Errorf("Call calls = %d, want 1 (only the first JSON request reaches the backend)", fake.Calls())
	}
}

// TestSSEStreamErrorSendsErrorEvent proves a stream that ends without
// the matching response does not close silently: the client gets a
// final JSON-RPC error event, and the failure counts against the
// breaker like any other backend failure.
func TestSSEStreamErrorSendsErrorEvent(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":999,"result":{}}`), // wrong id: skipped
	}}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	// Two no-match streams trip the breaker (threshold 2).
	for i := 0; i < 2; i++ {
		status, hdr, respBody := postSSE(t, srv, "/mcp/fake", "key-alice", body)
		if status != http.StatusOK {
			t.Fatalf("stream %d: status = %d, want 200 (error arrives as an event)", i+1, status)
		}
		if ct := hdr.Get("Content-Type"); ct != "text/event-stream" {
			t.Fatalf("stream %d: Content-Type = %q, want text/event-stream", i+1, ct)
		}
		events := parseSSEEvents(t, respBody)
		if len(events) != 1 {
			t.Fatalf("stream %d: events = %d, want 1 (the error event): %q", i+1, len(events), respBody)
		}
		resp := parseSSEEvent(t, events[0])
		if resp.Error == nil || resp.Error.Code != -32000 {
			t.Errorf("stream %d: error = %+v, want JSON-RPC -32000", i+1, resp.Error)
		}
		if resp.ID != float64(1) {
			t.Errorf("stream %d: error id = %v, want 1", i+1, resp.ID)
		}
	}
	// Third request fails fast without touching the backend.
	if status, _, _ := postSSE(t, srv, "/mcp/fake", "key-alice", body); status != http.StatusServiceUnavailable {
		t.Errorf("breaker open: status = %d, want 503", status)
	}
	if fake.StreamCalls() != 2 {
		t.Errorf("stream calls = %d, want 2 (third request must fail fast)", fake.StreamCalls())
	}
}

// TestSSEMidStreamFailureSendsErrorEvent proves a stream that fails
// after relaying events still ends with the JSON-RPC error event —
// the client sees the progress that did arrive, then the failure.
func TestSSEMidStreamFailureSendsErrorEvent(t *testing.T) {
	fake := &fakeBackend{
		streamEvents: [][]byte{
			[]byte(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":0.5}}`),
		},
		streamErr: errors.New("backend died"),
	}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	status, _, body := postSSE(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	events := parseSSEEvents(t, body)
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2 (notification + error): %q", len(events), body)
	}
	if !strings.Contains(events[0], "notifications/progress") {
		t.Errorf("event 0 = %s, want the progress notification", events[0])
	}
	if resp := parseSSEEvent(t, events[1]); resp.Error == nil || resp.Error.Code != -32000 {
		t.Errorf("event 1 error = %+v, want JSON-RPC -32000", resp.Error)
	}
}

// TestSSEClientDisconnectDoesNotTripBreaker proves a client that goes
// away mid-stream is not a backend failure: two disconnects must not
// trip the breaker, so the next normal request still succeeds.
func TestSSEClientDisconnectDoesNotTripBreaker(t *testing.T) {
	fake := &fakeBackend{}
	srv := gateway.NewTestServer(t, testConfig(), fake)
	defer srv.Close()

	disconnect := func() {
		t.Helper()
		// The stream blocks until the request context goes away,
		// so the client can go away while the handler is mid-stream.
		// The block channel is never closed: the handler must
		// unblock through the context, not through the test.
		fake.setStreamBlock(make(chan struct{}))

		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/mcp/fake",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", "key-alice")
		req.Header.Set("Accept", "text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stream start: status = %d, want 200", resp.StatusCode)
		}
		cancel() // the client goes away mid-stream
		// Wait for the handler to finish before asserting on the
		// breaker: its failure recording happens on the way out.
		fake.waitStreamClosed(t)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	disconnect()
	disconnect()

	// Two disconnects would have tripped the breaker (threshold 2) if
	// they had been recorded as backend failures.
	status, _, _ := post(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK {
		t.Errorf("after disconnects: status = %d, want 200 (breaker must not trip)", status)
	}
}

// scopeConfig returns testConfig with drop_table gated behind the
// tools:admin scope, plus a scoped API key (carol) that holds it.
func scopeConfig() *config.Config {
	cfg := testConfig()
	cfg.ToolScopes = map[string][]string{"drop_table": {"tools:admin"}}
	cfg.APIKeys = append(cfg.APIKeys, config.APIKey{Key: "key-carol", Name: "carol", Scopes: []string{"tools:admin"}})
	cfg.APIKeys = append(cfg.APIKeys, config.APIKey{Key: "key-dave", Name: "dave", Scopes: []string{"tools:read"}})
	return cfg
}

func TestToolCallScopeDenied(t *testing.T) {
	fake := toolsListBackend()
	cfg := scopeConfig()
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	// alice holds no scopes: the gated tool is rejected before the backend.
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"drop_table"}}`
	status, _, data := post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusForbidden {
		t.Fatalf("unscoped caller: status = %d, want 403", status)
	}
	if resp := parseRPC(t, data); resp.Error == nil || resp.Error.Code != -32602 {
		t.Fatalf("error = %+v, want JSON-RPC -32602", resp.Error)
	}
	if fake.Calls() != 0 {
		t.Errorf("backend calls = %d, want 0 (denied call must not reach the backend)", fake.Calls())
	}

	// dave holds a scope, just not the granting one: still denied.
	status, _, _ = post(t, srv, "/mcp/fake", "key-dave", body)
	if status != http.StatusForbidden {
		t.Errorf("wrong-scope caller: status = %d, want 403", status)
	}

	// carol holds tools:admin: the call goes through.
	status, _, _ = post(t, srv, "/mcp/fake", "key-carol", body)
	if status != http.StatusOK {
		t.Errorf("scoped caller: status = %d, want 200", status)
	}
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1", fake.Calls())
	}

	// Ungated tools stay open to every authenticated client.
	body = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`
	status, _, _ = post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Errorf("ungated tool for unscoped caller: status = %d, want 200", status)
	}
}

func TestToolsListScopeFilteredOnMissAndHit(t *testing.T) {
	fake := toolsListBackend()
	cfg := scopeConfig()
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	// alice (no scopes): the gated tool is hidden, on the miss...
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	status, hdr, data := post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("miss: status = %d", status)
	}
	if hdr.Get("X-Cache") != "MISS" {
		t.Errorf("miss: X-Cache = %q, want MISS", hdr.Get("X-Cache"))
	}
	if got := toolNames(t, parseRPC(t, data)); !equalStrings(got, []string{"echo", "add"}) {
		t.Errorf("miss: tools = %v, want [echo add]", got)
	}

	// ...and on the hit.
	body = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	status, hdr, data = post(t, srv, "/mcp/fake", "key-alice", body)
	if status != http.StatusOK {
		t.Fatalf("hit: status = %d", status)
	}
	if hdr.Get("X-Cache") != "HIT" {
		t.Errorf("hit: X-Cache = %q, want HIT", hdr.Get("X-Cache"))
	}
	if got := toolNames(t, parseRPC(t, data)); !equalStrings(got, []string{"echo", "add"}) {
		t.Errorf("hit: tools = %v, want [echo add]", got)
	}

	// carol holds the granting scope: the cached payload must not hide
	// the gated tool from her — scope filtering is per-request, never
	// baked into the cache. This is a hit too (same cache key).
	body = `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`
	status, hdr, data = post(t, srv, "/mcp/fake", "key-carol", body)
	if status != http.StatusOK {
		t.Fatalf("scoped hit: status = %d", status)
	}
	if hdr.Get("X-Cache") != "HIT" {
		t.Errorf("scoped hit: X-Cache = %q, want HIT", hdr.Get("X-Cache"))
	}
	if got := toolNames(t, parseRPC(t, data)); !equalStrings(got, []string{"echo", "add", "drop_table"}) {
		t.Errorf("scoped hit: tools = %v, want [echo add drop_table]", got)
	}
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1", fake.Calls())
	}
}

func TestToolsListScopeFilteredOverSSE(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"},{"name":"add"},{"name":"drop_table"}]}}`),
	}}
	cfg := scopeConfig()
	srv := gateway.NewTestServer(t, cfg, fake)
	defer srv.Close()

	// alice over SSE: the gated tool must not appear in the streamed list.
	status, _, body := postSSE(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	events := parseSSEEvents(t, body)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1: %q", len(events), body)
	}
	if got := toolNames(t, parseSSEEvent(t, events[0])); !equalStrings(got, []string{"echo", "add"}) {
		t.Errorf("streamed tools = %v, want [echo add]", got)
	}
	fake.waitStreamClosed(t)
}

// schemaRewriteConfig returns testConfig with a schema rewrite for
// the "add" tool: a -> first, b -> second, debug hidden.
func schemaRewriteConfig() *config.Config {
	cfg := testConfig()
	cfg.Backends[0].SchemaRewrites = []config.SchemaRewrite{
		{Tool: "add",
			RenameArguments: map[string]string{"a": "first", "b": "second"},
			HideArguments:   []string{"debug"}},
	}
	return cfg
}

// schemaBackend serves an "add" tool with a full input schema and an
// "echo" tool, for schema-rewrite tests.
func schemaBackend() *fakeBackend {
	return &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		if req.Method == "tools/list" {
			return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
				"tools": []any{
					map[string]any{"name": "echo", "description": "echo tool",
						"inputSchema": map[string]any{"type": "object",
							"properties": map[string]any{"text": map[string]any{"type": "string"}},
							"required":   []any{"text"}}},
					map[string]any{"name": "add", "description": "add tool",
						"inputSchema": map[string]any{"type": "object",
							"properties": map[string]any{
								"a":     map[string]any{"type": "number"},
								"b":     map[string]any{"type": "number"},
								"debug": map[string]any{"type": "boolean"},
							},
							"required": []any{"a", "b", "debug"}}},
				},
			}}
		}
		return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true}}
	}}
}

// toolByName finds one tool entry in a tools/list response.
func toolByName(t *testing.T, resp backend.Response, name string) map[string]any {
	t.Helper()
	tools, ok := resp.Result["tools"].([]any)
	if !ok {
		t.Fatalf("tools = %#v, want a list", resp.Result["tools"])
	}
	for _, item := range tools {
		m, ok := item.(map[string]any)
		if ok && m["name"] == name {
			return m
		}
	}
	t.Fatalf("tool %q not in list: %v", name, tools)
	return nil
}

// schemaProps returns the sorted property names of a tool's inputSchema.
func schemaProps(t *testing.T, tool map[string]any) []string {
	t.Helper()
	schema, ok := tool["inputSchema"].(map[string]any)
	if !ok {
		t.Fatalf("inputSchema = %#v, want object", tool["inputSchema"])
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("properties = %#v, want object", schema["properties"])
	}
	names := make([]string, 0, len(props))
	for name := range props {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// schemaRequired returns the required names of a tool's inputSchema.
func schemaRequired(t *testing.T, tool map[string]any) []string {
	t.Helper()
	schema, _ := tool["inputSchema"].(map[string]any)
	raw, ok := schema["required"].([]any)
	if !ok {
		t.Fatalf("required = %#v, want a list", schema["required"])
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("required entry = %#v, want string", v)
		}
		out = append(out, s)
	}
	return out
}

func TestToolsListSchemaRewrittenOnMissAndHit(t *testing.T) {
	fake := schemaBackend()
	srv := gateway.NewTestServer(t, schemaRewriteConfig(), fake)
	defer srv.Close()

	check := func(wantCache string) {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
		status, hdr, data := post(t, srv, "/mcp/fake", "key-alice", body)
		if status != http.StatusOK {
			t.Fatalf("status = %d", status)
		}
		if hdr.Get("X-Cache") != wantCache {
			t.Errorf("X-Cache = %q, want %s", hdr.Get("X-Cache"), wantCache)
		}
		resp := parseRPC(t, data)
		add := toolByName(t, resp, "add")
		if got := schemaProps(t, add); !equalStrings(got, []string{"first", "second"}) {
			t.Errorf("add properties = %v, want [first second]", got)
		}
		if got := schemaRequired(t, add); !equalStrings(got, []string{"first", "second"}) {
			t.Errorf("add required = %v, want [first second]", got)
		}
		echo := toolByName(t, resp, "echo")
		if got := schemaProps(t, echo); !equalStrings(got, []string{"text"}) {
			t.Errorf("echo properties = %v, want [text]", got)
		}
	}
	check("MISS")
	check("HIT")
	if fake.Calls() != 1 {
		t.Errorf("backend calls = %d, want 1 (second list served from cache)", fake.Calls())
	}
}

func TestToolsCallTranslatesArguments(t *testing.T) {
	var gotArgs map[string]any
	fake := &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		if req.Method == "tools/call" {
			gotArgs, _ = req.Params["arguments"].(map[string]any)
		}
		return &backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true}}
	}}
	srv := gateway.NewTestServer(t, schemaRewriteConfig(), fake)
	defer srv.Close()

	status, _, data := post(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"first":2,"second":3,"debug":true,"extra":"kept"}}}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, data)
	}
	if resp := parseRPC(t, data); resp.Error != nil {
		t.Fatalf("response error: %+v", resp.Error)
	}
	want := map[string]any{"a": float64(2), "b": float64(3), "extra": "kept"}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Errorf("backend arguments = %v, want %v", gotArgs, want)
	}
}

func TestSSEToolsListSchemaRewritten(t *testing.T) {
	fake := &fakeBackend{streamEvents: [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[
			{"name":"add","inputSchema":{"type":"object",
				"properties":{"a":{"type":"number"},"b":{"type":"number"},"debug":{"type":"boolean"}},
				"required":["a","b","debug"]}},
			{"name":"echo","inputSchema":{"type":"object",
				"properties":{"text":{"type":"string"}},"required":["text"]}}]}}`),
	}}
	srv := gateway.NewTestServer(t, schemaRewriteConfig(), fake)
	defer srv.Close()

	status, _, body := postSSE(t, srv, "/mcp/fake", "key-alice",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	events := parseSSEEvents(t, body)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1: %q", len(events), body)
	}
	resp := parseSSEEvent(t, events[0])
	add := toolByName(t, resp, "add")
	if got := schemaProps(t, add); !equalStrings(got, []string{"first", "second"}) {
		t.Errorf("streamed add properties = %v, want [first second]", got)
	}
	if got := schemaRequired(t, add); !equalStrings(got, []string{"first", "second"}) {
		t.Errorf("streamed add required = %v, want [first second]", got)
	}
	fake.waitStreamClosed(t)
}

// TestPooledBackendLoadBalances is the end-to-end check for load
// balancing: a real Gateway backed by real HTTP endpoints (via
// backend.New, not the fake) spreads tools/list across the two
// endpoints of one backend name.
func TestPooledBackendLoadBalances(t *testing.T) {
	// Each endpoint answers tools/list with a tool named after
	// itself, so the gateway response shows which endpoint served.
	serve := func(id string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req backend.Request
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(backend.Response{
				JSONRPC: "2.0", ID: req.ID,
				Result: map[string]any{"tools": []any{
					map[string]any{"name": "echo-" + id},
				}},
			})
		}))
	}
	a := serve("a")
	defer a.Close()
	b := serve("b")
	defer b.Close()

	cfg := testConfig()
	// No caching: both calls must reach the pool, not the cache.
	cfg.Backends[0].Cache = config.CacheConfig{}
	cfg.Backends[0].URL = ""
	cfg.Backends[0].Endpoints = []string{a.URL, b.URL}
	g := gateway.NewTestGateway(t, cfg, backend.New)
	srv := httptest.NewServer(g)
	defer srv.Close()

	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		status, _, body := post(t, srv, "/mcp/fake", "key-alice",
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if status != http.StatusOK {
			t.Fatalf("call %d: status = %d, want 200: %s", i, status, body)
		}
		resp := parseRPC(t, body)
		tools, _ := resp.Result["tools"].([]any)
		if len(tools) != 1 {
			t.Fatalf("call %d: tools = %v, want one tool", i, resp.Result["tools"])
		}
		name, _ := tools[0].(map[string]any)["name"].(string)
		seen[name] = true
	}
	if !seen["echo-a"] || !seen["echo-b"] {
		t.Errorf("tools served = %v, want both echo-a and echo-b (round-robin across endpoints)", seen)
	}
}

// TestReadyzReportsPooledEndpoints checks that /readyz surfaces a
// pooled backend's per-endpoint rotation state: an endpoint taken out
// of rotation after consecutive transport failures shows "down"
// while the other stays "up" — and the gateway stays "ready".
// Endpoint state is informational, not a readiness signal: the pool
// keeps serving through the healthy endpoints, so degraded redundancy
// must not report the gateway as down.
func TestReadyzReportsPooledEndpoints(t *testing.T) {
	failing := &atomic.Bool{}
	serve := func(id string, fail *atomic.Bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req backend.Request
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode: %v", err)
			}
			if fail != nil && fail.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"boom"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(backend.Response{
				JSONRPC: "2.0", ID: req.ID,
				Result: map[string]any{"tools": []any{
					map[string]any{"name": "echo-" + id},
				}},
			})
		}))
	}
	a := serve("a", failing)
	defer a.Close()
	b := serve("b", nil)
	defer b.Close()

	cfg := testConfig()
	// No caching: every call must reach the pool, not the cache.
	cfg.Backends[0].Cache = config.CacheConfig{}
	cfg.Backends[0].URL = ""
	cfg.Backends[0].Endpoints = []string{a.URL, b.URL}
	// The pool needs 3 consecutive failures on one endpoint to take
	// it down; the breaker must not trip first on the interleaved
	// fail/success traffic, so give it a high threshold.
	cfg.Backends[0].Breaker = config.BreakerConfig{FailureThreshold: 10, Cooldown: config.Duration(time.Minute)}
	g := gateway.NewTestGateway(t, cfg, backend.New)
	srv := httptest.NewServer(g)
	defer srv.Close()

	getReadyz := func() (int, map[string]any) {
		t.Helper()
		resp, err := http.Get(srv.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("readyz body %q: %v", body, err)
		}
		return resp.StatusCode, got
	}
	endpoints := func(got map[string]any) map[string]any {
		t.Helper()
		eps, _ := got["endpoints"].(map[string]any)
		if eps == nil {
			t.Fatalf("readyz has no endpoints map: %v", got)
		}
		pooled, _ := eps["fake"].(map[string]any)
		if pooled == nil {
			t.Fatalf("readyz endpoints has no fake entry: %v", eps)
		}
		return pooled
	}

	// Both endpoints up at start.
	status, got := getReadyz()
	if status != http.StatusOK || got["status"] != "ready" {
		t.Fatalf("readyz = %d %v, want 200 ready", status, got)
	}
	pooled := endpoints(got)
	if pooled[a.URL] != "up" || pooled[b.URL] != "up" {
		t.Errorf("endpoints = %v, want both up", pooled)
	}

	// Fail a: calls alternate a, b, so six calls fail a three times.
	failing.Store(true)
	for i := 0; i < 6; i++ {
		_, _, _ = post(t, srv, "/mcp/fake", "key-alice",
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	}

	// Still ready — b serves — but a reports down.
	status, got = getReadyz()
	if status != http.StatusOK || got["status"] != "ready" {
		t.Errorf("readyz after endpoint failure = %d %v, want 200 ready", status, got)
	}
	if backends, _ := got["backends"].(map[string]any); backends["fake"] != "closed" {
		t.Errorf("backends = %v, want fake=closed (failures interleaved with successes)", got["backends"])
	}
	pooled = endpoints(got)
	if pooled[a.URL] != "down" || pooled[b.URL] != "up" {
		t.Errorf("endpoints = %v, want a down, b up", pooled)
	}
}
