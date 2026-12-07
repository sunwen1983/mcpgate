package backend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sunwen1983/mcpgate/internal/config"
)

// poolTestServer is a fake MCP endpoint over Streamable HTTP. It
// answers every request with {"server": id} and counts calls; when
// failing is set it answers 500 instead, which the httpBackend treats
// as a transport failure. It records the Mcp-Session-Id of every
// request, and answers with respSession as its Mcp-Session-Id when
// set.
type poolTestServer struct {
	srv     *httptest.Server
	id      string
	calls   atomic.Int32
	failing atomic.Bool

	respSession atomic.Pointer[string]
	notifs      atomic.Int32
	mu          sync.Mutex
	sessions    []string
}

func newPoolTestServer(t *testing.T, id string) *poolTestServer {
	t.Helper()
	s := &poolTestServer{id: id}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		s.mu.Lock()
		s.sessions = append(s.sessions, r.Header.Get("Mcp-Session-Id"))
		s.mu.Unlock()
		var req Request
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		if req.ID == nil {
			s.notifs.Add(1)
		}
		if s.failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		if sid := s.respSession.Load(); sid != nil {
			w.Header().Set("Mcp-Session-Id", *sid)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{
			JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{"server": id},
		})
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *poolTestServer) URL() string    { return s.srv.URL }
func (s *poolTestServer) Calls() int     { return int(s.calls.Load()) }
func (s *poolTestServer) Notifs() int    { return int(s.notifs.Load()) }
func (s *poolTestServer) setFail(f bool) { s.failing.Store(f) }

// setRespSession makes the server answer with this Mcp-Session-Id.
func (s *poolTestServer) setRespSession(id string) { s.respSession.Store(&id) }

// Sessions returns the Mcp-Session-Id each request carried ("" when
// absent), in arrival order.
func (s *poolTestServer) Sessions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sessions...)
}

func poolConfig(urls ...string) config.Backend {
	return config.Backend{
		Name:      "pooled",
		Transport: "http",
		Endpoints: urls,
		Timeout:   config.Duration(5 * time.Second),
	}
}

// mustPool builds a pool for the given endpoint URLs, failing the test
// on error.
func mustPool(t *testing.T, threshold int, cooldown time.Duration, urls ...string) *poolBackend {
	t.Helper()
	return mustPoolCfg(t, poolConfig(urls...), threshold, cooldown)
}

// weightedPoolConfig builds a pool config with the given strategy and
// per-endpoint weights.
func weightedPoolConfig(strategy string, weights []int, urls ...string) config.Backend {
	cfg := poolConfig(urls...)
	cfg.Strategy = strategy
	cfg.Weights = weights
	return cfg
}

// mustPoolCfg builds a pool from an explicit backend config, failing
// the test on error.
func mustPoolCfg(t *testing.T, cfg config.Backend, threshold int, cooldown time.Duration) *poolBackend {
	t.Helper()
	p, err := newPoolBackend(cfg, cfg.Endpoints, threshold, cooldown)
	if err != nil {
		t.Fatalf("newPoolBackend: %v", err)
	}
	return p
}

// callServer issues one tools/list call and returns which endpoint
// answered it.
func callServer(t *testing.T, b Backend) (string, error) {
	t.Helper()
	resp, err := b.Call(context.Background(), &Request{JSONRPC: "2.0", ID: 1, Method: "tools/list"})
	if err != nil {
		return "", err
	}
	server, _ := resp.Result["server"].(string)
	return server, nil
}

func TestPoolRoundRobin(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	p := mustPool(t, 3, time.Minute, a.URL(), b.URL())
	defer p.Close()

	var got []string
	for i := 0; i < 6; i++ {
		server, err := callServer(t, p)
		if err != nil {
			t.Fatalf("Call %d: %v", i, err)
		}
		got = append(got, server)
	}
	want := []string{"a", "b", "a", "b", "a", "b"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d served by %q, want %q (sequence %v)", i, got[i], want[i], got)
		}
	}
	if a.Calls() != 3 || b.Calls() != 3 {
		t.Errorf("calls = a:%d b:%d, want a:3 b:3", a.Calls(), b.Calls())
	}
}

func TestPoolSkipsFailingEndpoint(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	b.setFail(true)
	// Cooldown is long so b stays down for the whole test once marked.
	p := mustPool(t, 3, time.Hour, a.URL(), b.URL())
	defer p.Close()

	// Round-robin alternates a, b, a, b, ... — b fails on its turns
	// and is marked down after its third failure (call 6).
	for i := 0; i < 6; i++ {
		_, _ = callServer(t, p) // errors from b's turns are expected
	}
	if b.Calls() != 3 {
		t.Fatalf("b calls = %d, want 3 (its three failures)", b.Calls())
	}
	// Ten more calls must all go to a: b is out of rotation.
	for i := 0; i < 10; i++ {
		server, err := callServer(t, p)
		if err != nil {
			t.Fatalf("Call after b down: %v", err)
		}
		if server != "a" {
			t.Errorf("call served by %q, want a (b is down)", server)
		}
	}
	if b.Calls() != 3 {
		t.Errorf("b calls = %d after being down, want 3", b.Calls())
	}
}

func TestPoolRecoversAfterCooldown(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	b.setFail(true)
	p := mustPool(t, 2, 50*time.Millisecond, a.URL(), b.URL())
	defer p.Close()

	// b fails twice (calls 2 and 4) and goes down.
	for i := 0; i < 4; i++ {
		_, _ = callServer(t, p)
	}
	if b.Calls() != 2 {
		t.Fatalf("b calls = %d, want 2", b.Calls())
	}
	// While b is down, traffic goes to a only.
	for i := 0; i < 2; i++ {
		if server, err := callServer(t, p); err != nil || server != "a" {
			t.Fatalf("call while b down: server=%q err=%v", server, err)
		}
	}
	// Heal b, wait out the cooldown, and it must rejoin rotation.
	b.setFail(false)
	time.Sleep(100 * time.Millisecond)
	seenB := false
	for i := 0; i < 4; i++ {
		server, err := callServer(t, p)
		if err != nil {
			t.Fatalf("Call after recovery: %v", err)
		}
		if server == "b" {
			seenB = true
		}
	}
	if !seenB {
		t.Error("b never served a call after its cooldown elapsed")
	}
	if p.endpoints[1].isDown() {
		t.Error("b still marked down after serving successfully")
	}
}

func TestPoolAllDownFallsBack(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	a.setFail(true)
	b.setFail(true)
	p := mustPool(t, 2, time.Hour, a.URL(), b.URL())
	defer p.Close()

	// Both endpoints fail: the call errors, but the pool does not
	// refuse with a "no endpoints" error — it still attempts one.
	for i := 0; i < 4; i++ {
		if _, err := callServer(t, p); err == nil {
			t.Fatalf("Call %d: want error, got success", i)
		}
	}
	// Heal a: the next calls must succeed again, through the
	// all-down fallback round-robin.
	a.setFail(false)
	succeeded := false
	for i := 0; i < 4; i++ {
		if server, err := callServer(t, p); err == nil && server == "a" {
			succeeded = true
		}
	}
	if !succeeded {
		t.Error("no call succeeded after a recovered (all-down fallback broken)")
	}
}

// TestPoolRPCErrorDoesNotMarkDown covers a server that answers every
// request with a JSON-RPC error: it is serving, so its failures must
// not count toward being taken out of rotation.
func TestPoolRPCErrorDoesNotMarkDown(t *testing.T) {
	a := newPoolTestServer(t, "a")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req Request
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{
			JSONRPC: "2.0", ID: req.ID,
			Error: &Error{Code: -32601, Message: "method not found"},
		})
	}))
	t.Cleanup(srv.Close)
	// The erroring server would be marked down after 2 transport
	// failures if RPC errors counted; with threshold 2 and many calls
	// it must keep receiving traffic.
	p := mustPool(t, 2, time.Hour, a.URL(), srv.URL)
	defer p.Close()

	rpcErrors := 0
	for i := 0; i < 10; i++ {
		resp, err := p.Call(context.Background(), &Request{JSONRPC: "2.0", ID: i, Method: "tools/call"})
		if err != nil {
			t.Fatalf("Call %d: transport error %v", i, err)
		}
		if resp.Error != nil {
			rpcErrors++
		}
	}
	if rpcErrors == 0 {
		t.Error("no JSON-RPC error responses seen; the erroring server got no traffic")
	}
	if p.endpoints[1].isDown() {
		t.Error("erroring server marked down: JSON-RPC errors must not count as transport failures")
	}
}

func TestPoolNotifyRoundRobin(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	p := mustPool(t, 3, time.Minute, a.URL(), b.URL())
	defer p.Close()

	for i := 0; i < 4; i++ {
		if err := p.Notify(context.Background(), "notifications/cancelled", nil); err != nil {
			t.Fatalf("Notify %d: %v", i, err)
		}
	}
	if a.Calls() != 2 || b.Calls() != 2 {
		t.Errorf("notify calls = a:%d b:%d, want a:2 b:2", a.Calls(), b.Calls())
	}
}

func TestPoolStream(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	p := mustPool(t, 3, time.Minute, a.URL(), b.URL())
	defer p.Close()

	// Streams alternate endpoints like calls do.
	for i, want := range []string{"a", "b"} {
		stream, err := p.Stream(context.Background(), &Request{JSONRPC: "2.0", ID: i, Method: "tools/list"})
		if err != nil {
			t.Fatalf("Stream %d: %v", i, err)
		}
		data, err := stream.Next()
		_ = stream.Close()
		if err != nil {
			t.Fatalf("Stream %d Next: %v", i, err)
		}
		var resp Response
		if err := json.Unmarshal(data, &resp); err != nil {
			t.Fatalf("Stream %d: parse event: %v", i, err)
		}
		if resp.Result["server"] != want {
			t.Errorf("Stream %d served by %v, want %s", i, resp.Result["server"], want)
		}
	}

	// A stream that fails to establish counts toward the endpoint
	// going down: fail b twice with threshold 2, then it is skipped.
	b.setFail(true)
	p2 := mustPool(t, 2, time.Hour, a.URL(), b.URL())
	defer p2.Close()
	for i := 0; i < 4; i++ {
		_, _ = p2.Stream(context.Background(), &Request{JSONRPC: "2.0", ID: i, Method: "tools/list"})
	}
	if b.Calls() != 3 { // 1 ok stream above + 2 failing ones
		t.Fatalf("b calls = %d, want 3 (1 ok + 2 failing)", b.Calls())
	}
	if !p2.endpoints[1].isDown() {
		t.Error("b not marked down after 2 failed Stream calls")
	}
}

func TestBackendNewWithEndpoints(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	be, err := New(poolConfig(a.URL(), b.URL()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer be.Close()
	if be.Name() != "pooled" {
		t.Errorf("Name = %q, want pooled", be.Name())
	}
	if _, ok := be.(Streamer); !ok {
		t.Error("pooled backend does not implement Streamer")
	}
	if _, err := callServer(t, be); err != nil {
		t.Fatalf("Call: %v", err)
	}
}

func TestNewPoolBackendNoEndpoints(t *testing.T) {
	if _, err := newPoolBackend(poolConfig(), nil, 3, time.Minute); err == nil {
		t.Error("newPoolBackend with no endpoints: want error, got nil")
	}
}

func TestNewPoolBackendInvalidStrategy(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	cfg := weightedPoolConfig("random", nil, a.URL(), b.URL())
	if _, err := newPoolBackend(cfg, cfg.Endpoints, 3, time.Minute); err == nil {
		t.Error("newPoolBackend with unknown strategy: want error, got nil")
	}
}

func TestNewPoolBackendInvalidWeights(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	cases := map[string]config.Backend{
		"weights length mismatch": weightedPoolConfig(config.StrategyWeightedRoundRobin, []int{2}, a.URL(), b.URL()),
		"zero weight":             weightedPoolConfig(config.StrategyWeightedRoundRobin, []int{0, 1}, a.URL(), b.URL()),
	}
	for name, cfg := range cases {
		if _, err := newPoolBackend(cfg, cfg.Endpoints, 3, time.Minute); err == nil {
			t.Errorf("newPoolBackend (%s): want error, got nil", name)
		}
	}
}

func TestPoolWeightedRoundRobin(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	p := mustPoolCfg(t, weightedPoolConfig(config.StrategyWeightedRoundRobin, []int{2, 1}, a.URL(), b.URL()), 3, time.Minute)
	defer p.Close()

	var got []string
	for i := 0; i < 6; i++ {
		server, err := callServer(t, p)
		if err != nil {
			t.Fatalf("Call %d: %v", i, err)
		}
		got = append(got, server)
	}
	// Smooth weighted round-robin spreads the 2:1 ratio evenly: a,
	// b, a, a, b, a — not a, a, b, a, a, b.
	want := []string{"a", "b", "a", "a", "b", "a"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d served by %q, want %q (sequence %v)", i, got[i], want[i], got)
		}
	}
	if a.Calls() != 4 || b.Calls() != 2 {
		t.Errorf("calls = a:%d b:%d, want a:4 b:2", a.Calls(), b.Calls())
	}
}

func TestPoolWeightedDefaultsToEqual(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	// Weighted strategy with no weights configured: every endpoint
	// weighs 1, so the split is even.
	p := mustPoolCfg(t, weightedPoolConfig(config.StrategyWeightedRoundRobin, nil, a.URL(), b.URL()), 3, time.Minute)
	defer p.Close()

	for i := 0; i < 4; i++ {
		if _, err := callServer(t, p); err != nil {
			t.Fatalf("Call %d: %v", i, err)
		}
	}
	if a.Calls() != 2 || b.Calls() != 2 {
		t.Errorf("calls = a:%d b:%d, want a:2 b:2", a.Calls(), b.Calls())
	}
}

func TestPoolWeightedSkipsDownEndpoint(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	b.setFail(true)
	p := mustPoolCfg(t, weightedPoolConfig(config.StrategyWeightedRoundRobin, []int{2, 1}, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	// Weighted picks serve b on its turns (calls 2, 5, 8 of the 2:1
	// cycle) until its third failure marks it down; the failing
	// calls are expected errors.
	for i := 0; i < 9; i++ {
		_, _ = callServer(t, p)
	}
	if b.Calls() != 3 {
		t.Fatalf("b calls = %d, want 3 (its three failures)", b.Calls())
	}
	for i := 0; i < 10; i++ {
		server, err := callServer(t, p)
		if err != nil {
			t.Fatalf("Call %d after b down: %v", i, err)
		}
		if server != "a" {
			t.Errorf("call served by %q, want a (b is down)", server)
		}
	}
}

// blockingTestServer holds every request open until release is
// closed, so a test can put a known number of requests in flight on
// one endpoint.
type blockingTestServer struct {
	srv     *httptest.Server
	id      string
	entered chan struct{} // closed when the first request arrives
	release chan struct{} // closed to answer all held requests
	once    sync.Once
}

func newBlockingTestServer(t *testing.T, id string) *blockingTestServer {
	t.Helper()
	s := &blockingTestServer{id: id, entered: make(chan struct{}), release: make(chan struct{})}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req Request
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		s.once.Do(func() { close(s.entered) })
		<-s.release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{
			JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{"server": id},
		})
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *blockingTestServer) URL() string { return s.srv.URL }

func TestPoolLeastConnections(t *testing.T) {
	a := newBlockingTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	p := mustPoolCfg(t, weightedPoolConfig(config.StrategyLeastConnections, nil, a.URL(), b.URL()), 3, time.Minute)
	defer p.Close()

	// One call blocks inside a; while it is in flight the next call
	// must go to b (0 in flight), not queue behind a.
	first := make(chan string, 1)
	go func() {
		server, err := callServer(t, p)
		if err != nil {
			first <- ""
			return
		}
		first <- server
	}()
	select {
	case <-a.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first call never reached a")
	}
	second, err := callServer(t, p)
	if err != nil {
		t.Fatalf("second Call: %v", err)
	}
	if second != "b" {
		t.Errorf("second call served by %q, want b (a has 1 in flight)", second)
	}
	close(a.release)
	if got := <-first; got != "a" {
		t.Errorf("first call served by %q, want a", got)
	}
}

func TestPoolLeastConnectionsTieBreak(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	p := mustPoolCfg(t, weightedPoolConfig(config.StrategyLeastConnections, nil, a.URL(), b.URL()), 3, time.Minute)
	defer p.Close()

	// With nothing in flight anywhere, ties break in round-robin
	// order: the pool spreads evenly instead of pinning to a.
	var got []string
	for i := 0; i < 4; i++ {
		server, err := callServer(t, p)
		if err != nil {
			t.Fatalf("Call %d: %v", i, err)
		}
		got = append(got, server)
	}
	want := []string{"a", "b", "a", "b"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d served by %q, want %q (sequence %v)", i, got[i], want[i], got)
		}
	}
}

// sseHoldingServer answers with one SSE event, then holds the stream
// open until release is closed.
type sseHoldingServer struct {
	srv     *httptest.Server
	id      string
	release chan struct{}
}

func newSSEHoldingServer(t *testing.T, id string) *sseHoldingServer {
	t.Helper()
	s := &sseHoldingServer{id: id, release: make(chan struct{})}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"server\":%q}}\n\n", id)
		w.(http.Flusher).Flush()
		<-s.release
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *sseHoldingServer) URL() string { return s.srv.URL }

func TestPoolLeastConnectionsCountsStreams(t *testing.T) {
	a := newSSEHoldingServer(t, "a")
	b := newPoolTestServer(t, "b")
	p := mustPoolCfg(t, weightedPoolConfig(config.StrategyLeastConnections, nil, a.URL(), b.URL()), 3, time.Minute)
	defer p.Close()

	stream, err := p.Stream(context.Background(), &Request{JSONRPC: "2.0", ID: 1, Method: "tools/list"})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	defer func() {
		_ = stream.Close()
		close(a.release)
	}()
	// Drain the one event so the stream is established end to end.
	if _, err := stream.Next(); err != nil {
		t.Fatalf("Stream Next: %v", err)
	}
	// a's stream is still open (1 in flight): the next call must go
	// to b, not queue behind a.
	server, err := callServer(t, p)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if server != "b" {
		t.Errorf("call served by %q, want b (a has an open stream)", server)
	}
}

// TestPoolEndpointsStatus reports each endpoint's rotation state: up
// until consecutive transport failures take it out of rotation, down
// while it is out, and up again once it serves successfully.
func TestPoolEndpointsStatus(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	p := mustPool(t, 3, 50*time.Millisecond, a.URL(), b.URL())
	defer p.Close()

	downByURL := func() map[string]bool {
		out := map[string]bool{}
		for _, s := range p.EndpointsStatus() {
			out[s.URL] = s.Down
		}
		return out
	}

	if got := downByURL(); got[a.URL()] || got[b.URL()] {
		t.Fatalf("initial status = %v, want both up", got)
	}

	// Fail a three times (round-robin calls alternate a, b, a, b, ...).
	a.setFail(true)
	for i := 0; i < 6; i++ {
		_, _ = callServer(t, p)
	}
	if got := downByURL(); !got[a.URL()] || got[b.URL()] {
		t.Errorf("status after failures = %v, want a down, b up", got)
	}

	// Heal a, wait out the cooldown, and it must rejoin rotation and
	// report up again.
	a.setFail(false)
	time.Sleep(100 * time.Millisecond)
	seenA := false
	for i := 0; i < 6; i++ {
		if server, err := callServer(t, p); err == nil && server == "a" {
			seenA = true
		}
	}
	if !seenA {
		t.Error("a never served a call after its cooldown elapsed")
	}
	if got := downByURL(); got[a.URL()] || got[b.URL()] {
		t.Errorf("status after recovery = %v, want both up", got)
	}
}

// gatherMetric reads a Counter or Gauge value by Prometheus name and
// label set from the default gatherer (0 when not yet emitted).
func gatherMetric(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	fams, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, fam := range fams {
		if fam.GetName() != name {
			continue
		}
		for _, m := range fam.GetMetric() {
			match := true
			for k, want := range labels {
				found := false
				for _, lp := range m.GetLabel() {
					if lp.GetName() == k && lp.GetValue() == want {
						found = true
						break
					}
				}
				if !found {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			if c := m.GetCounter(); c != nil {
				return c.GetValue()
			}
			if g := m.GetGauge(); g != nil {
				return g.GetValue()
			}
		}
	}
	return 0
}

func stickyPinCount(t *testing.T, backend, result string) float64 {
	t.Helper()
	return gatherMetric(t, "mcpgate_sticky_pin_total", map[string]string{"backend": backend, "result": result})
}

func stickyPinsGauge(t *testing.T, backend string) float64 {
	t.Helper()
	return gatherMetric(t, "mcpgate_sticky_pins", map[string]string{"backend": backend})
}

// stickyPoolConfig builds a pool config with sticky_sessions enabled,
// a unique backend name (so Prometheus assertions are isolated per
// test), and the given TTL (0 = default 30m).
func stickyPoolConfig(name string, ttl time.Duration, urls ...string) config.Backend {
	cfg := poolConfig(urls...)
	cfg.Name = name
	cfg.StickySessions = true
	cfg.StickySessionTTL = config.Duration(ttl)
	return cfg
}

// callServerWithSession issues one tools/list call carrying sessionID
// in ctx (or no session when empty) and returns which endpoint answered.
func callServerWithSession(t *testing.T, b Backend, sessionID string) (string, error) {
	t.Helper()
	ctx := context.Background()
	if sessionID != "" {
		ctx = ContextWithSessionID(ctx, sessionID)
	}
	resp, err := b.Call(ctx, &Request{JSONRPC: "2.0", ID: 1, Method: "tools/list"})
	if err != nil {
		return "", err
	}
	server, _ := resp.Result["server"].(string)
	return server, nil
}

func TestPoolStickySameSessionPinsOneEndpoint(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	const name = "sticky-same-session"
	p := mustPoolCfg(t, stickyPoolConfig(name, time.Minute, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	for i := 0; i < 20; i++ {
		got, err := callServerWithSession(t, p, "s1")
		if err != nil {
			t.Fatalf("Call %d: %v", i, err)
		}
		if got != "a" {
			t.Fatalf("Call %d served by %q, want a", i, got)
		}
	}
	if a.Calls() != 20 || b.Calls() != 0 {
		t.Errorf("calls = a:%d b:%d, want a:20 b:0", a.Calls(), b.Calls())
	}
	seen := a.Sessions()
	if len(seen) != 20 {
		t.Fatalf("a recorded %d sessions, want 20", len(seen))
	}
	for i, sid := range seen {
		if sid != "s1" {
			t.Errorf("a request %d Mcp-Session-Id = %q, want s1", i, sid)
		}
	}
	if got := stickyPinCount(t, name, "miss"); got != 1 {
		t.Errorf("miss metric = %v, want 1", got)
	}
	if got := stickyPinCount(t, name, "hit"); got != 19 {
		t.Errorf("hit metric = %v, want 19", got)
	}
	if got := stickyPinCount(t, name, "reroute"); got != 0 {
		t.Errorf("reroute metric = %v, want 0", got)
	}
	if got := stickyPinsGauge(t, name); got != 1 {
		t.Errorf("pins gauge = %v, want 1", got)
	}
}

func TestPoolStickySpreadsDifferentSessions(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	const name = "sticky-spread"
	p := mustPoolCfg(t, stickyPoolConfig(name, time.Minute, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	sessions := []string{"s1", "s2", "s3", "s4"}
	wantFirst := []string{"a", "b", "a", "b"}
	for i, sid := range sessions {
		got, err := callServerWithSession(t, p, sid)
		if err != nil {
			t.Fatalf("first Call(%s): %v", sid, err)
		}
		if got != wantFirst[i] {
			t.Errorf("first Call(%s) served by %q, want %q", sid, got, wantFirst[i])
		}
	}
	// Repeat every session: each stays on its pinned endpoint.
	for i, sid := range sessions {
		got, err := callServerWithSession(t, p, sid)
		if err != nil {
			t.Fatalf("second Call(%s): %v", sid, err)
		}
		if got != wantFirst[i] {
			t.Errorf("second Call(%s) served by %q, want %q", sid, got, wantFirst[i])
		}
	}
	if a.Calls() != 4 || b.Calls() != 4 {
		t.Errorf("calls = a:%d b:%d, want a:4 b:4", a.Calls(), b.Calls())
	}
	if got := stickyPinsGauge(t, name); got != 4 {
		t.Errorf("pins gauge = %v, want 4", got)
	}
}

func TestPoolStickyWeightedFirstSight(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	cfg := weightedPoolConfig(config.StrategyWeightedRoundRobin, []int{2, 1}, a.URL(), b.URL())
	cfg.Name = "sticky-weighted"
	cfg.StickySessions = true
	p := mustPoolCfg(t, cfg, 3, time.Hour)
	defer p.Close()

	// Twelve distinct sessions follow the smooth 2:1 weighted ratio:
	// 8 on a, 4 on b. Calling each a second time keeps its pin.
	first := make([]string, 12)
	for i := 0; i < 12; i++ {
		sid := fmt.Sprintf("sess-%d", i)
		got, err := callServerWithSession(t, p, sid)
		if err != nil {
			t.Fatalf("first Call(%s): %v", sid, err)
		}
		first[i] = got
	}
	if a.Calls() != 8 || b.Calls() != 4 {
		t.Errorf("first-sight calls = a:%d b:%d, want a:8 b:4", a.Calls(), b.Calls())
	}
	for i := 0; i < 12; i++ {
		sid := fmt.Sprintf("sess-%d", i)
		got, err := callServerWithSession(t, p, sid)
		if err != nil {
			t.Fatalf("second Call(%s): %v", sid, err)
		}
		if got != first[i] {
			t.Errorf("second Call(%s) served by %q, want %q", sid, got, first[i])
		}
	}
	if a.Calls() != 16 || b.Calls() != 8 {
		t.Errorf("total calls = a:%d b:%d, want a:16 b:8", a.Calls(), b.Calls())
	}
}

func TestPoolStickyTTLExpiry(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	const name = "sticky-ttl-expiry"
	p := mustPoolCfg(t, stickyPoolConfig(name, 50*time.Millisecond, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	s1, err := callServerWithSession(t, p, "s1")
	if err != nil {
		t.Fatalf("Call 1: %v", err)
	}
	s2, err := callServerWithSession(t, p, "s1")
	if err != nil {
		t.Fatalf("Call 2: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	s3, err := callServerWithSession(t, p, "s1")
	if err != nil {
		t.Fatalf("Call 3: %v", err)
	}
	got := []string{s1, s2, s3}
	want := []string{"a", "a", "b"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d served by %q, want %q (sequence %v)", i, got[i], want[i], got)
		}
	}
	// Call 1 missed (pinned to a), Call 2 hit, Call 3 lazily expired
	// the old pin and missed again (re-pinned to b).
	if got := stickyPinCount(t, name, "miss"); got != 2 {
		t.Errorf("miss metric = %v, want 2", got)
	}
	if got := stickyPinCount(t, name, "hit"); got != 1 {
		t.Errorf("hit metric = %v, want 1", got)
	}
	if got := stickyPinsGauge(t, name); got != 1 {
		t.Errorf("pins gauge = %v, want 1", got)
	}
}

func TestPoolStickySlidingTTL(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	const name = "sticky-sliding-ttl"
	p := mustPoolCfg(t, stickyPoolConfig(name, 200*time.Millisecond, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	if got, err := callServerWithSession(t, p, "s1"); err != nil || got != "a" {
		t.Fatalf("Call 1: server=%q err=%v, want a", got, err)
	}
	time.Sleep(120 * time.Millisecond)
	if got, err := callServerWithSession(t, p, "s1"); err != nil || got != "a" {
		t.Fatalf("Call 2 (refreshes pin): server=%q err=%v, want a", got, err)
	}
	// Total elapsed since Call 1 is now ~240ms (> 200ms), but only
	// 120ms since Call 2 refreshed the sliding TTL, so the pin is
	// still live.
	time.Sleep(120 * time.Millisecond)
	if got, err := callServerWithSession(t, p, "s1"); err != nil || got != "a" {
		t.Fatalf("Call 3 (still within refreshed TTL): server=%q err=%v, want a", got, err)
	}
}

func TestPoolStickyReroutesWhenPinnedEndpointDown(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	const name = "sticky-reroute"
	p := mustPoolCfg(t, stickyPoolConfig(name, time.Minute, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	// Pin s1 to a.
	if got, err := callServerWithSession(t, p, "s1"); err != nil || got != "a" {
		t.Fatalf("initial Call: server=%q err=%v, want a", got, err)
	}
	// Fail a 3 times: single/double failures must not evict the pin,
	// and failed calls are never retried on b.
	a.setFail(true)
	for i := 0; i < 3; i++ {
		if _, err := callServerWithSession(t, p, "s1"); err == nil {
			t.Fatalf("failing Call %d: want error, got nil", i)
		}
	}
	if a.Calls() != 4 || b.Calls() != 0 {
		t.Fatalf("calls after 3 failures = a:%d b:%d, want a:4 b:0", a.Calls(), b.Calls())
	}
	// a is now down: the next call with s1 reroutes to b and re-pins.
	for i := 0; i < 4; i++ {
		got, err := callServerWithSession(t, p, "s1")
		if err != nil {
			t.Fatalf("Call %d after reroute: %v", i, err)
		}
		if got != "b" {
			t.Errorf("Call %d after reroute served by %q, want b", i, got)
		}
	}
	if got := stickyPinCount(t, name, "reroute"); got != 1 {
		t.Errorf("reroute metric = %v, want 1", got)
	}
	// Initial miss (1) + 3 hits during a's failures + 3 hits on b after reroute = 6 hits.
	if got := stickyPinCount(t, name, "hit"); got != 6 {
		t.Errorf("hit metric = %v, want 6", got)
	}
	if got := stickyPinsGauge(t, name); got != 1 {
		t.Errorf("pins gauge = %v, want 1", got)
	}
}

func TestPoolStickyOffDoesNotPin(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	p := mustPool(t, 3, time.Hour, a.URL(), b.URL())
	defer p.Close()

	var got []string
	for i := 0; i < 6; i++ {
		server, err := callServerWithSession(t, p, "s1")
		if err != nil {
			t.Fatalf("Call %d: %v", i, err)
		}
		got = append(got, server)
	}
	want := []string{"a", "b", "a", "b", "a", "b"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d served by %q, want %q (sequence %v)", i, got[i], want[i], got)
		}
	}
	for _, s := range append(a.Sessions(), b.Sessions()...) {
		if s != "" {
			t.Errorf("sticky off forwarded session %q, want empty", s)
		}
	}
}

func TestPoolStickyConcurrentFirstSight(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	const name = "sticky-concurrent"
	p := mustPoolCfg(t, stickyPoolConfig(name, time.Minute, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	const n = 50
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := callServerWithSession(t, p, "same-session"); err != nil {
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Call: %v", err)
	}
	if !((a.Calls() == n && b.Calls() == 0) || (a.Calls() == 0 && b.Calls() == n)) {
		t.Errorf("calls = a:%d b:%d, want all %d on one endpoint", a.Calls(), b.Calls(), n)
	}
	if got := stickyPinCount(t, name, "miss"); got != 1 {
		t.Errorf("miss metric = %v, want 1", got)
	}
	if got := stickyPinCount(t, name, "hit"); got != n-1 {
		t.Errorf("hit metric = %v, want %d", got, n-1)
	}
}

func TestPoolStickyResponseDrivenPin(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	a.setRespSession("xyz")
	const name = "sticky-response-pin"
	p := mustPoolCfg(t, stickyPoolConfig(name, time.Minute, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	// Initialize arrives with no session ID: round-robin picks a, and
	// a returns Mcp-Session-Id: xyz, which pins xyz -> a.
	got, err := callServerWithSession(t, p, "")
	if err != nil {
		t.Fatalf("initialize Call: %v", err)
	}
	if got != "a" {
		t.Fatalf("initialize served by %q, want a", got)
	}
	// Requests without a session ID are not counted in StickyPinTotal.
	if m := stickyPinCount(t, name, "miss"); m != 0 {
		t.Errorf("miss metric after sessionless call = %v, want 0", m)
	}
	if pins := stickyPinsGauge(t, name); pins != 1 {
		t.Errorf("pins gauge after initialize = %v, want 1", pins)
	}

	// Next call carries xyz: even though round-robin's turn is b, the
	// response-driven pin routes it to a.
	for i := 0; i < 3; i++ {
		got, err := callServerWithSession(t, p, "xyz")
		if err != nil {
			t.Fatalf("Call %d with xyz: %v", i, err)
		}
		if got != "a" {
			t.Errorf("Call %d with xyz served by %q, want a", i, got)
		}
	}
	if got := stickyPinCount(t, name, "hit"); got != 3 {
		t.Errorf("hit metric = %v, want 3", got)
	}

	// Session rotation: a returns a new session ID, which also pins to a.
	a.setRespSession("xyz-rotated")
	if got, err := callServerWithSession(t, p, "xyz"); err != nil || got != "a" {
		t.Fatalf("rotation Call: server=%q err=%v, want a", got, err)
	}
	if got, err := callServerWithSession(t, p, "xyz-rotated"); err != nil || got != "a" {
		t.Fatalf("Call with rotated session: server=%q err=%v, want a", got, err)
	}
	if b.Calls() != 0 {
		t.Errorf("b calls = %d, want 0", b.Calls())
	}
}

func TestPoolStickySweeperDeletesExpiredPins(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	const name = "sticky-sweeper"
	p := mustPoolCfg(t, stickyPoolConfig(name, 50*time.Millisecond, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	if _, err := callServerWithSession(t, p, "s1"); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if got := stickyPinsGauge(t, name); got != 1 {
		t.Fatalf("pins gauge = %v, want 1", got)
	}
	// The sweeper runs every max(TTL/2, 1s) = 1s; wait for it to drop
	// the expired pin without any further lookup.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if stickyPinsGauge(t, name) == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Errorf("pins gauge = %v after sweeper interval, want 0", stickyPinsGauge(t, name))
}

func TestPoolStickyStreamPinAndRelay(t *testing.T) {
	type sessionStream interface{ SessionID() string }
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	a.setRespSession("stream-xyz")
	const name = "sticky-stream"
	p := mustPoolCfg(t, stickyPoolConfig(name, time.Minute, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	// Stream with no session picks a; a's Mcp-Session-Id is relayed
	// through countingStream and response-pins stream-xyz -> a.
	stream, err := p.Stream(context.Background(), &Request{JSONRPC: "2.0", ID: 1, Method: "initialize"})
	if err != nil {
		t.Fatalf("Stream 1: %v", err)
	}
	ss, ok := stream.(sessionStream)
	if !ok {
		_ = stream.Close()
		t.Fatal("pool stream does not expose SessionID() when endpoint returned Mcp-Session-Id")
	}
	if got := ss.SessionID(); got != "stream-xyz" {
		t.Errorf("pool stream SessionID() = %q, want stream-xyz", got)
	}
	if _, err := stream.Next(); err != nil {
		t.Fatalf("Stream 1 Next: %v", err)
	}
	_ = stream.Close()

	// Subsequent Call and Stream carrying stream-xyz both hit a.
	if got, err := callServerWithSession(t, p, "stream-xyz"); err != nil || got != "a" {
		t.Fatalf("Call with stream-xyz: server=%q err=%v, want a", got, err)
	}
	stream2, err := p.Stream(ContextWithSessionID(context.Background(), "stream-xyz"), &Request{JSONRPC: "2.0", ID: 2, Method: "tools/list"})
	if err != nil {
		t.Fatalf("Stream 2: %v", err)
	}
	data, err := stream2.Next()
	_ = stream2.Close()
	if err != nil {
		t.Fatalf("Stream 2 Next: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(data, &resp); err != nil {
		t.Fatalf("unmarshal Stream 2 event: %v", err)
	}
	if resp.Result["server"] != "a" {
		t.Errorf("Stream 2 served by %v, want a", resp.Result["server"])
	}
	if b.Calls() != 0 {
		t.Errorf("b calls = %d, want 0", b.Calls())
	}

	// Stream from an endpoint returning no session header does not
	// implement SessionID().
	c := newPoolTestServer(t, "c")
	p2 := mustPoolCfg(t, stickyPoolConfig("sticky-stream-none", time.Minute, c.URL()), 3, time.Hour)
	defer p2.Close()
	sNoID, err := p2.Stream(context.Background(), &Request{JSONRPC: "2.0", ID: 3, Method: "tools/list"})
	if err != nil {
		t.Fatalf("Stream without session: %v", err)
	}
	defer sNoID.Close()
	if _, ok := sNoID.(sessionStream); ok {
		t.Error("pool stream implements SessionID() even though endpoint sent no Mcp-Session-Id")
	}
}

func TestPoolStickyNotifyFollowsPin(t *testing.T) {
	a := newPoolTestServer(t, "a")
	b := newPoolTestServer(t, "b")
	a.setRespSession("s1")
	const name = "sticky-notify"
	p := mustPoolCfg(t, stickyPoolConfig(name, time.Minute, a.URL(), b.URL()), 3, time.Hour)
	defer p.Close()

	// Initialize pins s1 -> a.
	if got, err := callServerWithSession(t, p, ""); err != nil || got != "a" {
		t.Fatalf("initialize: server=%q err=%v, want a", got, err)
	}
	// Five notifications carrying s1 must all land on a, not round-robin to b.
	ctx := ContextWithSessionID(context.Background(), "s1")
	for i := 0; i < 5; i++ {
		if err := p.Notify(ctx, "notifications/initialized", nil); err != nil {
			t.Fatalf("Notify %d: %v", i, err)
		}
	}
	if a.Notifs() != 5 || b.Notifs() != 0 {
		t.Errorf("notifs = a:%d b:%d, want a:5 b:0", a.Notifs(), b.Notifs())
	}
	seen := a.Sessions()
	// First request was initialize (no session), next 5 were notifications with s1.
	wantSessions := []string{"", "s1", "s1", "s1", "s1", "s1"}
	if len(seen) != len(wantSessions) {
		t.Fatalf("a sessions = %q, want %q", seen, wantSessions)
	}
	for i, want := range wantSessions {
		if seen[i] != want {
			t.Errorf("a session[%d] = %q, want %q", i, seen[i], want)
		}
	}
	if got := stickyPinCount(t, name, "hit"); got != 5 {
		t.Errorf("hit metric = %v, want 5", got)
	}
}
