package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

func newGatewayProxyTestServer(t *testing.T, opts Options) (*Server, *bytes.Buffer) {
	t.Helper()
	var logBuf bytes.Buffer
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	store := cloud.NewMemStore(testEncKey)
	return NewServer(store, opts), &logBuf
}

func TestGatewayProxyForwardsRequestAndResponse(t *testing.T) {
	var (
		mu        sync.Mutex
		gotMethod string
		gotPath   string
		gotQuery  string
		gotAPIKey string
		gotAuth   string
		gotBody   string
	)
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotAPIKey = r.Header.Get("X-API-Key")
		gotAuth = r.Header.Get("Authorization")
		gotBody = string(b)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Gateway-Trace", "trace-123")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	t.Cleanup(stub.Close)

	srv, _ := newGatewayProxyTestServer(t, Options{
		GatewayProxyURL: stub.URL,
	})

	reqBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	req := httptest.NewRequest(http.MethodPost, "/mcp/usr_abc/demo-echo?session=s1&foo=bar", strings.NewReader(reqBody))
	req.RemoteAddr = "198.51.100.10:54321"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "mgk_secret_key_123")
	req.Header.Set("Authorization", "Bearer tok_xyz")

	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)

	if rr.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d; body = %q", rr.Code, http.StatusAccepted, rr.Body.String())
	}
	if rr.Body.String() != `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}` {
		t.Errorf("response body = %q, want verbatim upstream body", rr.Body.String())
	}
	if rr.Header().Get("X-Gateway-Trace") != "trace-123" {
		t.Errorf("X-Gateway-Trace = %q, want %q", rr.Header().Get("X-Gateway-Trace"), "trace-123")
	}
	mu.Lock()
	defer mu.Unlock()
	if gotMethod != http.MethodPost {
		t.Errorf("upstream method = %q, want POST", gotMethod)
	}
	if gotPath != "/mcp/usr_abc/demo-echo" {
		t.Errorf("upstream path = %q, want /mcp/usr_abc/demo-echo", gotPath)
	}
	if gotQuery != "session=s1&foo=bar" {
		t.Errorf("upstream query = %q, want session=s1&foo=bar", gotQuery)
	}
	if gotAPIKey != "mgk_secret_key_123" {
		t.Errorf("upstream X-API-Key = %q, want mgk_secret_key_123", gotAPIKey)
	}
	if gotAuth != "Bearer tok_xyz" {
		t.Errorf("upstream Authorization = %q, want Bearer tok_xyz", gotAuth)
	}
	if gotBody != reqBody {
		t.Errorf("upstream body = %q, want %q", gotBody, reqBody)
	}
}

func TestGatewayProxySSEFlush(t *testing.T) {
	release := make(chan struct{})
	stubReturned := make(chan struct{})

	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(stubReturned)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(stub.Close)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	srv, _ := newGatewayProxyTestServer(t, Options{
		GatewayProxyURL: stub.URL,
	})
	cp := httptest.NewServer(srv)
	t.Cleanup(cp.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cp.URL+"/mcp/usr_abc/demo-echo", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("X-API-Key", "mgk_sse_key")

	resp, err := cp.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /mcp/...: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(resp.Body).ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		lineCh <- line
	}()

	select {
	case err := <-errCh:
		t.Fatalf("reading SSE chunk failed: %v", err)
	case line := <-lineCh:
		want := "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n"
		if line != want {
			t.Errorf("SSE chunk = %q, want %q", line, want)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for flushed SSE chunk before stub returned")
	}

	// Verify stub has not returned yet when the client already received the chunk.
	select {
	case <-stubReturned:
		t.Fatal("stub handler returned before client released it")
	default:
	}

	close(release)
	<-stubReturned
}

func sendRawHTTPRequest(t *testing.T, addr, method, rawTarget string) *http.Response {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	rawReq := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", method, rawTarget, addr)
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response for %q: %v", rawTarget, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestGatewayProxyBlocksPathEscape(t *testing.T) {
	var adminHits atomic.Int32
	var anyHits atomic.Int32
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		anyHits.Add(1)
		if strings.HasPrefix(r.URL.Path, "/admin/") || strings.Contains(r.URL.Path, "admin") {
			adminHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"reloaded":true}`))
	}))
	t.Cleanup(stub.Close)

	srv, _ := newGatewayProxyTestServer(t, Options{
		GatewayProxyURL: stub.URL,
	})
	cp := httptest.NewServer(srv)
	t.Cleanup(cp.Close)

	cpAddr := cp.Listener.Addr().String()

	cases := []struct {
		name      string
		rawTarget string
	}{
		{name: "unencoded dotdot", rawTarget: "/mcp/../admin/tenants/reload"},
		{name: "encoded dotdot", rawTarget: "/mcp/%2e%2e/admin/tenants/reload"},
		{name: "encoded slash dotdot", rawTarget: "/mcp/..%2fadmin/tenants/reload"},
		{name: "encoded dotdot and slash", rawTarget: "/mcp/%2e%2e%2fadmin/tenants/reload"},
		{name: "segment mismatch via encoded slash", rawTarget: "/mcp/a%2fb/../../admin/tenants/reload"},
		{name: "bare mcp slash", rawTarget: "/mcp/"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeAdmin := adminHits.Load()
			beforeAny := anyHits.Load()

			resp := sendRawHTTPRequest(t, cpAddr, http.MethodPost, tc.rawTarget)
			_, _ = io.ReadAll(resp.Body)

			if resp.StatusCode < 300 || resp.StatusCode >= 500 {
				t.Errorf("rawTarget %q returned %d; expected 3xx/4xx", tc.rawTarget, resp.StatusCode)
			}
			if adminHits.Load() != beforeAdmin {
				t.Errorf("rawTarget %q reached stub admin handler!", tc.rawTarget)
			}
			if anyHits.Load() != beforeAny {
				t.Errorf("rawTarget %q was forwarded to stub gateway (hits=%d)", tc.rawTarget, anyHits.Load()-beforeAny)
			}
		})
	}
}

func TestGatewayProxyUnreachableReturns502JSON(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	srv, logBuf := newGatewayProxyTestServer(t, Options{
		GatewayProxyURL: "http://" + closedAddr,
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp/usr_abc/demo-echo", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.RemoteAddr = "198.51.100.10:54321"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "mgk_must_not_log_secret")

	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body = %q", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var body map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal 502 JSON body %q: %v", rr.Body.String(), err)
	}
	if body["error"] != "gateway unavailable" {
		t.Errorf("error = %q, want %q", body["error"], "gateway unavailable")
	}
	if logBuf.Len() == 0 {
		t.Error("expected proxy error to be logged via s.logger, got empty log")
	}
	if strings.Contains(logBuf.String(), "mgk_must_not_log_secret") {
		t.Error("proxy error log leaked X-API-Key")
	}
}

func TestGatewayProxyTargetResolution(t *testing.T) {
	t.Run("derives origin from GatewayPokeURL when GatewayProxyURL empty", func(t *testing.T) {
		var (
			mu      sync.Mutex
			gotPath string
			gotXFF  string
		)
		stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotPath = r.URL.Path
			gotXFF = r.Header.Get("X-Forwarded-For")
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		t.Cleanup(stub.Close)

		srv, _ := newGatewayProxyTestServer(t, Options{
			GatewayPokeURL: stub.URL + "/admin/tenants/reload",
		})

		req := httptest.NewRequest(http.MethodPost, "/mcp/usr_1/demo-echo", strings.NewReader(`{}`))
		req.RemoteAddr = "198.51.100.42:12345"
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body = %q", rr.Code, rr.Body.String())
		}
		mu.Lock()
		defer mu.Unlock()
		if gotPath != "/mcp/usr_1/demo-echo" {
			t.Errorf("upstream path = %q, want /mcp/usr_1/demo-echo", gotPath)
		}
		if gotXFF != "198.51.100.42" {
			t.Errorf("X-Forwarded-For = %q, want 198.51.100.42", gotXFF)
		}
	})

	t.Run("explicit GatewayProxyURL overrides GatewayPokeURL", func(t *testing.T) {
		var pokeHits, proxyHits atomic.Int32
		pokeStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			pokeHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(pokeStub.Close)

		proxyStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			proxyHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(proxyStub.Close)

		srv, _ := newGatewayProxyTestServer(t, Options{
			GatewayPokeURL:  pokeStub.URL + "/admin/tenants/reload",
			GatewayProxyURL: proxyStub.URL,
		})

		req := httptest.NewRequest(http.MethodPost, "/mcp/usr_1/demo-echo", strings.NewReader(`{}`))
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rr.Code)
		}
		if proxyHits.Load() != 1 || pokeHits.Load() != 0 {
			t.Errorf("hits proxy=%d poke=%d, want proxy=1 poke=0", proxyHits.Load(), pokeHits.Load())
		}
	})

	t.Run("falls back to default loopback origin when unset or unparseable", func(t *testing.T) {
		if got := resolveGatewayProxyURL("", "", nil).String(); got != "http://127.0.0.1:8080" {
			t.Errorf("default origin = %q, want http://127.0.0.1:8080", got)
		}
		if got := resolveGatewayProxyURL("://bad", "not-a-url", nil).String(); got != "http://127.0.0.1:8080" {
			t.Errorf("fallback origin = %q, want http://127.0.0.1:8080", got)
		}
	})
}
