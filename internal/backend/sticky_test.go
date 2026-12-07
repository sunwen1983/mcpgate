package backend_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/config"
)

func TestSessionIDContext(t *testing.T) {
	if got := backend.SessionIDFromContext(context.Background()); got != "" {
		t.Errorf("SessionIDFromContext(empty ctx) = %q, want empty", got)
	}
	ctx := backend.ContextWithSessionID(context.Background(), "s1")
	if got := backend.SessionIDFromContext(ctx); got != "s1" {
		t.Errorf("SessionIDFromContext = %q, want s1", got)
	}
}

// sessionRecorder is an httptest MCP endpoint that records the
// Mcp-Session-Id of every request it receives and answers JSON-RPC
// requests with a plain JSON response.
type sessionRecorder struct {
	mu   sync.Mutex
	seen []string
}

func (s *sessionRecorder) Seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

func newSessionRecorder(t *testing.T) (*sessionRecorder, *httptest.Server) {
	t.Helper()
	rec := &sessionRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.seen = append(rec.seen, r.Header.Get("Mcp-Session-Id"))
		rec.mu.Unlock()
		var req backend.Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(backend.Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true}})
	}))
	t.Cleanup(srv.Close)
	return rec, srv
}

func TestHTTPBackendForwardsSessionID(t *testing.T) {
	cases := []struct {
		name    string
		sticky  bool
		headers map[string]string
		ctxID   string
		want    string
	}{
		{"sticky on forwards the session", true, nil, "s1", "s1"},
		{"sticky off forwards nothing", false, nil, "s1", ""},
		{"sticky on without a session sends none", true, nil, "", ""},
		{"live session wins over a static header", true, map[string]string{"Mcp-Session-Id": "static"}, "live", "live"},
		{"static header kept when no session", true, map[string]string{"Mcp-Session-Id": "static"}, "", "static"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, srv := newSessionRecorder(t)
			b, err := backend.New(config.Backend{
				Name: "remote", Transport: "http", URL: srv.URL,
				Timeout: config.Duration(5 * time.Second), Headers: tc.headers,
				StickySessions: tc.sticky,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ctx := context.Background()
			if tc.ctxID != "" {
				ctx = backend.ContextWithSessionID(ctx, tc.ctxID)
			}
			if _, err := b.Call(ctx, &backend.Request{JSONRPC: "2.0", ID: 1, Method: "tools/list"}); err != nil {
				t.Fatalf("Call: %v", err)
			}
			if got := rec.Seen(); len(got) != 1 || got[0] != tc.want {
				t.Errorf("backend saw Mcp-Session-Id %q, want [%q]", got, tc.want)
			}
		})
	}
}

func TestHTTPBackendCapturesSessionID(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"json with session", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "xyz")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`))
		}, "xyz"},
		{"sse with session", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Mcp-Session-Id", "xyz")
			_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\n"))
		}, "xyz"},
		{"json without session", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`))
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			b, err := backend.New(config.Backend{
				Name: "remote", Transport: "http", URL: srv.URL,
				Timeout: config.Duration(5 * time.Second), StickySessions: true,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			resp, err := b.Call(context.Background(), &backend.Request{JSONRPC: "2.0", ID: 7, Method: "initialize"})
			if err != nil {
				t.Fatalf("Call: %v", err)
			}
			if resp.SessionID != tc.want {
				t.Errorf("SessionID = %q, want %q", resp.SessionID, tc.want)
			}
			// The session ID travels out of band, never in the body.
			body, _ := json.Marshal(resp)
			if string(body) != `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}` {
				t.Errorf("encoded response = %s, want the session ID kept out of the JSON body", body)
			}
		})
	}
}

func TestHTTPBackendStreamSessionID(t *testing.T) {
	type sessionStream interface{ SessionID() string }
	cases := []struct {
		name    string
		handler http.HandlerFunc
		wantOK  bool
		wantID  string
	}{
		{"sse with session", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Mcp-Session-Id", "xyz")
			_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\n"))
		}, true, "xyz"},
		{"json with session", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "xyz")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`))
		}, true, "xyz"},
		{"sse without session", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\n"))
		}, false, ""},
		{"json without session", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`))
		}, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			b, err := backend.New(config.Backend{
				Name: "remote", Transport: "http", URL: srv.URL,
				Timeout: config.Duration(5 * time.Second), StickySessions: true,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			streamer := b.(backend.Streamer)
			stream, err := streamer.Stream(context.Background(), &backend.Request{JSONRPC: "2.0", ID: 7, Method: "initialize"})
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			defer stream.Close()
			ss, ok := stream.(sessionStream)
			if ok != tc.wantOK {
				t.Fatalf("stream implements SessionID() = %v, want %v", ok, tc.wantOK)
			}
			if ok && ss.SessionID() != tc.wantID {
				t.Errorf("SessionID() = %q, want %q", ss.SessionID(), tc.wantID)
			}
		})
	}
}

func TestHTTPBackendNotifyForwardsSessionID(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sticky bool
		want   string
	}{
		{"sticky on forwards session on Notify", true, "s1"},
		{"sticky off omits session on Notify", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, srv := newSessionRecorder(t)
			b, err := backend.New(config.Backend{
				Name: "remote", Transport: "http", URL: srv.URL,
				Timeout: config.Duration(5 * time.Second), StickySessions: tc.sticky,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ctx := backend.ContextWithSessionID(context.Background(), "s1")
			if err := b.Notify(ctx, "notifications/initialized", nil); err != nil {
				t.Fatalf("Notify: %v", err)
			}
			if got := rec.Seen(); len(got) != 1 || got[0] != tc.want {
				t.Errorf("Notify saw Mcp-Session-Id %q, want [%q]", got, tc.want)
			}
		})
	}
}
