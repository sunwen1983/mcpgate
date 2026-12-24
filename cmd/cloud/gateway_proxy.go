package main

import (
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"time"
)

const defaultGatewayProxyURL = "http://127.0.0.1:8080"

func resolveGatewayProxyURL(proxyURL, pokeURL string, logger *slog.Logger) *url.URL {
	candidates := []struct {
		name string
		raw  string
	}{
		{name: "GatewayProxyURL", raw: proxyURL},
		{name: "GatewayPokeURL", raw: pokeURL},
	}
	for _, c := range candidates {
		if c.raw == "" {
			continue
		}
		if u, err := url.Parse(c.raw); err == nil && u.Scheme != "" && u.Host != "" {
			return &url.URL{Scheme: u.Scheme, Host: u.Host}
		}
		if logger != nil {
			logger.Warn("ignoring invalid gateway URL", "field", c.name, "value", c.raw)
		}
	}
	u, _ := url.Parse(defaultGatewayProxyURL)
	return u
}

func (s *Server) gatewayProxyHandler() http.Handler {
	target := s.gatewayProxyURL
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.SetXForwarded()
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.logger.Warn("gateway proxy error", "method", r.Method, "path", r.URL.Path, "error", err)
			writeJSONError(w, http.StatusBadGateway, "gateway unavailable")
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(path.Clean(r.URL.Path), "/mcp/") ||
			!strings.HasPrefix(path.Clean(r.URL.EscapedPath()), "/mcp/") {
			http.NotFound(w, r)
			return
		}
		// Lift the control-plane server's WriteTimeout for proxied MCP/SSE streams.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		proxy.ServeHTTP(w, r)
	})
}
