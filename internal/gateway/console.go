package gateway

// The self-hosted web console: one embedded page at GET /admin/console.
//
// The shell itself carries no data and loads without a key — a browser
// navigating here has nowhere to present one yet. The operator pastes
// an API key (the operator key in cloud mode) into the page; it is
// kept in sessionStorage only and sent as X-API-Key to the existing
// admin endpoints (/admin/status, /admin/stats, cache invalidation,
// config reload), which enforce authentication exactly as they do for
// curl. Nothing is rendered from data the backend does not have.

import (
	_ "embed"
	"net/http"
)

//go:embed console.html
var consoleHTML []byte

func (g *Gateway) handleConsole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The page holds the operator's key in sessionStorage; keep other
	// origins from framing it and sniffing its type.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = w.Write(consoleHTML)
}
