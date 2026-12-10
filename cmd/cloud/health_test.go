package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

func newHealthTestServer(t *testing.T, healthURL, secret string, logBuf *bytes.Buffer) (*cloud.MemStore, *Server, *time.Time) {
	t.Helper()
	store := cloud.NewMemStore(testEncKey)
	now := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	if logBuf == nil {
		logBuf = &bytes.Buffer{}
	}
	srv := NewServer(store, Options{
		Logger:             slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		GatewayHealthURL:   healthURL,
		TenantReloadSecret: secret,
		SSRFLookup:         fakeLookup,
		Now:                func() time.Time { return now },
		PruneInterval:      -1,
	})
	return store, srv, &now
}

func createUserSession(t *testing.T, store *cloud.MemStore, now time.Time, ghID int64, login string) (*cloud.User, *http.Cookie) {
	t.Helper()
	ctx := context.Background()
	u, err := store.UpsertUser(ctx, ghID, login, "")
	if err != nil {
		t.Fatalf("UpsertUser(%s): %v", login, err)
	}
	sess, err := store.CreateSession(ctx, u.ID, now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("CreateSession(%s): %v", login, err)
	}
	return u, &http.Cookie{Name: sessionCookieName, Value: sess.ID}
}

func TestGatewayHealthURLDefaultAndOverride(t *testing.T) {
	store := cloud.NewMemStore(testEncKey)
	sDefault := NewServer(store, Options{PruneInterval: -1})
	if sDefault.gatewayHealthURL != "http://127.0.0.1:8080/admin/tenants/health" {
		t.Fatalf("default gatewayHealthURL = %q, want %q", sDefault.gatewayHealthURL, "http://127.0.0.1:8080/admin/tenants/health")
	}

	custom := "http://127.0.0.1:18080/admin/tenants/health"
	sOverride := NewServer(store, Options{GatewayHealthURL: custom, PruneInterval: -1})
	if sOverride.gatewayHealthURL != custom {
		t.Fatalf("override gatewayHealthURL = %q, want %q", sOverride.gatewayHealthURL, custom)
	}
}

// Acceptance 1: httptest fake gateway returning open/closed/half-open -> down/healthy/degraded
// in both GET /api/v1/servers and the dashboard Health column.
func TestServersHealthMappingAPIAndDashboard(t *testing.T) {
	const secret = "health-secret-abc"
	const asOf = "2026-12-07T15:00:00Z"

	var payload atomic.Value
	fakeGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("X-Tenant-Reload-Secret") != secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload.Load().([]byte))
	}))
	defer fakeGW.Close()

	store, srv, now := newHealthTestServer(t, fakeGW.URL+"/admin/tenants/health", secret, nil)
	u, cookie := createUserSession(t, store, *now, 7101, "health-user")

	ctx := context.Background()
	srvClosed, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv-closed", URL: "https://public.example.com/closed"})
	if err != nil {
		t.Fatalf("CreateServer closed: %v", err)
	}
	srvHalf, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv-half", URL: "https://public.example.com/half"})
	if err != nil {
		t.Fatalf("CreateServer half: %v", err)
	}
	srvOpen, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv-open", URL: "https://public.example.com/open"})
	if err != nil {
		t.Fatalf("CreateServer open: %v", err)
	}
	srvUnseen, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv-unseen", URL: "https://public.example.com/unseen"})
	if err != nil {
		t.Fatalf("CreateServer unseen: %v", err)
	}

	snapJSON, err := json.Marshal(map[string]any{
		"as_of":           asOf,
		"tenant_backends": 3,
		"servers": []map[string]any{
			{
				"user_id":         u.ID,
				"server_id":       srvClosed.ID,
				"server":          "srv-closed",
				"breaker":         "closed",
				"requests_5m":     40,
				"errors_5xx_5m":   2,
				"last_success_at": "2026-12-07T14:59:00Z",
				"last_failure_at": "2026-12-07T14:55:00Z",
			},
			{
				"user_id":         u.ID,
				"server_id":       srvHalf.ID,
				"server":          "srv-half",
				"breaker":         "half-open",
				"requests_5m":     12,
				"errors_5xx_5m":   6,
				"last_success_at": "2026-12-07T14:50:00Z",
				"last_failure_at": "2026-12-07T14:58:00Z",
			},
			{
				"user_id":         u.ID,
				"server_id":       srvOpen.ID,
				"server":          "srv-open",
				"breaker":         "open",
				"requests_5m":     30,
				"errors_5xx_5m":   30,
				"last_success_at": nil,
				"last_failure_at": "2026-12-07T14:59:30Z",
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	payload.Store(snapJSON)

	// Verify GET /api/v1/servers JSON response.
	rr := doReq(srv, http.MethodGet, "/api/v1/servers", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/servers status = %d, body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Servers []struct {
			ID     string         `json:"id"`
			Name   string         `json:"name"`
			Health map[string]any `json:"health"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /api/v1/servers: %v", err)
	}
	byID := make(map[string]map[string]any, len(resp.Servers))
	for _, s := range resp.Servers {
		byID[s.ID] = s.Health
	}

	// srv-closed -> healthy
	hClosed := byID[srvClosed.ID]
	if hClosed["state"] != "healthy" || hClosed["breaker"] != "closed" {
		t.Fatalf("srv-closed health = %v, want state=healthy breaker=closed", hClosed)
	}
	if hClosed["requests_5m"] != float64(40) || hClosed["errors_5xx_5m"] != float64(2) {
		t.Fatalf("srv-closed counters = %v, want 40/2", hClosed)
	}
	if hClosed["last_success_at"] != "2026-12-07T14:59:00Z" || hClosed["last_failure_at"] != "2026-12-07T14:55:00Z" || hClosed["as_of"] != asOf {
		t.Fatalf("srv-closed timestamps = %v", hClosed)
	}

	// srv-half -> degraded
	hHalf := byID[srvHalf.ID]
	if hHalf["state"] != "degraded" || hHalf["breaker"] != "half-open" {
		t.Fatalf("srv-half health = %v, want state=degraded breaker=half-open", hHalf)
	}
	if hHalf["requests_5m"] != float64(12) || hHalf["errors_5xx_5m"] != float64(6) {
		t.Fatalf("srv-half counters = %v, want 12/6", hHalf)
	}

	// srv-open -> down
	hOpen := byID[srvOpen.ID]
	if hOpen["state"] != "down" || hOpen["breaker"] != "open" {
		t.Fatalf("srv-open health = %v, want state=down breaker=open", hOpen)
	}
	if _, hasSuccess := hOpen["last_success_at"]; hasSuccess {
		t.Fatalf("srv-open should omit null last_success_at, got %v", hOpen)
	}
	if hOpen["last_failure_at"] != "2026-12-07T14:59:30Z" || hOpen["as_of"] != asOf {
		t.Fatalf("srv-open timestamps = %v", hOpen)
	}

	// srv-unseen -> unknown (rest omitted)
	hUnseen := byID[srvUnseen.ID]
	if len(hUnseen) != 1 || hUnseen["state"] != "unknown" {
		t.Fatalf("srv-unseen health = %v, want strictly {state:unknown}", hUnseen)
	}

	// Verify GET /dashboard renders Health column with states and last success/failure times.
	dashRR := doReq(srv, http.MethodGet, "/dashboard", "", cookie)
	if dashRR.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d", dashRR.Code)
	}
	html := dashRR.Body.String()
	tableStart := strings.Index(html, `id="registered-servers"`)
	if tableStart == -1 {
		t.Fatalf("dashboard missing registered servers table id=\"registered-servers\"")
	}
	tableEnd := strings.Index(html[tableStart:], "</table>")
	if tableEnd == -1 {
		t.Fatalf("unterminated registered servers table")
	}
	tableHTML := html[tableStart : tableStart+tableEnd]

	for _, want := range []string{
		"<th>Health</th>",
		"healthy",
		"degraded",
		"down",
		"unknown",
		"2026-12-07 14:59 UTC",
		"2026-12-07 14:55 UTC",
		"2026-12-07 14:58 UTC",
	} {
		if !strings.Contains(tableHTML, want) {
			t.Errorf("registered servers table missing %q\n%s", want, tableHTML)
		}
	}
	if strings.Contains(html, "ZgotmplZ") {
		t.Error("dashboard HTML contains ZgotmplZ sentinel")
	}
}

// Acceptance 2: Fake gateway down or timing out -> 200 with state:"unknown"
// (rest of health object omitted), and the dashboard page still renders.
func TestServersHealthGatewayDownAndTimeout(t *testing.T) {
	t.Run("gateway_down", func(t *testing.T) {
		closedGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		closedURL := closedGW.URL + "/admin/tenants/health"
		closedGW.Close()

		store, srv, now := newHealthTestServer(t, closedURL, "secret-down", nil)
		u, cookie := createUserSession(t, store, *now, 7201, "down-user")
		_, err := store.CreateServer(context.Background(), u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com/gh"})
		if err != nil {
			t.Fatalf("CreateServer: %v", err)
		}

		rr := doReq(srv, http.MethodGet, "/api/v1/servers", "", cookie)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/servers status = %d, want 200", rr.Code)
		}
		var resp struct {
			Servers []struct {
				Health map[string]any `json:"health"`
			} `json:"servers"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(resp.Servers) != 1 {
			t.Fatalf("servers len = %d, want 1", len(resp.Servers))
		}
		if len(resp.Servers[0].Health) != 1 || resp.Servers[0].Health["state"] != "unknown" {
			t.Fatalf("health = %v, want strictly {state:unknown}", resp.Servers[0].Health)
		}

		dashRR := doReq(srv, http.MethodGet, "/dashboard", "", cookie)
		if dashRR.Code != http.StatusOK {
			t.Fatalf("GET /dashboard with down gateway status = %d, want 200", dashRR.Code)
		}
		if !strings.Contains(dashRR.Body.String(), "github") || !strings.Contains(dashRR.Body.String(), "unknown") {
			t.Fatalf("dashboard with down gateway missing server or unknown health")
		}
	})

	t.Run("gateway_timeout_1s", func(t *testing.T) {
		unblock := make(chan struct{})
		slowGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-unblock:
			}
		}))
		defer func() {
			close(unblock)
			slowGW.Close()
		}()

		store, srv, now := newHealthTestServer(t, slowGW.URL+"/admin/tenants/health", "secret-slow", nil)
		u, cookie := createUserSession(t, store, *now, 7202, "slow-user")
		_, err := store.CreateServer(context.Background(), u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com/gh"})
		if err != nil {
			t.Fatalf("CreateServer: %v", err)
		}

		start := time.Now()
		rr := doReq(srv, http.MethodGet, "/api/v1/servers", "", cookie)
		elapsed := time.Since(start)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/servers on timeout status = %d, want 200", rr.Code)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("GET /api/v1/servers took %v, expected ~1s timeout", elapsed)
		}
		var resp struct {
			Servers []struct {
				Health map[string]any `json:"health"`
			} `json:"servers"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(resp.Servers) != 1 || len(resp.Servers[0].Health) != 1 || resp.Servers[0].Health["state"] != "unknown" {
			t.Fatalf("health on timeout = %+v, want strictly {state:unknown}", resp.Servers)
		}

		start = time.Now()
		dashRR := doReq(srv, http.MethodGet, "/dashboard", "", cookie)
		elapsed = time.Since(start)
		if dashRR.Code != http.StatusOK {
			t.Fatalf("GET /dashboard on timeout status = %d, want 200", dashRR.Code)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("GET /dashboard took %v, expected ~1s timeout", elapsed)
		}
		if !strings.Contains(dashRR.Body.String(), "unknown") {
			t.Fatalf("dashboard on timeout missing unknown state")
		}
	})
}

// Acceptance 3: Fake gateway returns another user's server -> it never appears
// in this user's response, and mismatched user_id entries are never matched.
func TestServersHealthTenantIsolation(t *testing.T) {
	const secret = "isolation-secret"
	var payload atomic.Value

	fakeGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload.Load().([]byte))
	}))
	defer fakeGW.Close()

	store, srv, now := newHealthTestServer(t, fakeGW.URL+"/admin/tenants/health", secret, nil)
	uA, cookieA := createUserSession(t, store, *now, 7301, "tenant-a")
	uB, _ := createUserSession(t, store, *now, 7302, "tenant-b")

	ctx := context.Background()
	// Both users have a server named "github" (M1 collision case).
	aGH, err := store.CreateServer(ctx, uA.ID, &cloud.Server{Name: "github", URL: "https://public.example.com/a-gh"})
	if err != nil {
		t.Fatalf("CreateServer A github: %v", err)
	}
	aOther, err := store.CreateServer(ctx, uA.ID, &cloud.Server{Name: "docs", URL: "https://public.example.com/a-docs"})
	if err != nil {
		t.Fatalf("CreateServer A docs: %v", err)
	}
	bGH, err := store.CreateServer(ctx, uB.ID, &cloud.Server{Name: "github", URL: "https://public.example.com/b-gh"})
	if err != nil {
		t.Fatalf("CreateServer B github: %v", err)
	}
	bPrivate, err := store.CreateServer(ctx, uB.ID, &cloud.Server{Name: "secret-b-server", URL: "https://public.example.com/b-priv"})
	if err != nil {
		t.Fatalf("CreateServer B private: %v", err)
	}

	snapJSON, _ := json.Marshal(map[string]any{
		"as_of":           "2026-12-07T15:00:00Z",
		"tenant_backends": 4,
		"servers": []map[string]any{
			{
				"user_id":       uA.ID,
				"server_id":     aGH.ID,
				"server":        "github",
				"breaker":       "closed",
				"requests_5m":   5,
				"errors_5xx_5m": 0,
			},
			// Spoofed/misattributed entry: user B's user_id with A's server_id must be ignored for A.
			{
				"user_id":       uB.ID,
				"server_id":     aOther.ID,
				"server":        "docs",
				"breaker":       "open",
				"requests_5m":   888,
				"errors_5xx_5m": 888,
			},
			{
				"user_id":       uB.ID,
				"server_id":     bGH.ID,
				"server":        "github",
				"breaker":       "open",
				"requests_5m":   999,
				"errors_5xx_5m": 999,
			},
			{
				"user_id":       uB.ID,
				"server_id":     bPrivate.ID,
				"server":        "secret-b-server",
				"breaker":       "open",
				"requests_5m":   777,
				"errors_5xx_5m": 777,
			},
		},
	})
	payload.Store(snapJSON)

	rr := doReq(srv, http.MethodGet, "/api/v1/servers", "", cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/servers status = %d", rr.Code)
	}
	// NOTE: do NOT assert "no tenant B data" with strings.Contains over the
	// raw body: created_at/updated_at are RFC3339Nano timestamps whose
	// nanosecond digits can contain the sentinel values 888/999/777
	// (e.g. "...01.357538888Z"), which false-positived ~5% of runs and
	// failed CI run #132. Check the decoded structure instead.
	var resp struct {
		Servers []struct {
			ID     string         `json:"id"`
			Name   string         `json:"name"`
			Health map[string]any `json:"health"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Servers) != 2 {
		t.Fatalf("servers len = %d, want 2", len(resp.Servers))
	}
	for _, s := range resp.Servers {
		if s.ID == bGH.ID || s.ID == bPrivate.ID {
			t.Fatalf("tenant A response leaked tenant B server %q", s.ID)
		}
		if s.Name == "secret-b-server" {
			t.Fatalf("tenant A response leaked tenant B server name %q", s.Name)
		}
		for _, k := range []string{"requests_5m", "errors_5xx_5m"} {
			if v, ok := s.Health[k].(float64); ok && (v == 888 || v == 999 || v == 777) {
				t.Fatalf("tenant A response leaked tenant B health %s=%v", k, v)
			}
		}
	}
	byID := map[string]map[string]any{}
	for _, s := range resp.Servers {
		byID[s.ID] = s.Health
	}
	if byID[aGH.ID]["state"] != "healthy" || byID[aGH.ID]["requests_5m"] != float64(5) {
		t.Fatalf("A's github health = %v, want healthy/5", byID[aGH.ID])
	}
	if len(byID[aOther.ID]) != 1 || byID[aOther.ID]["state"] != "unknown" {
		t.Fatalf("A's docs health = %v, want strictly {state:unknown} (mismatched user_id must be ignored)", byID[aOther.ID])
	}

	dashRR := doReq(srv, http.MethodGet, "/dashboard", "", cookieA)
	if dashRR.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d", dashRR.Code)
	}
	dashBody := dashRR.Body.String()
	for _, forbidden := range []string{bGH.ID, bPrivate.ID, "secret-b-server"} {
		if strings.Contains(dashBody, forbidden) {
			t.Fatalf("tenant A dashboard leaked tenant B data %q", forbidden)
		}
	}
}

// Acceptance 4: The reload secret is never logged under any condition (success,
// HTTP error echoing secret, bad JSON, unreachable server).
func TestServersHealthSecretNeverLogged(t *testing.T) {
	const secret = "TOP-SECRET-RELOAD-TOKEN-D8-NEVER-LOG"

	var mode atomic.Int32
	fakeGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0: // 200 ok
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"as_of":"2026-12-07T15:00:00Z","tenant_backends":0,"servers":[]}`))
		case 1: // 401 echoing secret in body
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("invalid secret: " + r.Header.Get("X-Tenant-Reload-Secret")))
		case 2: // malformed JSON
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{not-json`))
		}
	}))

	logBuf := &bytes.Buffer{}
	store, srv, now := newHealthTestServer(t, fakeGW.URL+"/admin/tenants/health", secret, logBuf)
	u, cookie := createUserSession(t, store, *now, 7401, "log-user")
	if _, err := store.CreateServer(context.Background(), u.ID, &cloud.Server{Name: "alpha", URL: "https://public.example.com/a"}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// 1. Success
	mode.Store(0)
	if rr := doReq(srv, http.MethodGet, "/api/v1/servers", "", cookie); rr.Code != http.StatusOK {
		t.Fatalf("mode 0 status = %d", rr.Code)
	}
	// 2. 401 with secret echoed in response body
	mode.Store(1)
	if rr := doReq(srv, http.MethodGet, "/api/v1/servers", "", cookie); rr.Code != http.StatusOK {
		t.Fatalf("mode 1 status = %d", rr.Code)
	}
	// 3. Invalid JSON
	mode.Store(2)
	if rr := doReq(srv, http.MethodGet, "/api/v1/servers", "", cookie); rr.Code != http.StatusOK {
		t.Fatalf("mode 2 status = %d", rr.Code)
	}
	// 4. Connection refused
	fakeGW.Close()
	if rr := doReq(srv, http.MethodGet, "/api/v1/servers", "", cookie); rr.Code != http.StatusOK {
		t.Fatalf("closed status = %d", rr.Code)
	}

	logs := logBuf.String()
	if logs == "" {
		t.Fatal("expected warning logs from error/closed health fetches, got empty log buffer")
	}
	if strings.Contains(logs, secret) {
		t.Fatalf("reload secret leaked into slog output:\n%s", logs)
	}
}

// Verify zero counters are preserved when the gateway IS reachable, and that
// no extra/secret keys leak into the health object.
func TestServersHealthZeroCountersAndAllowedKeysOnly(t *testing.T) {
	const secret = "zero-counter-secret"
	var payload atomic.Value

	fakeGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload.Load().([]byte))
	}))
	defer fakeGW.Close()

	store, srv, now := newHealthTestServer(t, fakeGW.URL+"/admin/tenants/health", secret, nil)
	u, cookie := createUserSession(t, store, *now, 7501, "zero-user")
	s1, err := store.CreateServer(context.Background(), u.ID, &cloud.Server{
		Name:      "idle",
		URL:       "https://public.example.com/idle",
		AuthType:  "bearer",
		AuthToken: "super-secret-upstream-token",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	snapJSON, _ := json.Marshal(map[string]any{
		"as_of":           "2026-12-07T15:00:00Z",
		"tenant_backends": 1,
		"servers": []map[string]any{
			{
				"user_id":         u.ID,
				"server_id":       s1.ID,
				"server":          "idle",
				"breaker":         "closed",
				"requests_5m":     0,
				"errors_5xx_5m":   0,
				"last_success_at": nil,
				"last_failure_at": nil,
			},
		},
	})
	payload.Store(snapJSON)

	rr := doReq(srv, http.MethodGet, "/api/v1/servers", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "super-secret-upstream-token") || strings.Contains(rr.Body.String(), secret) {
		t.Fatalf("secret leaked in response: %s", rr.Body.String())
	}

	var resp struct {
		Servers []struct {
			Health map[string]any `json:"health"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	h := resp.Servers[0].Health
	if h["state"] != "healthy" || h["breaker"] != "closed" {
		t.Fatalf("health = %v", h)
	}
	if v, ok := h["requests_5m"]; !ok || v != float64(0) {
		t.Fatalf("requests_5m = %v (present=%v), want 0", v, ok)
	}
	if v, ok := h["errors_5xx_5m"]; !ok || v != float64(0) {
		t.Fatalf("errors_5xx_5m = %v (present=%v), want 0", v, ok)
	}
	allowed := map[string]bool{
		"state": true, "breaker": true, "requests_5m": true,
		"errors_5xx_5m": true, "last_success_at": true, "last_failure_at": true, "as_of": true,
	}
	for k := range h {
		if !allowed[k] {
			t.Fatalf("unexpected key %q in health object: %v", k, h)
		}
	}
}
