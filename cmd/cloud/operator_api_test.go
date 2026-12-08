package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

func newOperatorAPITestServer(
	t *testing.T,
	now time.Time,
	healthURL string,
	reloadSecret string,
	operatorWebhookURL string,
) (*cloud.MemStore, *Server, *bytes.Buffer) {
	t.Helper()
	store := cloud.NewMemStore(testEncKey)
	logBuf := &bytes.Buffer{}
	srv := NewServer(store, Options{
		Logger:             slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:                func() time.Time { return now },
		PruneInterval:      -1,
		AlertInterval:      -1,
		OperatorKey:        testOperatorKey,
		OperatorGitHubIDs:  fmt.Sprintf("%d", testOperatorGitHubID),
		GatewayHealthURL:   healthURL,
		TenantReloadSecret: reloadSecret,
		OperatorWebhookURL: operatorWebhookURL,
	})
	return store, srv, logBuf
}

func doOperatorGet(t *testing.T, srv *Server, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-API-Key", testOperatorKey)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr
}

// Acceptance 1: Seed 3 users (one at 85%, one at 100%) -> summary counts >=80%: 2, >=100%: 1.
func TestOperatorAPI_Summary(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	snapAsOf := now.Add(-15 * time.Second).Format(time.RFC3339)

	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Tenant-Reload-Secret") != "reload-secret-xyz" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, gatewayHealthSnapshot{
			AsOf:           snapAsOf,
			TenantBackends: 4,
			Servers: []gatewayServerHealth{
				{UserID: "u1", ServerID: "s1", Server: "a", Breaker: "open", Requests5m: 10, Errors5xx5m: 10},
				{UserID: "u2", ServerID: "s2", Server: "b", Breaker: "open", Requests5m: 5, Errors5xx5m: 5},
				{UserID: "u2", ServerID: "s3", Server: "c", Breaker: "half-open", Requests5m: 4, Errors5xx5m: 1},
				{UserID: "u3", ServerID: "s4", Server: "demo-echo", Breaker: "closed", Requests5m: 20, Errors5xx5m: 0},
			},
		})
	}))
	defer gw.Close()

	store, srv, _ := newOperatorAPITestServer(t, now, gw.URL, "reload-secret-xyz", "")
	ctx := context.Background()

	u1, _ := store.CreateUser(ctx, 101, "low-user", "")
	u2, _ := store.CreateUser(ctx, 102, "warn-user", "")
	u3, _ := store.CreateUser(ctx, 103, "exhausted-user", "")

	// Session for u3 must NOT make u3 count as active today.
	if _, err := store.CreateSession(ctx, u3.ID, now.Add(time.Hour)); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	yesterday := now.AddDate(0, 0, -1)
	prevMonth := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)

	// u1: 500 calls today (5%)
	_ = store.RecordUsage(ctx, u1.ID, "s_1", now, 500, 10, 0, 5000)
	// u2: 8,500 calls this month (85%: 500 today + 8,000 yesterday)
	_ = store.RecordUsage(ctx, u2.ID, "s_2", now, 500, 0, 0, 2000)
	_ = store.RecordUsage(ctx, u2.ID, "s_2", yesterday, 8000, 0, 0, 40000)
	// u3: 10,000 calls this month (100%, all yesterday — 0 today) + prior month row (must be ignored)
	_ = store.RecordUsage(ctx, u3.ID, "s_3", yesterday, 10000, 0, 0, 50000)
	_ = store.RecordUsage(ctx, u3.ID, "s_3", prevMonth, 9000, 0, 0, 10000)

	rr := doOperatorGet(t, srv, "/api/v1/operator/summary")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	var resp operatorSummaryDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.TotalUsers != 3 {
		t.Errorf("total_users = %d, want 3", resp.TotalUsers)
	}
	if resp.ActiveUsersToday != 2 {
		t.Errorf("active_users_today = %d, want 2", resp.ActiveUsersToday)
	}
	if resp.ActiveUsersMonth != 3 {
		t.Errorf("active_users_month = %d, want 3", resp.ActiveUsersMonth)
	}
	if resp.TotalCallsToday != 1000 {
		t.Errorf("total_calls_today = %d, want 1000", resp.TotalCallsToday)
	}
	if resp.TotalCallsMonth != 19000 {
		t.Errorf("total_calls_month = %d, want 19000", resp.TotalCallsMonth)
	}
	if resp.UsersQuota80Plus != 2 {
		t.Errorf("users_quota_80_plus = %d, want 2", resp.UsersQuota80Plus)
	}
	if resp.UsersQuota100Plus != 1 {
		t.Errorf("users_quota_100_plus = %d, want 1", resp.UsersQuota100Plus)
	}
	if resp.TenantBackendsLoaded != 4 {
		t.Errorf("tenant_backends_loaded = %d, want 4", resp.TenantBackendsLoaded)
	}
	if resp.BreakersOpen != 2 {
		t.Errorf("breakers_open = %d, want 2", resp.BreakersOpen)
	}
	if resp.GatewayState != "ok" {
		t.Errorf("gateway_state = %q, want ok", resp.GatewayState)
	}
	if resp.GatewaySnapshotAgeSeconds == nil || *resp.GatewaySnapshotAgeSeconds != 15 {
		t.Errorf("gateway_snapshot_age_seconds = %v, want 15", resp.GatewaySnapshotAgeSeconds)
	}

	// Gateway unreachable -> still 200 with gateway_state="unknown".
	t.Run("gateway unreachable", func(t *testing.T) {
		_, srvDown, _ := newOperatorAPITestServer(t, now, "http://127.0.0.1:1/unreachable", "reload-secret-xyz", "")
		rrDown := doOperatorGet(t, srvDown, "/api/v1/operator/summary")
		if rrDown.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rrDown.Code, rrDown.Body.String())
		}
		var down operatorSummaryDTO
		if err := json.Unmarshal(rrDown.Body.Bytes(), &down); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if down.GatewayState != healthStateUnknown {
			t.Errorf("gateway_state = %q, want unknown", down.GatewayState)
		}
		if down.GatewaySnapshotAgeSeconds != nil {
			t.Errorf("gateway_snapshot_age_seconds = %v, want nil", down.GatewaySnapshotAgeSeconds)
		}
		if down.TenantBackendsLoaded != 0 || down.BreakersOpen != 0 {
			t.Errorf("backends=%d breakers=%d, want 0, 0", down.TenantBackendsLoaded, down.BreakersOpen)
		}
	})
}

// Acceptance 2: Tenants list sorted by month used desc, paginated (51 users -> page 2 has 1).
func TestOperatorAPI_TenantsListSortAndPagination(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	store, srv, _ := newOperatorAPITestServer(t, now, "", "", "")
	ctx := context.Background()

	// Seed 51 users: user 0 has 0 calls, user 1..49 have i*100 calls,
	// user 49 has 8500 (warning), user 50 has 10000 (exhausted).
	users := make([]*cloud.User, 51)
	for i := 0; i < 51; i++ {
		u, err := store.CreateUser(ctx, int64(2000+i), fmt.Sprintf("user-%02d", i), "")
		if err != nil {
			t.Fatalf("CreateUser(%d): %v", i, err)
		}
		users[i] = u
		var calls int
		switch i {
		case 0:
			calls = 0 // no usage rows this month
		case 49:
			calls = 8500
		case 50:
			calls = 10000
		default:
			calls = i * 100
		}
		if calls > 0 {
			if err := store.RecordUsage(ctx, u.ID, "s_1", now, calls, 0, 0, 100); err != nil {
				t.Fatalf("RecordUsage(%d): %v", i, err)
			}
		}
	}

	// Enrich user 50 with 2 servers, 2 active keys + 1 revoked key, TouchKey, and 2 firing alerts + 1 resolved alert.
	topUser := users[50]
	_, _ = store.CreateServer(ctx, topUser.ID, &cloud.Server{Name: "srv-a", Transport: "http", URL: "https://a.example.com"})
	_, _ = store.CreateServer(ctx, topUser.ID, &cloud.Server{Name: "srv-b", Transport: "http", URL: "https://b.example.com"})
	_, k1, _ := store.CreateAPIKey(ctx, topUser.ID, "k1")
	_, k2, _ := store.CreateAPIKey(ctx, topUser.ID, "k2")
	_, k3, _ := store.CreateAPIKey(ctx, topUser.ID, "k3")
	_ = store.RevokeAPIKey(ctx, topUser.ID, k3.ID)
	t1 := now.Add(-2 * time.Hour)
	t2 := now.Add(-10 * time.Minute)
	_ = store.TouchKey(ctx, k1.ID, t1)
	_ = store.TouchKey(ctx, k2.ID, t2)
	_, _ = store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: topUser.ID, Rule: string(alerts.RuleQuota100),
		Subject: topUser.ID, PeriodKey: "2026-12", State: string(alerts.StateFiring),
		Value: 10000, Threshold: 10000, FirstFiredAt: now, LastSeenAt: now,
	})
	_, _ = store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: topUser.ID, Rule: string(alerts.RuleBackendDown),
		Subject: "srv-a", PeriodKey: "ep1", State: string(alerts.StateFiring),
		Value: 1, Threshold: 1, FirstFiredAt: now, LastSeenAt: now,
	})
	_, _ = store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: topUser.ID, Rule: string(alerts.RuleBackendDown),
		Subject: "srv-b", PeriodKey: "ep1", State: string(alerts.StateResolved),
		Value: 0, Threshold: 1, FirstFiredAt: now.Add(-time.Hour), LastSeenAt: now,
	})

	// Page 1 (default): 50 rows sorted by month_used DESC.
	rr1 := doOperatorGet(t, srv, "/api/v1/operator/tenants")
	if rr1.Code != http.StatusOK {
		t.Fatalf("page 1 status = %d, want 200; body=%s", rr1.Code, rr1.Body.String())
	}
	if got := rr1.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	var p1 operatorTenantsResponseDTO
	if err := json.Unmarshal(rr1.Body.Bytes(), &p1); err != nil {
		t.Fatalf("unmarshal p1: %v", err)
	}
	if p1.Total != 51 || p1.Page != 1 || p1.PageSize != 50 || p1.TotalPages != 2 || len(p1.Tenants) != 50 {
		t.Fatalf("p1 meta = total:%d page:%d size:%d pages:%d len:%d", p1.Total, p1.Page, p1.PageSize, p1.TotalPages, len(p1.Tenants))
	}
	for i := 1; i < len(p1.Tenants); i++ {
		if p1.Tenants[i].MonthUsed > p1.Tenants[i-1].MonthUsed {
			t.Fatalf("not sorted desc at index %d: %d > %d", i, p1.Tenants[i].MonthUsed, p1.Tenants[i-1].MonthUsed)
		}
	}

	first := p1.Tenants[0]
	if first.UserID != topUser.ID || first.GitHubLogin != "user-50" || first.Plan != "free" {
		t.Errorf("first tenant identity = %+v", first)
	}
	if first.ServersCount != 2 || first.ActiveKeysCount != 2 {
		t.Errorf("first counts: servers=%d active_keys=%d, want 2, 2", first.ServersCount, first.ActiveKeysCount)
	}
	if first.MonthUsed != 10000 || first.PercentUsed != 100.0 || first.Status != "exhausted" {
		t.Errorf("first usage: used=%d pct=%v status=%q", first.MonthUsed, first.PercentUsed, first.Status)
	}
	if first.LastActivity == nil || !first.LastActivity.Equal(t2) {
		t.Errorf("first last_activity = %v, want %v", first.LastActivity, t2)
	}
	if first.FiringAlertsCount != 2 {
		t.Errorf("first firing_alerts_count = %d, want 2", first.FiringAlertsCount)
	}
	if p1.Tenants[1].Status != "warning" || p1.Tenants[1].MonthUsed != 8500 {
		t.Errorf("second tenant = %+v, want warning with 8500", p1.Tenants[1])
	}

	// Page 2: 1 row (user-00 with 0 usage).
	rr2 := doOperatorGet(t, srv, "/api/v1/operator/tenants?page=2")
	if rr2.Code != http.StatusOK {
		t.Fatalf("page 2 status = %d, want 200", rr2.Code)
	}
	var p2 operatorTenantsResponseDTO
	if err := json.Unmarshal(rr2.Body.Bytes(), &p2); err != nil {
		t.Fatalf("unmarshal p2: %v", err)
	}
	if len(p2.Tenants) != 1 || p2.Tenants[0].UserID != users[0].ID || p2.Tenants[0].MonthUsed != 0 || p2.Tenants[0].Status != "ok" {
		t.Fatalf("page 2 tenants = %+v, want 1 row for user-00 with month_used=0", p2.Tenants)
	}

	// Page 3 (beyond end): 200 with empty list.
	rr3 := doOperatorGet(t, srv, "/api/v1/operator/tenants?page=3")
	if rr3.Code != http.StatusOK {
		t.Fatalf("page 3 status = %d, want 200", rr3.Code)
	}
	var p3 operatorTenantsResponseDTO
	if err := json.Unmarshal(rr3.Body.Bytes(), &p3); err != nil {
		t.Fatalf("unmarshal p3: %v", err)
	}
	if len(p3.Tenants) != 0 {
		t.Fatalf("page 3 len = %d, want 0", len(p3.Tenants))
	}

	// Alternate sort: month_used_asc puts user-00 first.
	rrAsc := doOperatorGet(t, srv, "/api/v1/operator/tenants?sort=month_used_asc")
	if rrAsc.Code != http.StatusOK {
		t.Fatalf("sort asc status = %d, want 200", rrAsc.Code)
	}
	var pAsc operatorTenantsResponseDTO
	_ = json.Unmarshal(rrAsc.Body.Bytes(), &pAsc)
	if len(pAsc.Tenants) == 0 || pAsc.Tenants[0].UserID != users[0].ID {
		t.Fatalf("sort=month_used_asc first = %+v, want user-00", pAsc.Tenants[0])
	}

	// Invalid sort / invalid page -> 400 JSON.
	for _, bad := range []string{
		"/api/v1/operator/tenants?sort=drop_table",
		"/api/v1/operator/tenants?page=0",
		"/api/v1/operator/tenants?page=-1",
		"/api/v1/operator/tenants?page=abc",
	} {
		rrBad := doOperatorGet(t, srv, bad)
		if rrBad.Code != http.StatusBadRequest {
			t.Errorf("GET %s status = %d, want 400; body=%s", bad, rrBad.Code, rrBad.Body.String())
		}
	}
}

func TestOperatorAPI_TenantDetail(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	store, srv, _ := newOperatorAPITestServer(t, now, "", "", "")
	ctx := context.Background()

	u, _ := store.CreateUser(ctx, 3001, "detail-user", "")
	s1, _ := store.CreateServer(ctx, u.ID, &cloud.Server{
		Name:      "github",
		Transport: "http",
		URL:       "https://usr:pwd@mcp.github.example:8443/v1/secret?api_key=leakme",
		AuthType:  "bearer",
		AuthToken: "super-secret-bearer-token",
		Headers:   map[string]string{"X-Api": "super-secret-header-value"},
		TimeoutMS: 5000,
	})
	plain, k1, _ := store.CreateAPIKey(ctx, u.ID, "cli")
	_ = store.TouchKey(ctx, k1.ID, now.Add(-5*time.Minute))
	_ = store.RecordUsageDelta(ctx, u.ID, s1.ID, now, cloud.UsageDelta{Calls: 2500, ListCalls: 40, Errors: 3, Http5xx: 1, TotalMS: 12000})
	uOther, _ := store.CreateUser(ctx, 3002, "other-user", "")
	_, _ = store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: uOther.ID, Rule: string(alerts.RuleQuota80),
		Subject: uOther.ID, PeriodKey: "2026-12", State: string(alerts.StateFiring),
		Value: 8500, Threshold: 8000, FirstFiredAt: now, LastSeenAt: now,
	})
	_, _ = store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: u.ID, Rule: string(alerts.RuleBackendDown),
		Subject: s1.ID, PeriodKey: "ep1", State: string(alerts.StateFiring),
		Value: 1, Threshold: 1, FirstFiredAt: now, LastSeenAt: now,
	})

	rr := doOperatorGet(t, srv, "/api/v1/operator/tenants/"+u.ID)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	var resp operatorTenantDetailDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.User.UserID != u.ID || resp.User.GitHubLogin != "detail-user" {
		t.Errorf("user = %+v", resp.User)
	}
	if len(resp.Servers) != 1 || resp.Servers[0].UpstreamHost != "mcp.github.example:8443" {
		t.Errorf("servers = %+v, want host mcp.github.example:8443", resp.Servers)
	}
	if !resp.Servers[0].HasAuthToken || resp.Servers[0].HeaderCount != 1 {
		t.Errorf("server auth/header summary = %+v", resp.Servers[0])
	}
	if len(resp.Keys) != 1 || resp.Keys[0].ID != k1.ID || resp.Keys[0].KeyPrefix != plain[:8] || resp.Keys[0].Revoked {
		t.Errorf("keys = %+v", resp.Keys)
	}
	if resp.MonthUsage.Used != 2500 || resp.MonthUsage.ListCalls != 40 || resp.MonthUsage.Errors != 3 || resp.MonthUsage.Status != "ok" {
		t.Errorf("month_usage = %+v", resp.MonthUsage)
	}
	if len(resp.Alerts) != 1 || resp.Alerts[0].Rule != string(alerts.RuleBackendDown) {
		t.Errorf("alerts = %+v", resp.Alerts)
	}

	// Unknown user -> 404 JSON.
	rr404 := doOperatorGet(t, srv, "/api/v1/operator/tenants/u_doesnotexist")
	assertJSONError(t, rr404, http.StatusNotFound, "user not found")
	if got := rr404.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("404 Cache-Control = %q, want no-store", got)
	}
}

// Acceptance 4: Health endpoint shows upstream host only (per OQ-10 default) and pins demo-echo.
func TestOperatorAPI_Health(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	lastOK := now.Add(-1 * time.Minute).Format(time.RFC3339)

	var gwSnap gatewayHealthSnapshot
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, gwSnap)
	}))
	defer gw.Close()

	store, srv, _ := newOperatorAPITestServer(t, now, gw.URL, "reload-secret", "")
	ctx := context.Background()

	u1, _ := store.CreateUser(ctx, 4001, "alpha", "")
	u2, _ := store.CreateUser(ctx, 4002, "beta", "")
	srvA, _ := store.CreateServer(ctx, u1.ID, &cloud.Server{
		Name: "custom-api", Transport: "http",
		URL:       "https://user:topsecret@upstream.acme.test:8443/mcp/v2?token=secret-query-param",
		AuthType:  "bearer",
		AuthToken: "backend-bearer-secret",
	})
	srvB, _ := store.CreateServer(ctx, u2.ID, &cloud.Server{
		Name: "flaky-api", Transport: "http",
		URL: "https://flaky.acme.test/private/path",
	})
	srvDemo, _ := store.CreateServer(ctx, u2.ID, &cloud.Server{
		Name: demoServerName, Transport: "http",
		URL: "http://127.0.0.1:9000/echo?internal=secret",
	})

	// Put demo-echo LAST in the gateway response to prove pinning moves it to index 0.
	gwSnap = gatewayHealthSnapshot{
		AsOf:           now.Add(-5 * time.Second).Format(time.RFC3339),
		TenantBackends: 3,
		Servers: []gatewayServerHealth{
			{UserID: u1.ID, ServerID: srvA.ID, Server: "custom-api", Breaker: "open", Requests5m: 30, Errors5xx5m: 25, LastSuccessAt: &lastOK},
			{UserID: u2.ID, ServerID: srvB.ID, Server: "flaky-api", Breaker: "half-open", Requests5m: 10, Errors5xx5m: 4},
			{UserID: u2.ID, ServerID: srvDemo.ID, Server: demoServerName, Breaker: "closed", Requests5m: 50, Errors5xx5m: 0, LastSuccessAt: &lastOK},
		},
	}

	rr := doOperatorGet(t, srv, "/api/v1/operator/health")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	body := rr.Body.String()
	for _, forbidden := range []string{"topsecret", "secret-query-param", "/mcp/v2", "/private/path", "backend-bearer-secret", "/echo"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("health response leaked %q: %s", forbidden, body)
		}
	}

	var resp operatorHealthResponseDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.State != "ok" || resp.TenantBackends != 3 {
		t.Fatalf("state=%q backends=%d, want ok, 3", resp.State, resp.TenantBackends)
	}
	if resp.CountsByState[healthStateHealthy] != 1 || resp.CountsByState[healthStateDegraded] != 1 || resp.CountsByState[healthStateDown] != 1 {
		t.Errorf("counts_by_state = %+v", resp.CountsByState)
	}
	if len(resp.Servers) != 3 {
		t.Fatalf("servers len = %d, want 3", len(resp.Servers))
	}
	// demo-echo MUST be pinned at index 0.
	if resp.Servers[0].Server != demoServerName || resp.Servers[0].UpstreamHost != "127.0.0.1:9000" {
		t.Errorf("servers[0] = %+v, want demo-echo pinned with host 127.0.0.1:9000", resp.Servers[0])
	}
	if resp.Servers[1].Server != "custom-api" || resp.Servers[1].UpstreamHost != "upstream.acme.test:8443" || resp.Servers[1].State != healthStateDown {
		t.Errorf("servers[1] = %+v, want custom-api down with host upstream.acme.test:8443", resp.Servers[1])
	}
	if resp.Servers[2].Server != "flaky-api" || resp.Servers[2].UpstreamHost != "flaky.acme.test" || resp.Servers[2].State != healthStateDegraded {
		t.Errorf("servers[2] = %+v, want flaky-api degraded with host flaky.acme.test", resp.Servers[2])
	}

	// Gateway unreachable -> 200 with state="unknown" and empty server list.
	t.Run("gateway unreachable", func(t *testing.T) {
		_, srvDown, _ := newOperatorAPITestServer(t, now, "http://127.0.0.1:1/unreachable", "reload-secret", "")
		rrDown := doOperatorGet(t, srvDown, "/api/v1/operator/health")
		if rrDown.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rrDown.Code, rrDown.Body.String())
		}
		if got := rrDown.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
		var down operatorHealthResponseDTO
		if err := json.Unmarshal(rrDown.Body.Bytes(), &down); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if down.State != healthStateUnknown {
			t.Errorf("state = %q, want unknown", down.State)
		}
		if len(down.Servers) != 0 {
			t.Errorf("servers = %+v, want empty", down.Servers)
		}
	})
}

func TestOperatorAPI_Alerts(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	store, srv, _ := newOperatorAPITestServer(t, now, "", "", "")
	ctx := context.Background()

	u1, _ := store.CreateUser(ctx, 5001, "alert-user", "")
	a1, _ := store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: u1.ID, Rule: string(alerts.RuleQuota80),
		Subject: u1.ID, PeriodKey: "2026-12", State: string(alerts.StateFiring),
		Value: 8200, Threshold: 8000, FirstFiredAt: now.Add(-2 * time.Hour), LastSeenAt: now.Add(-1 * time.Hour),
	})
	_, _ = store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
		AlertID: a1.ID, Channel: "ch_secret_id", Event: "firing", Status: "sent",
		Attempt: 1, NextAttemptAt: now, HTTPStatus: 200, CreatedAt: now, UpdatedAt: now,
	})
	_, _ = store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeOperator), UserID: "", Rule: string(alerts.RuleGateway5xxRate),
		Subject: alerts.SubjectGlobal, PeriodKey: "ep1", State: string(alerts.StateResolved),
		Value: 15, Threshold: 10, FirstFiredAt: now.Add(-30 * time.Minute), LastSeenAt: now.Add(-10 * time.Minute),
	})
	// Older than 30 days -> excluded by default window.
	_, _ = store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: u1.ID, Rule: string(alerts.RuleQuota80),
		Subject: u1.ID, PeriodKey: "2026-10", State: string(alerts.StateResolved),
		Value: 8100, Threshold: 8000, FirstFiredAt: now.AddDate(0, 0, -45), LastSeenAt: now.AddDate(0, 0, -45),
	})

	rrAll := doOperatorGet(t, srv, "/api/v1/operator/alerts")
	if rrAll.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rrAll.Code, rrAll.Body.String())
	}
	if strings.Contains(rrAll.Body.String(), "ch_secret_id") {
		t.Fatalf("alerts response leaked delivery channel id: %s", rrAll.Body.String())
	}
	var all operatorAlertsResponseDTO
	if err := json.Unmarshal(rrAll.Body.Bytes(), &all); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(all.Alerts) != 2 {
		t.Fatalf("alerts len = %d, want 2 (excluding >30d row)", len(all.Alerts))
	}
	if all.Alerts[0].Rule != string(alerts.RuleGateway5xxRate) {
		t.Errorf("alerts[0] = %+v, want newest first (gateway_5xx_rate)", all.Alerts[0])
	}
	if all.Alerts[1].ID != a1.ID || all.Alerts[1].DeliveryStatus != "sent" {
		t.Errorf("alerts[1] = %+v, want %s with delivery_status=sent", all.Alerts[1], a1.ID)
	}

	// Scope & state filtering.
	rrOp := doOperatorGet(t, srv, "/api/v1/operator/alerts?scope=operator&state=resolved")
	if rrOp.Code != http.StatusOK {
		t.Fatalf("filtered status = %d, want 200", rrOp.Code)
	}
	var opOnly operatorAlertsResponseDTO
	_ = json.Unmarshal(rrOp.Body.Bytes(), &opOnly)
	if len(opOnly.Alerts) != 1 || opOnly.Alerts[0].Scope != "operator" {
		t.Fatalf("operator+resolved filter = %+v", opOnly.Alerts)
	}

	// Invalid scope / state -> 400 JSON.
	for _, bad := range []string{
		"/api/v1/operator/alerts?scope=invalid",
		"/api/v1/operator/alerts?state=unknown_state",
	} {
		rrBad := doOperatorGet(t, srv, bad)
		if rrBad.Code != http.StatusBadRequest {
			t.Errorf("GET %s status = %d, want 400; body=%s", bad, rrBad.Code, rrBad.Body.String())
		}
	}
}

func TestOperatorAPI_Abuse(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	store, srv, _ := newOperatorAPITestServer(t, now, "", "", "")
	ctx := context.Background()

	u1, _ := store.CreateUser(ctx, 6001, "noisy-user", "")
	u2, _ := store.CreateUser(ctx, 6002, "prober-user", "")
	_, kRate, _ := store.CreateAPIKey(ctx, u1.ID, "runaway-bot")
	_, kNormal, _ := store.CreateAPIKey(ctx, u1.ID, "normal-key")
	_, kProbe, _ := store.CreateAPIKey(ctx, u2.ID, "probing-key")

	_ = store.RecordKeyUsage(ctx, kRate.ID, u1.ID, now, cloud.KeyUsageDelta{RateLimited: 1000, WrongTenant: 0})
	_ = store.RecordKeyUsage(ctx, kNormal.ID, u1.ID, now, cloud.KeyUsageDelta{RateLimited: 999, WrongTenant: 9})
	_ = store.RecordKeyUsage(ctx, kProbe.ID, u2.ID, now, cloud.KeyUsageDelta{RateLimited: 5, WrongTenant: 10})
	// Yesterday's abuse must not appear in today's abuse view.
	_ = store.RecordKeyUsage(ctx, kNormal.ID, u1.ID, now.AddDate(0, 0, -1), cloud.KeyUsageDelta{RateLimited: 5000, WrongTenant: 50})

	rr := doOperatorGet(t, srv, "/api/v1/operator/abuse")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	var resp operatorAbuseResponseDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Candidates) != 2 {
		t.Fatalf("candidates len = %d (%+v), want 2", len(resp.Candidates), resp.Candidates)
	}
	byKey := map[string]operatorAbuseRowDTO{}
	for _, c := range resp.Candidates {
		byKey[c.KeyID] = c
	}
	cRate, ok := byKey[kRate.ID]
	if !ok || cRate.UserID != u1.ID || cRate.GitHubLogin != "noisy-user" || cRate.KeyName != "runaway-bot" || cRate.RateLimited != 1000 || cRate.WrongTenant != 0 {
		t.Errorf("rate-limited candidate = %+v", cRate)
	}
	cProbe, ok := byKey[kProbe.ID]
	if !ok || cProbe.UserID != u2.ID || cProbe.GitHubLogin != "prober-user" || cProbe.KeyName != "probing-key" || cProbe.RateLimited != 5 || cProbe.WrongTenant != 10 {
		t.Errorf("wrong-tenant candidate = %+v", cProbe)
	}
}

// Acceptance 3 & 5: Secret hygiene across ALL operator endpoints + Cache-Control: no-store on all responses.
func TestOperatorAPI_SecretHygieneAndCacheControl(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)

	const (
		secretBearerToken      = "bearer-secret-token-DO-NOT-LEAK-7711"
		secretBasicUser        = "basic-secret-user-DO-NOT-LEAK-7722"
		secretBasicPass        = "basic-secret-pass-DO-NOT-LEAK-7733"
		secretHeaderVal        = "header-secret-val-DO-NOT-LEAK-7744"
		secretURLPathToken     = "url-path-secret-DO-NOT-LEAK-7755"
		secretTenantWebhookURL = "https://hooks.slack.com/services/T000/B000/TENANTSECRETWEBHOOK7766"
		secretTenantWHSign     = "whsec_tenantsecretsigningvalueDO_NOT_LEAK_7777"
		secretOpWebhookURL     = "https://hooks.discord.com/api/webhooks/999/OPERATORSECRETWEBHOOK7788"
		secretReload           = "reload-secret-DO-NOT-LEAK-7799"
	)

	var gwSnap gatewayHealthSnapshot
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, gwSnap)
	}))
	defer gw.Close()

	store, srv, logBuf := newOperatorAPITestServer(t, now, gw.URL, secretReload, secretOpWebhookURL)
	ctx := context.Background()

	u, _ := store.CreateUser(ctx, testOperatorGitHubID, "sunwen1983", "")
	sess, _ := store.CreateSession(ctx, u.ID, now.Add(time.Hour))
	plainKey, apiKey, _ := store.CreateAPIKey(ctx, u.ID, "prod-key")
	srv1, _ := store.CreateServer(ctx, u.ID, &cloud.Server{
		Name:      "bearer-srv",
		Transport: "http",
		URL:       "https://user:urlpass@api.secret.test:8443/" + secretURLPathToken + "?k=" + secretURLPathToken,
		AuthType:  "bearer",
		AuthToken: secretBearerToken,
		Headers:   map[string]string{"X-Custom-Auth": secretHeaderVal},
	})
	_, _ = store.CreateServer(ctx, u.ID, &cloud.Server{
		Name:      "basic-srv",
		Transport: "http",
		URL:       "https://basic.secret.test/mcp",
		AuthType:  "basic",
		AuthUser:  secretBasicUser,
		AuthPass:  secretBasicPass,
	})
	_, _ = store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		Kind:    "webhook",
		Format:  "slack",
		URL:     secretTenantWebhookURL,
		URLHost: "hooks.slack.com",
		Secret:  secretTenantWHSign,
		Enabled: true,
	})
	_ = store.RecordUsage(ctx, u.ID, srv1.ID, now, 9000, 10, 1, 500)
	_ = store.RecordKeyUsage(ctx, apiKey.ID, u.ID, now, cloud.KeyUsageDelta{RateLimited: 1500, WrongTenant: 15})
	al, _ := store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: u.ID, Rule: string(alerts.RuleQuota80),
		Subject: u.ID, PeriodKey: "2026-12", State: string(alerts.StateFiring),
		Value: 9000, Threshold: 8000, FirstFiredAt: now, LastSeenAt: now,
	})
	_, _ = store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
		AlertID: al.ID, Channel: "ch_internal", Event: "firing", Status: "sent",
		Attempt: 1, NextAttemptAt: now, HTTPStatus: 200, CreatedAt: now, UpdatedAt: now,
	})

	gwSnap = gatewayHealthSnapshot{
		AsOf:           now.Format(time.RFC3339),
		TenantBackends: 1,
		Servers: []gatewayServerHealth{
			{UserID: u.ID, ServerID: srv1.ID, Server: "bearer-srv", Breaker: "open", Requests5m: 20, Errors5xx5m: 20},
		},
	}

	forbidden := []string{
		plainKey,
		apiKey.KeyHash,
		"key_hash",
		secretBearerToken,
		secretBasicUser,
		secretBasicPass,
		secretHeaderVal,
		secretURLPathToken,
		"urlpass",
		secretTenantWebhookURL,
		"TENANTSECRETWEBHOOK7766",
		secretTenantWHSign,
		secretOpWebhookURL,
		"OPERATORSECRETWEBHOOK7788",
		sess.ID,
		testOperatorKey,
		secretReload,
	}
	longKeyRe := regexp.MustCompile(`mgk_[A-Za-z0-9]{5,}`)

	endpoints := []string{
		"/api/v1/operator/summary",
		"/api/v1/operator/tenants",
		"/api/v1/operator/tenants/" + u.ID,
		"/api/v1/operator/tenants/u_missing",
		"/api/v1/operator/health",
		"/api/v1/operator/alerts",
		"/api/v1/operator/abuse",
	}

	for _, ep := range endpoints {
		t.Run("GET "+ep, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, ep, nil)
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sess.ID})
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)

			ccVals := rr.Header().Values("Cache-Control")
			if len(ccVals) != 1 || ccVals[0] != "no-store" {
				t.Errorf("Cache-Control values = %v, want [no-store]", ccVals)
			}
			body := rr.Body.String()
			for _, secret := range forbidden {
				if strings.Contains(body, secret) {
					t.Errorf("endpoint %s leaked forbidden string %q in body: %s", ep, secret, body)
				}
			}
			if m := longKeyRe.FindString(body); m != "" {
				t.Errorf("endpoint %s leaked mgk_ key longer than 8-char prefix: %q", ep, m)
			}
		})
	}

	// Verify logs also contain no secrets.
	logs := logBuf.String()
	for _, secret := range forbidden {
		if secret == "key_hash" {
			continue
		}
		if strings.Contains(logs, secret) {
			t.Errorf("logs leaked secret %q: %s", secret, logs)
		}
	}

	// Verify /operator renders the D17 HTML page with no-store and no operator write endpoints exist.
	t.Run("GET /operator serves HTML with no-store", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/operator", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sess.ID})
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%q", rr.Code, rr.Body.String())
		}
		if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("Content-Type = %q, want text/html", ct)
		}
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
	})

	t.Run("no operator write endpoints", func(t *testing.T) {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			req := httptest.NewRequest(method, "/api/v1/operator/tenants/"+u.ID, nil)
			req.Header.Set("X-API-Key", testOperatorKey)
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusNotFound {
				t.Errorf("%s /api/v1/operator/tenants/%s status = %d, want 404 or 405", method, u.ID, rr.Code)
			}
			if got := rr.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("%s Cache-Control = %q, want no-store", method, got)
			}
		}
	})
}
