package main

import (
	"bytes"
	"context"
	"errors"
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

func doOperatorPageGet(t *testing.T, srv *Server, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/operator", nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr
}

// Acceptance 1: Allowlisted session renders all §3.1 panels in order with seeded data.
func TestOperatorPage_RendersAllPanelsAndSeededData(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	snapAsOf := now.Add(-15 * time.Second).Format(time.RFC3339)
	lastOK := now.Add(-2 * time.Minute).Format(time.RFC3339)

	var gwSnap gatewayHealthSnapshot
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Tenant-Reload-Secret") != "reload-secret-d17" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, gwSnap)
	}))
	defer gw.Close()

	store, srv, _ := newOperatorAPITestServer(t, now, gw.URL, "reload-secret-d17", "")
	ctx := context.Background()

	_, opCookie := createUserSessionCookie(t, store, now, testOperatorGitHubID, "sunwen1983", now.Add(time.Hour))
	uWarn, err := store.CreateUser(ctx, 7101, "warn-tenant", "")
	if err != nil {
		t.Fatalf("CreateUser warn: %v", err)
	}
	uExhausted, err := store.CreateUser(ctx, 7102, "exhausted-tenant", "")
	if err != nil {
		t.Fatalf("CreateUser exhausted: %v", err)
	}
	uOK, err := store.CreateUser(ctx, 7103, "ok-tenant", "")
	if err != nil {
		t.Fatalf("CreateUser ok: %v", err)
	}

	srvBroken, err := store.CreateServer(ctx, uWarn.ID, &cloud.Server{
		Name:      "broken-api",
		Transport: "http",
		URL:       "https://user:pass@broken.acme.test:8443/secret/path?tok=123",
	})
	if err != nil {
		t.Fatalf("CreateServer broken: %v", err)
	}
	srvFlaky, err := store.CreateServer(ctx, uExhausted.ID, &cloud.Server{
		Name:      "flaky-api",
		Transport: "http",
		URL:       "https://flaky.acme.test/mcp",
	})
	if err != nil {
		t.Fatalf("CreateServer flaky: %v", err)
	}
	srvHealthy, err := store.CreateServer(ctx, uOK.ID, &cloud.Server{
		Name:      "healthy-api",
		Transport: "http",
		URL:       "https://healthy.acme.test/mcp",
	})
	if err != nil {
		t.Fatalf("CreateServer healthy: %v", err)
	}
	srvDemo, err := store.CreateServer(ctx, uOK.ID, &cloud.Server{
		Name:      demoServerName,
		Transport: "http",
		URL:       "http://127.0.0.1:9000/echo",
	})
	if err != nil {
		t.Fatalf("CreateServer demo: %v", err)
	}

	// Put demo-echo LAST in snapshot to verify pinning at top of Backend health table.
	gwSnap = gatewayHealthSnapshot{
		AsOf:           snapAsOf,
		TenantBackends: 4,
		Servers: []gatewayServerHealth{
			{UserID: uWarn.ID, ServerID: srvBroken.ID, Server: "broken-api", Breaker: "open", Requests5m: 30, Errors5xx5m: 25, LastSuccessAt: &lastOK},
			{UserID: uExhausted.ID, ServerID: srvFlaky.ID, Server: "flaky-api", Breaker: "half-open", Requests5m: 10, Errors5xx5m: 4},
			{UserID: uOK.ID, ServerID: srvHealthy.ID, Server: "healthy-api", Breaker: "closed", Requests5m: 50, Errors5xx5m: 0, LastSuccessAt: &lastOK},
			{UserID: uOK.ID, ServerID: srvDemo.ID, Server: demoServerName, Breaker: "closed", Requests5m: 20, Errors5xx5m: 0, LastSuccessAt: &lastOK},
		},
	}

	_, kWarn, _ := store.CreateAPIKey(ctx, uWarn.ID, "warn-bot-key")
	_, kProbe, _ := store.CreateAPIKey(ctx, uOK.ID, "probe-key")
	_ = store.TouchKey(ctx, kWarn.ID, now.Add(-10*time.Minute))

	yesterday := now.AddDate(0, 0, -1)
	oldUsageDay := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	oldKeyDay := time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC)

	// Usage rows (month + oldest day for retention).
	_ = store.RecordUsageDelta(ctx, uWarn.ID, srvBroken.ID, now, cloud.UsageDelta{Calls: 500, Errors: 50, Http5xx: 25, TotalMS: 10000})
	_ = store.RecordUsageDelta(ctx, uWarn.ID, srvBroken.ID, yesterday, cloud.UsageDelta{Calls: 8000, Errors: 375, Http5xx: 100, TotalMS: 80000})
	_ = store.RecordUsageDelta(ctx, uExhausted.ID, srvFlaky.ID, yesterday, cloud.UsageDelta{Calls: 10000, Errors: 100, Http5xx: 20, TotalMS: 50000})
	_ = store.RecordUsageDelta(ctx, uOK.ID, srvHealthy.ID, now, cloud.UsageDelta{Calls: 500, Errors: 0, Http5xx: 0, TotalMS: 5000})
	_ = store.RecordUsageDelta(ctx, uOK.ID, srvHealthy.ID, oldUsageDay, cloud.UsageDelta{Calls: 10, Errors: 0, Http5xx: 0, TotalMS: 100})

	// Key abuse candidates today + older key_usage_daily row for retention.
	_ = store.RecordKeyUsage(ctx, kWarn.ID, uWarn.ID, now, cloud.KeyUsageDelta{RateLimited: 1250, WrongTenant: 0})
	_ = store.RecordKeyUsage(ctx, kProbe.ID, uOK.ID, now, cloud.KeyUsageDelta{RateLimited: 0, WrongTenant: 14})
	_ = store.RecordKeyUsage(ctx, kProbe.ID, uOK.ID, oldKeyDay, cloud.KeyUsageDelta{Calls: 3})

	// Alerts (tenant + operator) and deliveries (including a failed delivery).
	alTenant, _ := store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: uWarn.ID, Rule: string(alerts.RuleQuota80),
		Subject: uWarn.ID, PeriodKey: "2026-12", State: string(alerts.StateFiring),
		Value: 8500, Threshold: 8000, FirstFiredAt: now.Add(-2 * time.Hour), LastSeenAt: now.Add(-10 * time.Minute),
	})
	_, _ = store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
		AlertID: alTenant.ID, Channel: "ch_hidden_01", Event: "firing", Status: "failed",
		Attempt: 4, NextAttemptAt: now, HTTPStatus: 500, ErrorClass: "http_5xx", CreatedAt: now, UpdatedAt: now,
	})
	_, _ = store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeOperator), UserID: "", Rule: string(alerts.RuleGateway5xxRate),
		Subject: alerts.SubjectGlobal, PeriodKey: "ep1", State: string(alerts.StateResolved),
		Value: 18, Threshold: 10, FirstFiredAt: now.Add(-30 * time.Minute), LastSeenAt: now.Add(-5 * time.Minute),
	})

	// Prune job run record.
	pruneAt := time.Date(2026, 12, 15, 0, 5, 0, 0, time.UTC)
	if err := store.UpsertJobRun(ctx, &cloud.JobRun{
		Job:        "prune_daily",
		LastRunAt:  pruneAt,
		LastResult: "ok",
		Detail:     "usage_daily=12 key_usage_daily=4",
	}); err != nil {
		t.Fatalf("UpsertJobRun: %v", err)
	}

	rr := doOperatorPageGet(t, srv, opCookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /operator status = %d, want 200; body=%q", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}

	body := rr.Body.String()
	if strings.Contains(body, "ZgotmplZ") {
		t.Fatalf("HTML contains ZgotmplZ escaping sentinel")
	}

	// Verify all 8 §3.1 section headings exist in the required order.
	headings := []string{
		"<h2>Summary</h2>",
		"<h2>Tenants table</h2>",
		"<h2>Quota exhaustion</h2>",
		"<h2>Backend health</h2>",
		"<h2>Error rates</h2>",
		"<h2>Key abuse</h2>",
		"<h2>Alerts</h2>",
		"<h2>Retention</h2>",
	}
	prevIdx := -1
	for _, h := range headings {
		idx := strings.Index(body, h)
		if idx < 0 {
			t.Fatalf("missing section heading %q", h)
		}
		if idx <= prevIdx {
			t.Errorf("heading %q out of order (idx=%d <= prev=%d)", h, idx, prevIdx)
		}
		prevIdx = idx
	}

	// Verify seeded tenant row & key panel contents.
	for _, want := range []string{
		// Tenants table
		uWarn.ID,
		"warn-tenant",
		"8,500",
		"85.0%",
		"exhausted-tenant",
		"10,000",
		"100.0%",
		// Summary numbers (4 users including operator, 19,000 month calls, 1,000 today calls, 15s snapshot age)
		"19,000",
		"1,000",
		"15s",
		// Backend health: host only, demo-echo + broken-api + flaky-api
		demoServerName,
		"127.0.0.1:9000",
		"broken-api",
		"broken.acme.test:8443",
		"flaky-api",
		"flaky.acme.test",
		// Error rates: 29 / 110 = 26.4%, 1h explicitly unavailable, month error % for warn-tenant (425/8500 = 5.0%)
		"26.4%",
		"unavailable",
		"5.0%",
		// Key abuse
		kWarn.ID,
		"warn-bot-key",
		"1,250",
		kProbe.ID,
		"probe-key",
		"14",
		// Alerts (tenant + operator + failed delivery)
		"quota_80",
		"gateway_5xx_rate",
		"failed",
		// Retention
		"2026-10-05",
		"2026-10-12",
		"2026-12-15 00:05 UTC",
		"usage_daily=12 key_usage_daily=4",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("operator HTML missing expected content %q", want)
		}
	}

	// Verify demo-echo appears before broken-api inside the Backend health section.
	healthStart := strings.Index(body, "<h2>Backend health</h2>")
	errorRatesStart := strings.Index(body, "<h2>Error rates</h2>")
	healthSection := body[healthStart:errorRatesStart]
	demoIdx := strings.Index(healthSection, demoServerName)
	brokenIdx := strings.Index(healthSection, "broken-api")
	if demoIdx < 0 || brokenIdx < 0 || demoIdx >= brokenIdx {
		t.Errorf("expected demo-echo pinned before broken-api in Backend health section (demoIdx=%d, brokenIdx=%d)", demoIdx, brokenIdx)
	}
	// Healthy non-demo server should not appear in unhealthy Backend health rows.
	if strings.Contains(healthSection, "healthy-api") {
		t.Errorf("healthy non-demo server healthy-api should not be listed in unhealthy Backend health table")
	}

	// Verify upstream path/query/userinfo never leaked.
	for _, leaked := range []string{"/secret/path", "tok=123", "user:pass", "ch_hidden_01"} {
		if strings.Contains(body, leaked) {
			t.Errorf("operator HTML leaked %q", leaked)
		}
	}
}

// Acceptance 2: Same secret-absence assertions as Slice D16 on the HTML body and logs.
func TestOperatorPage_SecretHygiene(t *testing.T) {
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

	rr := doOperatorPageGet(t, srv, &http.Cookie{Name: sessionCookieName, Value: sess.ID})
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /operator status = %d, want 200; body=%q", rr.Code, rr.Body.String())
	}
	if ccVals := rr.Header().Values("Cache-Control"); len(ccVals) != 1 || ccVals[0] != "no-store" {
		t.Errorf("Cache-Control = %v, want [no-store]", ccVals)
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
		"ch_internal",
	}
	longKeyRe := regexp.MustCompile(`mgk_[A-Za-z0-9]{5,}`)

	body := rr.Body.String()
	for _, secret := range forbidden {
		if strings.Contains(body, secret) {
			t.Errorf("operator HTML leaked forbidden string %q", secret)
		}
	}
	if m := longKeyRe.FindString(body); m != "" {
		t.Errorf("operator HTML leaked mgk_ key longer than 8-char prefix: %q", m)
	}

	logs := logBuf.String()
	for _, secret := range forbidden {
		if secret == "key_hash" {
			continue
		}
		if strings.Contains(logs, secret) {
			t.Errorf("logs leaked secret %q: %s", secret, logs)
		}
	}
}

// Acceptance 3: No external script/style/href URLs and no JavaScript in /operator.
func TestOperatorPage_NoExternalURLsOrJS(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	store := cloud.NewMemStore(testEncKey)
	srv := NewServer(store, Options{
		Now:               func() time.Time { return now },
		PruneInterval:     -1,
		AlertInterval:     -1,
		OperatorKey:       testOperatorKey,
		OperatorGitHubIDs: fmt.Sprintf("%d", testOperatorGitHubID),
		PublicBaseURL:     "https://mcpgate.fly.dev",
	})
	_, opCookie := createUserSessionCookie(t, store, now, testOperatorGitHubID, "sunwen1983", now.Add(time.Hour))

	rr := doOperatorPageGet(t, srv, opCookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /operator status = %d, want 200", rr.Code)
	}

	body := rr.Body.String()
	extAttrRe := regexp.MustCompile(`(?i)\b(?:src|href)\s*=\s*["']?https?://`)
	if m := extAttrRe.FindString(body); m != "" {
		t.Errorf("operator HTML contains external src/href URL: %q", m)
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Errorf("operator HTML must contain no JavaScript (<script> tag found)")
	}
}

// Acceptance 5: Template escaping for server, tenant, key, and alert names containing <script>.
func TestOperatorPage_TemplateEscaping(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	xssLogin := `<script>alert("user")</script>`
	xssServer := `<script>alert("srv")</script>`
	xssKey := `<script>alert("key")</script>`
	xssSubject := `<script>alert("alert")</script>`

	var gwSnap gatewayHealthSnapshot
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, gwSnap)
	}))
	defer gw.Close()

	store, srv, _ := newOperatorAPITestServer(t, now, gw.URL, "reload-secret", "")
	ctx := context.Background()

	_, opCookie := createUserSessionCookie(t, store, now, testOperatorGitHubID, "sunwen1983", now.Add(time.Hour))
	uXSS, _ := store.CreateUser(ctx, 7201, xssLogin, "")
	sXSS, _ := store.CreateServer(ctx, uXSS.ID, &cloud.Server{
		Name:      xssServer,
		Transport: "http",
		URL:       "https://xss.example.test/mcp",
	})
	_, kXSS, _ := store.CreateAPIKey(ctx, uXSS.ID, xssKey)
	_ = store.RecordUsage(ctx, uXSS.ID, sXSS.ID, now, 8500, 0, 10, 1000)
	_ = store.RecordKeyUsage(ctx, kXSS.ID, uXSS.ID, now, cloud.KeyUsageDelta{RateLimited: 1500})
	_, _ = store.UpsertAlert(ctx, &cloud.Alert{
		Scope: string(alerts.ScopeTenant), UserID: uXSS.ID, Rule: string(alerts.RuleBackendDown),
		Subject: xssSubject, PeriodKey: "ep1", State: string(alerts.StateFiring),
		Value: 1, Threshold: 1, FirstFiredAt: now, LastSeenAt: now,
	})
	gwSnap = gatewayHealthSnapshot{
		AsOf:           now.Format(time.RFC3339),
		TenantBackends: 1,
		Servers: []gatewayServerHealth{
			{UserID: uXSS.ID, ServerID: sXSS.ID, Server: xssServer, Breaker: "open", Requests5m: 20, Errors5xx5m: 20},
		},
	}

	rr := doOperatorPageGet(t, srv, opCookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /operator status = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	if strings.Contains(body, "<script>") {
		t.Fatalf("operator HTML failed to escape <script> tag")
	}
	for _, wantEscaped := range []string{
		`&lt;script&gt;alert(&#34;user&#34;)&lt;/script&gt;`,
		`&lt;script&gt;alert(&#34;srv&#34;)&lt;/script&gt;`,
		`&lt;script&gt;alert(&#34;key&#34;)&lt;/script&gt;`,
		`&lt;script&gt;alert(&#34;alert&#34;)&lt;/script&gt;`,
	} {
		if !strings.Contains(body, wantEscaped) {
			t.Errorf("operator HTML missing escaped value %q", wantEscaped)
		}
	}
}

// Gateway unreachable + empty retention + day-1 quota projection edge cases.
func TestOperatorPage_GatewayUnreachableEmptyRetentionAndDay1(t *testing.T) {
	// Day 1 of month -> linear projection must be "—".
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	store, srv, _ := newOperatorAPITestServer(t, now, "http://127.0.0.1:1/unreachable", "reload-secret", "")
	ctx := context.Background()

	_, opCookie := createUserSessionCookie(t, store, now, testOperatorGitHubID, "sunwen1983", now.Add(time.Hour))
	uDay1, _ := store.CreateUser(ctx, 7301, "day1-warn-user", "")
	_ = store.RecordUsage(ctx, uDay1.ID, "s_day1", now, 8500, 0, 0, 1000)

	rr := doOperatorPageGet(t, srv, opCookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /operator status = %d, want 200 (gateway unreachable must not 500); body=%q", rr.Code, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}

	body := rr.Body.String()
	if !strings.Contains(body, "unknown") {
		t.Errorf("expected unknown gateway state when gateway is unreachable")
	}
	// Quota exhaustion section must show day1-warn-user with "—" projection on day 1.
	quotaStart := strings.Index(body, "<h2>Quota exhaustion</h2>")
	healthStart := strings.Index(body, "<h2>Backend health</h2>")
	if quotaStart < 0 || healthStart < 0 || quotaStart >= healthStart {
		t.Fatalf("missing Quota exhaustion / Backend health sections")
	}
	quotaSection := body[quotaStart:healthStart]
	if !strings.Contains(quotaSection, "day1-warn-user") {
		t.Errorf("Quota exhaustion section missing day1-warn-user")
	}
	if !strings.Contains(quotaSection, "—") {
		t.Errorf("Quota exhaustion section on day 1 should render — for projected exhaustion")
	}

	// Retention section with no prune run and no key_usage_daily rows.
	retStart := strings.Index(body, "<h2>Retention</h2>")
	if retStart < 0 {
		t.Fatalf("missing Retention section")
	}
	retSection := body[retStart:]
	if !strings.Contains(retSection, "never") {
		t.Errorf("Retention section should render 'never' when prune_daily has never run")
	}
	if !strings.Contains(retSection, "no data") {
		t.Errorf("Retention section should render 'no data' when key_usage_daily has no rows")
	}
}

type failingOperatorPageStore struct {
	cloud.Store
	allUsersErr error
}

func (f *failingOperatorPageStore) AllUsers(ctx context.Context) ([]*cloud.User, error) {
	if f.allUsersErr != nil {
		return nil, f.allUsersErr
	}
	return f.Store.AllUsers(ctx)
}

func TestOperatorPage_StoreErrorReturnsGeneric500(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	base := cloud.NewMemStore(testEncKey)
	_, opCookie := createUserSessionCookie(t, base, now, testOperatorGitHubID, "sunwen1983", now.Add(time.Hour))

	store := &failingOperatorPageStore{
		Store:       base,
		allUsersErr: errors.New("sqlite internal error at /var/lib/mcpgate/cloud.db"),
	}
	logBuf := &bytes.Buffer{}
	srv := NewServer(store, Options{
		Logger:            slog.New(slog.NewJSONHandler(logBuf, nil)),
		Now:               func() time.Time { return now },
		PruneInterval:     -1,
		AlertInterval:     -1,
		OperatorGitHubIDs: fmt.Sprintf("%d", testOperatorGitHubID),
	})

	rr := doOperatorPageGet(t, srv, opCookie)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%q", rr.Code, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	if strings.Contains(rr.Body.String(), "/var/lib/mcpgate") || strings.Contains(rr.Body.String(), "sqlite") {
		t.Errorf("500 response leaked internal error details: %q", rr.Body.String())
	}
}

func TestOperatorPage_ProjectedExhaustion(t *testing.T) {
	cases := []struct {
		name  string
		used  int64
		quota int64
		now   time.Time
		want  string
	}{
		{
			name:  "zero used",
			used:  0,
			quota: 10000,
			now:   time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC),
			want:  "—",
		},
		{
			name:  "day 1 of month",
			used:  8500,
			quota: 10000,
			now:   time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC),
			want:  "—",
		},
		{
			name:  "85 percent on day 15",
			used:  8500,
			quota: 10000,
			now:   time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC),
			want:  "2026-12-18 UTC",
		},
		{
			name:  "already exhausted",
			used:  10000,
			quota: 10000,
			now:   time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC),
			want:  "exhausted",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatProjectedExhaustion(tc.used, tc.quota, tc.now); got != tc.want {
				t.Errorf("formatProjectedExhaustion(%d, %d, %s) = %q, want %q", tc.used, tc.quota, tc.now.Format(time.RFC3339), got, tc.want)
			}
		})
	}
}
