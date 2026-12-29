package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

func TestBudgetAPIAuthTenantIsolationValidationAndProjection(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	uA, cookieA := f.createSessionCookie(t, 7401, "alice")
	uB, _ := f.createSessionCookie(t, 7402, "bob")

	ctx := context.Background()
	_, keyA, err := f.store.CreateAPIKey(ctx, uA.ID, "alice-agent")
	if err != nil {
		t.Fatalf("CreateAPIKey A: %v", err)
	}
	_, keyB, err := f.store.CreateAPIKey(ctx, uB.ID, "bob-agent")
	if err != nil {
		t.Fatalf("CreateAPIKey B: %v", err)
	}

	// Unauthenticated requests get 401.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/keys/" + keyA.ID + "/budget", ""},
		{http.MethodPut, "/api/v1/keys/" + keyA.ID + "/budget", `{"daily_request_cap":10}`},
		{http.MethodGet, "/api/v1/budgets", ""},
	} {
		rr := doReq(f.srv, tc.method, tc.path, tc.body)
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("unauth %s %s = %d, want 401", tc.method, tc.path, rr.Code)
		}
	}

	// Cross-tenant GET/PUT budget returns 404.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/keys/"+keyB.ID+"/budget", "", cookieA); rr.Code != http.StatusNotFound {
		t.Errorf("cross-tenant GET budget = %d, want 404", rr.Code)
	}
	if rr := doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyB.ID+"/budget", `{"daily_request_cap":10}`, cookieA); rr.Code != http.StatusNotFound {
		t.Errorf("cross-tenant PUT budget = %d, want 404", rr.Code)
	}

	// Invalid budget returns 400.
	if rr := doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyA.ID+"/budget", `{"daily_cost_cap_usd":-5}`, cookieA); rr.Code != http.StatusBadRequest {
		t.Errorf("negative cost cap PUT = %d, want 400; body=%q", rr.Code, rr.Body.String())
	}
	if rr := doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyA.ID+"/budget", `{"tool_costs":{"[bad":0.01}}`, cookieA); rr.Code != http.StatusBadRequest {
		t.Errorf("invalid glob PUT = %d, want 400; body=%q", rr.Code, rr.Body.String())
	}

	// Default budget is unconfigured with documented $0.001 fallback estimate.
	rr := doReq(f.srv, http.MethodGet, "/api/v1/keys/"+keyA.ID+"/budget", "", cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET default budget = %d, body=%q", rr.Code, rr.Body.String())
	}
	var defResp keyBudgetResponseDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &defResp); err != nil {
		t.Fatalf("decode default budget: %v", err)
	}
	if defResp.Projection.Configured || defResp.Projection.Status != "unconfigured" || defResp.EffectiveDefaultToolCostUSD != cloud.DefaultToolCostUSD {
		t.Fatalf("default budget resp = %+v", defResp)
	}

	// Configure $10/day cost cap + seed $5 spend at 06:00 UTC -> projected exhaustion 12:00 UTC.
	putBody := `{"daily_cost_cap_usd":10,"tool_costs":{"web_search":0.05}}`
	rr = doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyA.ID+"/budget", putBody, cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT budget = %d, body=%q", rr.Code, rr.Body.String())
	}
	if err := f.store.RecordKeyBudgetSpend(ctx, keyA.ID, uA.ID, f.now, 100, 5_000_000); err != nil {
		t.Fatalf("RecordKeyBudgetSpend: %v", err)
	}

	rr = doReq(f.srv, http.MethodGet, "/api/v1/keys/"+keyA.ID+"/budget", "", cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET budget = %d, body=%q", rr.Code, rr.Body.String())
	}
	var got keyBudgetResponseDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode budget: %v", err)
	}
	wantExh := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	if !got.Projection.Configured || got.Projection.Status != "ok" || got.Projection.MaxPercentUsed != 50.0 {
		t.Fatalf("projection = %+v", got.Projection)
	}
	if got.Projection.ProjectedExhaustionAt == nil || !got.Projection.ProjectedExhaustionAt.Equal(wantExh) || !got.Projection.ExhaustsBeforeReset {
		t.Fatalf("projected exhaustion = (%v, beforeReset=%v), want (%v, true)",
			got.Projection.ProjectedExhaustionAt, got.Projection.ExhaustsBeforeReset, wantExh)
	}
	if got.Spend.DayCostUSD != 5.0 || got.Spend.DayRequests != 100 {
		t.Fatalf("spend = %+v, want 100 reqs / $5", got.Spend)
	}

	// GET /api/v1/budgets returns only Alice's keys.
	listRR := doReq(f.srv, http.MethodGet, "/api/v1/budgets", "", cookieA)
	if listRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/budgets = %d, body=%q", listRR.Code, listRR.Body.String())
	}
	if strings.Contains(listRR.Body.String(), keyB.ID) {
		t.Fatal("GET /api/v1/budgets leaked another tenant's key")
	}
	var listResp budgetsListResponseDTO
	if err := json.Unmarshal(listRR.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode budgets list: %v", err)
	}
	if len(listResp.Budgets) != 1 || listResp.Budgets[0].KeyID != keyA.ID {
		t.Fatalf("budgets list = %+v", listResp)
	}
}

func TestEndToEndBudgetThroughCloudProxyAndGatewayWithSQLite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "costgate_e2e.db")
	store, err := cloud.Open(dbPath, testEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	var backendCalls int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`)
	}))
	t.Cleanup(upstream.Close)

	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	gw, err := gateway.NewCloud(
		&config.Config{Listen: ":0", DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100}},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		"",
		store,
		gateway.CloudOptions{
			TenantReloadSecret:     "reload-cg",
			ReloadPollInterval:     -1,
			AllowLoopbackUpstreams: true,
			Now:                    func() time.Time { return now },
		},
	)
	if err != nil {
		t.Fatalf("gateway.NewCloud: %v", err)
	}
	t.Cleanup(gw.Close)
	gwSrv := httptest.NewServer(gw)
	t.Cleanup(gwSrv.Close)

	cp := NewServer(store, Options{
		GatewayPokeURL:     gwSrv.URL + "/admin/tenants/reload",
		GatewayProxyURL:    gwSrv.URL,
		TenantReloadSecret: "reload-cg",
		DemoServerURL:      upstream.URL,
		SSRFLookup:         fakeLookup,
		Now:                func() time.Time { return now },
		PruneInterval:      -1,
		AlertInterval:      -1,
	})
	cpSrv := httptest.NewServer(cp)
	t.Cleanup(cpSrv.Close)

	ctx := context.Background()
	u, err := store.CreateUser(ctx, 7410, "cg-owner", "")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := store.CreateSession(ctx, u.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: sess.ID}

	if rr := doReq(cp, http.MethodPost, "/api/v1/servers/demo", "", cookie); rr.Code != http.StatusCreated {
		t.Fatalf("create demo server = %d, body=%q", rr.Code, rr.Body.String())
	}
	keyRR := doReq(cp, http.MethodPost, "/api/v1/keys", `{"name":"cost-agent"}`, cookie)
	if keyRR.Code != http.StatusCreated {
		t.Fatalf("create key = %d, body=%q", keyRR.Code, keyRR.Body.String())
	}
	var createdKey struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if err := json.Unmarshal(keyRR.Body.Bytes(), &createdKey); err != nil {
		t.Fatal(err)
	}

	// Explicitly allow "echo" in tool policy, then set a $0.10 daily cost cap ($0.04/call).
	// Call 1: $0.04 (40%) -> 200 ok
	// Call 2: $0.08 (80%) -> 200 ok + warning header + budget_warn receipt
	// Call 3: $0.12 > $0.10 -> 429 hard deny (-32005) + budget_deny receipt (wins over policy allow!)
	if rr := doReq(cp, http.MethodPut, "/api/v1/keys/"+createdKey.ID+"/policy", `{"allowed_tools":["echo"]}`, cookie); rr.Code != http.StatusOK {
		t.Fatalf("PUT policy = %d", rr.Code)
	}
	if rr := doReq(cp, http.MethodPut, "/api/v1/keys/"+createdKey.ID+"/budget", `{"daily_cost_cap_usd":0.10,"tool_costs":{"echo":0.04}}`, cookie); rr.Code != http.StatusOK {
		t.Fatalf("PUT budget = %d, body=%q", rr.Code, rr.Body.String())
	}

	callEcho := func() (int, http.Header, string) {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`
		req, err := http.NewRequest(http.MethodPost, cpSrv.URL+"/mcp/"+u.ID+"/demo-echo", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", createdKey.Key)
		resp, err := cpSrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Clone(), string(raw)
	}

	code1, hdr1, _ := callEcho()
	if code1 != http.StatusOK || hdr1.Get(gateway.BudgetWarningHeader) != "" {
		t.Fatalf("call 1 = (%d, warn=%q), want 200 without warn", code1, hdr1.Get(gateway.BudgetWarningHeader))
	}
	code2, hdr2, _ := callEcho()
	if code2 != http.StatusOK || hdr2.Get(gateway.BudgetStatusHeader) != "warning" {
		t.Fatalf("call 2 = (%d, status=%q), want 200 with warning", code2, hdr2.Get(gateway.BudgetStatusHeader))
	}
	code3, _, body3 := callEcho()
	if code3 != http.StatusTooManyRequests || !strings.Contains(body3, "-32005") {
		t.Fatalf("call 3 = (%d, %q), want 429 with -32005", code3, body3)
	}
	if backendCalls != 2 {
		t.Fatalf("backendCalls = %d, want 2", backendCalls)
	}

	// Budget API reflects spend ($0.08 / $0.10 = 80%, status=warning, projected exhaustion = 10:00 UTC).
	bRR := doReq(cp, http.MethodGet, "/api/v1/keys/"+createdKey.ID+"/budget", "", cookie)
	if bRR.Code != http.StatusOK {
		t.Fatalf("GET budget = %d", bRR.Code)
	}
	var bResp keyBudgetResponseDTO
	if err := json.Unmarshal(bRR.Body.Bytes(), &bResp); err != nil {
		t.Fatal(err)
	}
	if bResp.Spend.DayRequests != 2 || bResp.Spend.DayCostUSD != 0.08 || bResp.Projection.Status != "warning" {
		t.Fatalf("budget API after calls = %+v", bResp)
	}

	// Receipts API verifies chain across allow, budget_warn, budget_deny.
	recRR := doReq(cp, http.MethodGet, "/api/v1/receipts", "", cookie)
	if recRR.Code != http.StatusOK {
		t.Fatalf("GET receipts = %d", recRR.Code)
	}
	var recResp receiptsResponseDTO
	if err := json.Unmarshal(recRR.Body.Bytes(), &recResp); err != nil {
		t.Fatal(err)
	}
	if !recResp.ChainValid || len(recResp.Receipts) != 3 {
		t.Fatalf("receipts = %+v, want chain_valid=true len=3", recResp)
	}
	// Newest-first: budget_deny, budget_warn, allow.
	if recResp.Receipts[0].Decision != "budget_deny" ||
		recResp.Receipts[1].Decision != "budget_warn" ||
		recResp.Receipts[2].Decision != "allow" {
		t.Fatalf("receipt decisions = [%s, %s, %s]",
			recResp.Receipts[0].Decision, recResp.Receipts[1].Decision, recResp.Receipts[2].Decision)
	}
	if strings.Contains(recRR.Body.String(), createdKey.Key) {
		t.Fatal("receipts response leaked plaintext API key")
	}
}

func TestDashboardBudgetCardProjectedExhaustionAndEditorForm(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 7420, "dash-budget-user")

	// Empty state (no keys).
	rrEmpty := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rrEmpty.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (empty) = %d, want 200", rrEmpty.Code)
	}
	_, budEmpty := extractSection(t, rrEmpty.Body.String(), "budgets")
	if !strings.Contains(budEmpty, `class="empty-state"`) {
		t.Errorf("empty budgets section missing empty-state:\n%s", budEmpty)
	}

	// Populated state: key with $10/day cost cap, $8.50 spent at 06:00 UTC (85% warning -> exhausts before reset).
	// Also append budget_warn and budget_deny receipts to verify badges in receipts section.
	ctx := context.Background()
	plainKey, key, err := f.store.CreateAPIKey(ctx, u.ID, "spend-agent")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if _, err := f.store.UpdateAPIKeyBudget(ctx, u.ID, key.ID, cloud.KeyBudget{
		DailyRequestCap: 100,
		DailyCostCapUSD: 10.00,
		ToolCosts:       map[string]float64{"web_search": 0.05},
	}); err != nil {
		t.Fatalf("UpdateAPIKeyBudget: %v", err)
	}
	// $8.50 spent in 6 hours -> remaining $1.50 -> (1.5/8.5)*6h = 1h03m32s -> 2026-12-29 07:03 UTC (before reset).
	if err := f.store.RecordKeyBudgetSpend(ctx, key.ID, u.ID, f.now, 50, 8_500_000); err != nil {
		t.Fatalf("RecordKeyBudgetSpend: %v", err)
	}
	if _, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: u.ID, KeyID: key.ID, Server: "srv", Tool: "web_search",
		Decision: cloud.DecisionBudgetWarn, Rule: "budget:daily_cost:$8.5000/$10.0000", Timestamp: f.now,
	}); err != nil {
		t.Fatalf("AppendReceipt warn: %v", err)
	}
	if _, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: u.ID, KeyID: key.ID, Server: "srv", Tool: "web_search",
		Decision: cloud.DecisionBudgetDeny, Rule: "budget:daily_cost:$10.0000/$10.0000", Timestamp: f.now.Add(time.Second),
	}); err != nil {
		t.Fatalf("AppendReceipt deny: %v", err)
	}

	rrPop := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rrPop.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (populated) = %d, want 200", rrPop.Code)
	}
	html := rrPop.Body.String()
	if strings.Contains(html, "ZgotmplZ") {
		t.Fatal("dashboard HTML contains ZgotmplZ escaping sentinel")
	}
	if strings.Contains(html, plainKey) || strings.Contains(html, key.KeyHash) {
		t.Fatal("dashboard HTML leaked API key secret or hash")
	}

	_, budHTML := extractSection(t, html, "budgets")
	for _, want := range []string{
		`data-budget-card-key-id="` + key.ID + `"`,
		"spend-agent",
		"85.0%",
		`class="quota-bar-fill quota-warning"`,
		`width: 85.0%`,
		"Projected exhaustion",
		"2026-12-29 07:03 UTC",
		`id="budgets-table"`,
		`id="budget-form"`,
		`onsubmit="saveKeyBudget(event)"`,
		`name="daily_request_cap"`,
		`name="monthly_request_cap"`,
		`name="daily_cost_cap_usd"`,
		`name="monthly_cost_cap_usd"`,
		`name="tool_costs"`,
		"web_search=0.05",
	} {
		if !strings.Contains(budHTML, want) {
			t.Errorf("budgets section missing %q:\n%s", want, budHTML)
		}
	}

	_, recHTML := extractSection(t, html, "receipts")
	for _, want := range []string{
		"budget_warn",
		"budget_deny",
		`class="health-badge health-degraded">budget_warn`,
		`class="health-badge health-down">budget_deny`,
	} {
		if !strings.Contains(recHTML, want) {
			t.Errorf("receipts section missing %q:\n%s", want, recHTML)
		}
	}
}
