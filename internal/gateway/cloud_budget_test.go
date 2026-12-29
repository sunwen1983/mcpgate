package gateway_test

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

func postWithHeadersFull(t *testing.T, url, apiKey, body string, extra map[string]string) (int, http.Header, backend.Response) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Clone(), parseRPC(t, data)
}

func TestCloudBudgetRequestCapWarnDenyWinsOverPolicyAllowAndReceipts(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newCloudFixture(t, opts)

	userID, plainKey := f.addUser(t, 6001, "budget-user")
	f.addServer(t, userID, "ops", "http://fake-budget", "read_logs", "delete_db")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	ctx := context.Background()
	keys, err := f.store.KeysForUser(ctx, userID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("KeysForUser = (%v, %v)", keys, err)
	}
	keyID := keys[0].ID

	// Policy explicitly ALLOWS read_* and denies delete_*.
	if _, err := f.store.UpdateAPIKeyPolicy(ctx, userID, keyID, cloud.ToolPolicy{
		AllowedTools: []string{"read_*"},
		DeniedTools:  []string{"delete_*"},
	}); err != nil {
		t.Fatalf("UpdateAPIKeyPolicy: %v", err)
	}
	// Budget cap: 5 daily requests. Calls 1..3 ok, calls 4..5 warn (>=80%), call 6 hard deny.
	if _, err := f.store.UpdateAPIKeyBudget(ctx, userID, keyID, cloud.KeyBudget{
		DailyRequestCap: 5,
	}); err != nil {
		t.Fatalf("UpdateAPIKeyBudget: %v", err)
	}

	endpoint := f.srv.URL + "/mcp/" + userID + "/ops"
	fb := f.fakes["http://fake-budget"]
	callRead := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_logs","arguments":{}}}`

	// Calls 1..3: allowed without warning header.
	for i := 1; i <= 3; i++ {
		status, hdr, resp := postWithHeadersFull(t, endpoint, plainKey, callRead, nil)
		if status != http.StatusOK || resp.Error != nil {
			t.Fatalf("call %d = (%d, %+v), want 200 ok", i, status, resp)
		}
		if got := hdr.Get(gateway.BudgetWarningHeader); got != "" {
			t.Errorf("call %d unexpected warning header %q", i, got)
		}
	}

	// Call 4 (80%): allowed WITH warning header + budget_warn receipt.
	status, hdr, resp := postWithHeadersFull(t, endpoint, plainKey, callRead, nil)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("call 4 = (%d, %+v), want 200 ok", status, resp)
	}
	if got := hdr.Get(gateway.BudgetWarningHeader); !strings.Contains(got, "80.0%") {
		t.Errorf("call 4 %s = %q, want warning mentioning 80.0%%", gateway.BudgetWarningHeader, got)
	}
	if got := hdr.Get(gateway.BudgetStatusHeader); got != "warning" {
		t.Errorf("call 4 %s = %q, want warning", gateway.BudgetStatusHeader, got)
	}

	// Call 5 (100%): 5th allowed call succeeds with warning header.
	status, hdr, resp = postWithHeadersFull(t, endpoint, plainKey, callRead, nil)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("call 5 = (%d, %+v), want 200 ok", status, resp)
	}
	if got := hdr.Get(gateway.BudgetStatusHeader); got != "warning" {
		t.Errorf("call 5 %s = %q, want warning", gateway.BudgetStatusHeader, got)
	}
	if fb.Calls() != 5 {
		t.Fatalf("backend calls after 5 allowed = %d, want 5", fb.Calls())
	}

	// Call 6: budget hard deny WINS over explicit policy allow (read_*).
	status, hdr, resp = postWithHeadersFull(t, endpoint, plainKey, callRead, nil)
	if status != http.StatusTooManyRequests || resp.Error == nil || resp.Error.Code != gateway.JSONRPCErrorBudgetExceeded {
		t.Fatalf("call 6 = (%d, %+v), want 429 / %d", status, resp, gateway.JSONRPCErrorBudgetExceeded)
	}
	if !strings.Contains(resp.Error.Message, "budget exceeded") || !strings.Contains(resp.Error.Message, "daily_requests") {
		t.Errorf("budget deny message = %q, want budget exceeded + daily_requests", resp.Error.Message)
	}
	if got := hdr.Get(gateway.BudgetStatusHeader); got != "exceeded" {
		t.Errorf("call 6 %s = %q, want exceeded", gateway.BudgetStatusHeader, got)
	}
	if fb.Calls() != 5 {
		t.Fatalf("budget-denied call reached backend! calls = %d, want 5", fb.Calls())
	}

	// Policy-denied tool still gets policy deny (-32003) and does not double-charge.
	status, _, resp = postWithHeadersFull(t, endpoint, plainKey,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_db","arguments":{}}}`, nil)
	if status != http.StatusForbidden || resp.Error == nil || resp.Error.Code != gateway.JSONRPCErrorPolicyDenied {
		t.Fatalf("delete_db = (%d, %+v), want 403 / %d", status, resp, gateway.JSONRPCErrorPolicyDenied)
	}

	// Receipt chain has 7 entries (3 allow, 2 budget_warn, 1 budget_deny, 1 deny) and verifies cleanly.
	receipts, err := f.store.ReceiptsForUser(ctx, userID, "", 20)
	if err != nil {
		t.Fatalf("ReceiptsForUser: %v", err)
	}
	if len(receipts) != 7 {
		t.Fatalf("receipt count = %d, want 7", len(receipts))
	}
	slices.Reverse(receipts)
	if err := cloud.VerifyReceiptChain(receipts); err != nil {
		t.Fatalf("VerifyReceiptChain: %v", err)
	}
	wantDecisions := []cloud.PolicyDecision{
		cloud.DecisionAllow,
		cloud.DecisionAllow,
		cloud.DecisionAllow,
		cloud.DecisionBudgetWarn,
		cloud.DecisionBudgetWarn,
		cloud.DecisionBudgetDeny,
		cloud.DecisionDeny,
	}
	for i, want := range wantDecisions {
		if receipts[i].Decision != want {
			t.Errorf("receipt[%d].Decision = %q, want %q", i, receipts[i].Decision, want)
		}
	}
}

func TestCloudBudgetPerToolCostCapAndUnconfiguredNoOp(t *testing.T) {
	now := time.Date(2026, 12, 29, 11, 0, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newCloudFixture(t, opts)

	userID, plainKey := f.addUser(t, 6002, "cost-user")
	f.addServer(t, userID, "tools", "http://fake-cost", "cheap", "expensive")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	ctx := context.Background()
	keys, err := f.store.KeysForUser(ctx, userID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("KeysForUser = (%v, %v)", keys, err)
	}
	keyID := keys[0].ID
	endpoint := f.srv.URL + "/mcp/" + userID + "/tools"

	// Without budget configured: no warning/status headers and no budget spend recorded.
	status, hdr, resp := postWithHeadersFull(t, endpoint, plainKey,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"expensive","arguments":{}}}`, nil)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("unconfigured call = (%d, %+v), want 200 ok", status, resp)
	}
	if hdr.Get(gateway.BudgetWarningHeader) != "" || hdr.Get(gateway.BudgetStatusHeader) != "" {
		t.Fatalf("unconfigured key emitted budget headers: warn=%q status=%q",
			hdr.Get(gateway.BudgetWarningHeader), hdr.Get(gateway.BudgetStatusHeader))
	}
	sp0, err := f.store.KeyBudgetSpend(ctx, keyID, now)
	if err != nil {
		t.Fatalf("KeyBudgetSpend: %v", err)
	}
	if sp0.DayRequests != 0 || sp0.DayCostMicros != 0 {
		t.Fatalf("unconfigured key recorded budget spend: %+v", sp0)
	}

	// Configure per-tool cost cap: $1.00/day, expensive=$0.45, cheap=$0.01.
	if _, err := f.store.UpdateAPIKeyBudget(ctx, userID, keyID, cloud.KeyBudget{
		DailyCostCapUSD: 1.00,
		ToolCosts: map[string]float64{
			"expensive": 0.45,
			"cheap":     0.01,
		},
	}); err != nil {
		t.Fatalf("UpdateAPIKeyBudget: %v", err)
	}

	callExp := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"expensive","arguments":{}}}`
	// Call 1: $0.45 (45%) -> ok, no warning.
	status, hdr, resp = postWithHeadersFull(t, endpoint, plainKey, callExp, nil)
	if status != http.StatusOK || resp.Error != nil || hdr.Get(gateway.BudgetWarningHeader) != "" {
		t.Fatalf("exp 1 = (%d, warn=%q, %+v), want 200 without warn", status, hdr.Get(gateway.BudgetWarningHeader), resp)
	}
	// Call 2: $0.90 (90%) -> ok WITH warning header.
	status, hdr, resp = postWithHeadersFull(t, endpoint, plainKey, callExp, nil)
	if status != http.StatusOK || resp.Error != nil || hdr.Get(gateway.BudgetStatusHeader) != "warning" {
		t.Fatalf("exp 2 = (%d, status=%q, %+v), want 200 with warning", status, hdr.Get(gateway.BudgetStatusHeader), resp)
	}
	// Call 3: $0.90 + $0.45 = $1.35 > $1.00 -> hard deny (-32005).
	status, _, resp = postWithHeadersFull(t, endpoint, plainKey, callExp, nil)
	if status != http.StatusTooManyRequests || resp.Error == nil || resp.Error.Code != gateway.JSONRPCErrorBudgetExceeded {
		t.Fatalf("exp 3 = (%d, %+v), want 429 / %d", status, resp, gateway.JSONRPCErrorBudgetExceeded)
	}
	// Cheap tool ($0.01 -> $0.91 <= $1.00) is still allowed (with warning)!
	status, hdr, resp = postWithHeadersFull(t, endpoint, plainKey,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cheap","arguments":{}}}`, nil)
	if status != http.StatusOK || resp.Error != nil || hdr.Get(gateway.BudgetStatusHeader) != "warning" {
		t.Fatalf("cheap = (%d, status=%q, %+v), want 200 with warning", status, hdr.Get(gateway.BudgetStatusHeader), resp)
	}
}
