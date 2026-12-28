package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

func tamperSQLiteReceipt(t *testing.T, dbPath, receiptID string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`UPDATE policy_receipts SET decision = 'allow' WHERE id = ?`, receiptID); err != nil {
		t.Fatalf("tamper UPDATE: %v", err)
	}
}

func TestPolicyAndReceiptsAPIAuthAndTenantIsolation(t *testing.T) {
	f := newTestFixture(t, true)
	uA, cookieA := f.createSessionCookie(t, 7101, "alice")
	uB, cookieB := f.createSessionCookie(t, 7102, "bob")

	ctx := context.Background()
	_, keyA, err := f.store.CreateAPIKey(ctx, uA.ID, "alice-key")
	if err != nil {
		t.Fatalf("CreateAPIKey A: %v", err)
	}
	_, keyB, err := f.store.CreateAPIKey(ctx, uB.ID, "bob-key")
	if err != nil {
		t.Fatalf("CreateAPIKey B: %v", err)
	}

	// Unauthenticated requests get 401.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/keys/" + keyA.ID + "/policy", ""},
		{http.MethodPut, "/api/v1/keys/" + keyA.ID + "/policy", `{"denied_tools":["*"]}`},
		{http.MethodGet, "/api/v1/receipts", ""},
	} {
		rr := doReq(f.srv, tc.method, tc.path, tc.body)
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("unauth %s %s = %d, want 401", tc.method, tc.path, rr.Code)
		}
	}

	// Default policy is empty arrays.
	rr := doReq(f.srv, http.MethodGet, "/api/v1/keys/"+keyA.ID+"/policy", "", cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET policy = %d, body=%q", rr.Code, rr.Body.String())
	}
	var pol policyDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &pol); err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	if pol.KeyID != keyA.ID || len(pol.AllowedTools) != 0 || len(pol.DeniedTools) != 0 || len(pol.ConfirmRequiredTools) != 0 {
		t.Fatalf("default policy = %+v, want empty lists for %q", pol, keyA.ID)
	}

	// Cross-tenant GET/PUT policy returns 404.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/keys/"+keyB.ID+"/policy", "", cookieA); rr.Code != http.StatusNotFound {
		t.Errorf("cross-tenant GET policy = %d, want 404", rr.Code)
	}
	if rr := doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyB.ID+"/policy", `{"denied_tools":["*"]}`, cookieA); rr.Code != http.StatusNotFound {
		t.Errorf("cross-tenant PUT policy = %d, want 404", rr.Code)
	}

	// Invalid glob returns 400.
	if rr := doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyA.ID+"/policy", `{"denied_tools":["[bad"]}`, cookieA); rr.Code != http.StatusBadRequest {
		t.Errorf("invalid glob PUT policy = %d, want 400; body=%q", rr.Code, rr.Body.String())
	}

	// Valid PUT persists policy.
	putBody := `{"allowed_tools":["read_*","deploy_*"],"denied_tools":["delete_*"],"confirm_required_tools":["deploy_*"]}`
	rr = doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyA.ID+"/policy", putBody, cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT policy = %d, body=%q", rr.Code, rr.Body.String())
	}
	var saved policyDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &saved); err != nil {
		t.Fatalf("decode saved policy: %v", err)
	}
	if !slices.Equal(saved.AllowedTools, []string{"read_*", "deploy_*"}) ||
		!slices.Equal(saved.DeniedTools, []string{"delete_*"}) ||
		!slices.Equal(saved.ConfirmRequiredTools, []string{"deploy_*"}) {
		t.Fatalf("saved policy = %+v", saved)
	}

	// Receipts endpoint returns only caller's receipts with chain_valid.
	if _, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: uA.ID, KeyID: keyA.ID, Server: "srv", Tool: "read_a",
		Decision: cloud.DecisionAllow, Rule: "allow:read_*", Timestamp: f.now,
	}); err != nil {
		t.Fatalf("AppendReceipt A: %v", err)
	}
	if _, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: uB.ID, KeyID: keyB.ID, Server: "srv", Tool: "bob_secret_tool",
		Decision: cloud.DecisionDeny, Rule: "deny:*", Timestamp: f.now,
	}); err != nil {
		t.Fatalf("AppendReceipt B: %v", err)
	}

	recRR := doReq(f.srv, http.MethodGet, "/api/v1/receipts", "", cookieA)
	if recRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/receipts = %d, body=%q", recRR.Code, recRR.Body.String())
	}
	if strings.Contains(recRR.Body.String(), "bob_secret_tool") {
		t.Fatal("GET /api/v1/receipts leaked another user's receipt")
	}
	var listResp receiptsResponseDTO
	if err := json.Unmarshal(recRR.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode receipts: %v", err)
	}
	if !listResp.ChainValid || len(listResp.Receipts) != 1 || listResp.Receipts[0].Tool != "read_a" {
		t.Fatalf("receipts response = %+v", listResp)
	}

	// Invalid limit returns 400.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/receipts?limit=9999", "", cookieB); rr.Code != http.StatusBadRequest {
		t.Errorf("invalid limit = %d, want 400", rr.Code)
	}

	// Verify full-chain tamper detection even when query window omits tampered row.
	tamperDBPath := filepath.Join(t.TempDir(), "window_tamper.db")
	sqlStore, err := cloud.Open(tamperDBPath, testEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	t.Cleanup(func() { _ = sqlStore.Close() })
	tu, err := sqlStore.CreateUser(ctx, 7199, "window-tamper", "")
	if err != nil {
		t.Fatal(err)
	}
	_, tk, err := sqlStore.CreateAPIKey(ctx, tu.ID, "k1")
	if err != nil {
		t.Fatal(err)
	}
	rOld, err := sqlStore.AppendReceipt(ctx, &cloud.Receipt{
		UserID: tu.ID, KeyID: tk.ID, Server: "srv", Tool: "delete_x",
		Decision: cloud.DecisionDeny, Rule: "deny:delete_*", Timestamp: f.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqlStore.AppendReceipt(ctx, &cloud.Receipt{
		UserID: tu.ID, KeyID: tk.ID, Server: "srv", Tool: "read_x",
		Decision: cloud.DecisionAllow, Rule: "default:allow", Timestamp: f.now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	// Re-open raw sqlite or verify via Store? Use sql.Open to tamper rOld directly.
	tamperSQLiteReceipt(t, tamperDBPath, rOld.ID)

	tsess, err := sqlStore.CreateSession(ctx, tu.ID, f.now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	tcookie := &http.Cookie{Name: sessionCookieName, Value: tsess.ID}
	tsrv := NewServer(sqlStore, Options{Now: func() time.Time { return f.now }, PruneInterval: -1, AlertInterval: -1})
	// limit=1 returns only r2, yet chain_valid must be false because r1 was tampered!
	wRR := doReq(tsrv, http.MethodGet, "/api/v1/receipts?limit=1", "", tcookie)
	if wRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/receipts?limit=1 = %d", wRR.Code)
	}
	var wResp receiptsResponseDTO
	if err := json.Unmarshal(wRR.Body.Bytes(), &wResp); err != nil {
		t.Fatal(err)
	}
	if wResp.ChainValid {
		t.Fatal("expected chain_valid=false when older receipt outside limit window is tampered")
	}
}

func TestEndToEndPolicyThroughCloudProxyAndGatewayWithSQLite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "e2e.db")
	store, err := cloud.Open(dbPath, testEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	// Minimal upstream MCP HTTP backend.
	var backendCalls int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`)
	}))
	t.Cleanup(upstream.Close)

	now := time.Date(2026, 12, 28, 18, 0, 0, 0, time.UTC)
	gw, err := gateway.NewCloud(
		&config.Config{Listen: ":0", DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100}},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		"",
		store,
		gateway.CloudOptions{
			TenantReloadSecret:     "reload-e2e",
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
		TenantReloadSecret: "reload-e2e",
		DemoServerURL:      upstream.URL,
		SSRFLookup:         fakeLookup,
		Now:                func() time.Time { return now },
		PruneInterval:      -1,
		AlertInterval:      -1,
	})
	cpSrv := httptest.NewServer(cp)
	t.Cleanup(cpSrv.Close)

	ctx := context.Background()
	u, err := store.CreateUser(ctx, 7201, "e2e-owner", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess, err := store.CreateSession(ctx, u.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: sess.ID}

	// Register demo server pointing to our test upstream.
	if rr := doReq(cp, http.MethodPost, "/api/v1/servers/demo", "", cookie); rr.Code != http.StatusCreated {
		t.Fatalf("create demo server = %d, body=%q", rr.Code, rr.Body.String())
	}
	// Mint API key.
	keyRR := doReq(cp, http.MethodPost, "/api/v1/keys", `{"name":"e2e-agent"}`, cookie)
	if keyRR.Code != http.StatusCreated {
		t.Fatalf("create key = %d, body=%q", keyRR.Code, keyRR.Body.String())
	}
	var createdKey struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if err := json.Unmarshal(keyRR.Body.Bytes(), &createdKey); err != nil {
		t.Fatalf("decode key: %v", err)
	}

	// Set policy via control plane API.
	polBody := `{"allowed_tools":["echo","deploy_*"],"denied_tools":["delete_*"],"confirm_required_tools":["deploy_*"]}`
	if rr := doReq(cp, http.MethodPut, "/api/v1/keys/"+createdKey.ID+"/policy", polBody, cookie); rr.Code != http.StatusOK {
		t.Fatalf("PUT policy = %d, body=%q", rr.Code, rr.Body.String())
	}

	callViaProxy := func(tool string, confirm bool) int {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
		req, err := http.NewRequest(http.MethodPost, cpSrv.URL+"/mcp/"+u.ID+"/demo-echo", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", createdKey.Key)
		if confirm {
			req.Header.Set(gateway.ConfirmHeader, "true")
		}
		resp, err := cpSrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}

	if code := callViaProxy("echo", false); code != http.StatusOK {
		t.Fatalf("echo via proxy = %d, want 200", code)
	}
	if code := callViaProxy("delete_all", false); code != http.StatusForbidden {
		t.Fatalf("delete_all via proxy = %d, want 403", code)
	}
	if code := callViaProxy("deploy_prod", false); code != http.StatusForbidden {
		t.Fatalf("deploy_prod unconfirmed via proxy = %d, want 403", code)
	}
	if code := callViaProxy("deploy_prod", true); code != http.StatusOK {
		t.Fatalf("deploy_prod confirmed via proxy = %d, want 200", code)
	}
	if backendCalls != 2 {
		t.Fatalf("upstream backend calls = %d, want 2 (echo + confirmed deploy_prod)", backendCalls)
	}

	// Query receipts from control plane API.
	recRR := doReq(cp, http.MethodGet, "/api/v1/receipts", "", cookie)
	if recRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/receipts = %d, body=%q", recRR.Code, recRR.Body.String())
	}
	var list receiptsResponseDTO
	if err := json.Unmarshal(recRR.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode receipts: %v", err)
	}
	if !list.ChainValid {
		t.Fatal("expected chain_valid=true")
	}
	if len(list.Receipts) != 4 {
		t.Fatalf("receipt count = %d, want 4", len(list.Receipts))
	}
	if strings.Contains(recRR.Body.String(), createdKey.Key) {
		t.Fatal("receipts response leaked plaintext API key")
	}
}

func TestDashboardPolicyEditorAndRecentReceipts(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 28, 19, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 7301, "dash-policy-user")

	// Empty state (no keys, no receipts).
	rrEmpty := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rrEmpty.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (empty) = %d, want 200", rrEmpty.Code)
	}
	emptyHTML := rrEmpty.Body.String()
	_, polEmpty := extractSection(t, emptyHTML, "policies")
	if !strings.Contains(polEmpty, `class="empty-state"`) {
		t.Errorf("empty policies section missing empty-state:\n%s", polEmpty)
	}
	_, recEmpty := extractSection(t, emptyHTML, "receipts")
	if !strings.Contains(recEmpty, `class="empty-state"`) {
		t.Errorf("empty receipts section missing empty-state:\n%s", recEmpty)
	}

	// Populated state: key with policy + allow/deny/confirm receipts.
	ctx := context.Background()
	plainKey, key, err := f.store.CreateAPIKey(ctx, u.ID, "ops-agent")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if _, err := f.store.UpdateAPIKeyPolicy(ctx, u.ID, key.ID, cloud.ToolPolicy{
		AllowedTools:         []string{"read_*", "deploy_*"},
		DeniedTools:          []string{"delete_*"},
		ConfirmRequiredTools: []string{"deploy_*"},
	}); err != nil {
		t.Fatalf("UpdateAPIKeyPolicy: %v", err)
	}
	r1, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: u.ID, KeyID: key.ID, Server: "prod", Tool: "delete_db",
		Decision: cloud.DecisionDeny, Rule: "deny:delete_*", Timestamp: f.now,
	})
	if err != nil {
		t.Fatalf("AppendReceipt: %v", err)
	}

	rrPop := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rrPop.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (populated) = %d, want 200", rrPop.Code)
	}
	popHTML := rrPop.Body.String()
	if strings.Contains(popHTML, "ZgotmplZ") {
		t.Fatal("dashboard HTML contains ZgotmplZ escaping sentinel")
	}
	if strings.Contains(popHTML, plainKey) || strings.Contains(popHTML, key.KeyHash) {
		t.Fatal("dashboard HTML leaked API key secret or hash")
	}

	_, polHTML := extractSection(t, popHTML, "policies")
	for _, want := range []string{
		`id="policies-table"`,
		`id="policy-form"`,
		`onsubmit="saveKeyPolicy(event)"`,
		key.ID,
		"read_*, deploy_*",
		"delete_*",
		"deploy_*",
	} {
		if !strings.Contains(polHTML, want) {
			t.Errorf("policies section missing %q:\n%s", want, polHTML)
		}
	}

	_, recHTML := extractSection(t, popHTML, "receipts")
	for _, want := range []string{
		`id="receipts-table"`,
		"Chain verified",
		key.ID,
		"prod",
		"delete_db",
		"deny",
		"deny:delete_*",
		r1.Hash[:12],
	} {
		if !strings.Contains(recHTML, want) {
			t.Errorf("receipts section missing %q:\n%s", want, recHTML)
		}
	}
}
