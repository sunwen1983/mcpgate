package gateway_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

func TestCloudPolicyDefaultAllowStillRecordsReceipt(t *testing.T) {
	now := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newCloudFixture(t, opts)

	userID, plainKey := f.addUser(t, 5001, "default-user")
	f.addServer(t, userID, "srv", "http://fake-default", "echo")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	keys, err := f.store.KeysForUser(context.Background(), userID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("KeysForUser = (%v, %v)", keys, err)
	}
	keyID := keys[0].ID

	status, resp := f.call(t, plainKey, userID, "srv",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("default allow call = (%d, %+v), want 200 without error", status, resp)
	}

	receipts, err := f.store.ReceiptsForUser(context.Background(), userID, "", 10)
	if err != nil {
		t.Fatalf("ReceiptsForUser: %v", err)
	}
	if len(receipts) != 1 {
		t.Fatalf("receipt count = %d, want 1", len(receipts))
	}
	r := receipts[0]
	if r.KeyID != keyID {
		t.Errorf("receipt KeyID = %q, want %q", r.KeyID, keyID)
	}
	if strings.Contains(r.KeyID, "mgk_") || r.KeyID == plainKey {
		t.Errorf("receipt leaked secret API key: %q", r.KeyID)
	}
	if r.Tool != "echo" || r.Decision != cloud.DecisionAllow || r.Rule != "default:allow" || r.Server != "srv" {
		t.Errorf("receipt = %+v, want tool=echo decision=allow rule=default:allow server=srv", r)
	}
	if !r.Timestamp.Equal(now) {
		t.Errorf("receipt timestamp = %v, want %v", r.Timestamp, now)
	}
	slices.Reverse(receipts)
	if err := cloud.VerifyReceiptChain(receipts); err != nil {
		t.Fatalf("VerifyReceiptChain: %v", err)
	}
}

func postWithHeaders(t *testing.T, url, apiKey, body string, extra map[string]string) (int, backend.Response) {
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
	return resp.StatusCode, parseRPC(t, data)
}

func TestCloudPolicyEnforcementDenyWinsGlobConfirmAndHashChain(t *testing.T) {
	now := time.Date(2026, 12, 28, 17, 30, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newCloudFixture(t, opts)

	userID, plainKey := f.addUser(t, 5002, "policy-user")
	f.addServer(t, userID, "ops", "http://fake-ops", "read_logs", "delete_db", "deploy_prod", "other_tool")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	keys, err := f.store.KeysForUser(context.Background(), userID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("KeysForUser = (%v, %v)", keys, err)
	}
	keyID := keys[0].ID

	// Configure per-key policy: allow read_* and deploy_* and delete_*,
	// deny delete_* (must win over allow & confirm), confirm deploy_*.
	if _, err := f.store.UpdateAPIKeyPolicy(context.Background(), userID, keyID, cloud.ToolPolicy{
		AllowedTools:         []string{"read_*", "deploy_*", "delete_*"},
		DeniedTools:          []string{"delete_*"},
		ConfirmRequiredTools: []string{"deploy_*", "delete_*"},
	}); err != nil {
		t.Fatalf("UpdateAPIKeyPolicy: %v", err)
	}

	endpoint := f.srv.URL + "/mcp/" + userID + "/ops"
	fb := f.fakes["http://fake-ops"]

	// 1. Glob-matched allowed tool succeeds and reaches backend.
	status, resp := postWithHeaders(t, endpoint, plainKey,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_logs","arguments":{}}}`, nil)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("read_logs = (%d, %+v), want 200 ok", status, resp)
	}
	if fb.Calls() != 1 {
		t.Fatalf("backend calls = %d, want 1", fb.Calls())
	}

	// 2. Deny wins over allow AND confirm (even with X-Mcpgate-Confirm: true).
	status, resp = postWithHeaders(t, endpoint, plainKey,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_db","arguments":{}}}`,
		map[string]string{gateway.ConfirmHeader: "true"})
	if status != http.StatusForbidden || resp.Error == nil || resp.Error.Code != gateway.JSONRPCErrorPolicyDenied {
		t.Fatalf("delete_db = (%d, %+v), want 403 / %d", status, resp, gateway.JSONRPCErrorPolicyDenied)
	}
	if !strings.Contains(resp.Error.Message, "delete_db") || !strings.Contains(resp.Error.Message, "deny:delete_*") {
		t.Errorf("deny error message = %q, want tool name and rule", resp.Error.Message)
	}
	if fb.Calls() != 1 {
		t.Fatalf("denied tool reached backend! calls = %d, want 1", fb.Calls())
	}

	// 3. Tool not matching allowlist is denied.
	status, resp = postWithHeaders(t, endpoint, plainKey,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"other_tool","arguments":{}}}`, nil)
	if status != http.StatusForbidden || resp.Error == nil || resp.Error.Code != gateway.JSONRPCErrorPolicyDenied {
		t.Fatalf("other_tool = (%d, %+v), want 403 / %d", status, resp, gateway.JSONRPCErrorPolicyDenied)
	}
	if fb.Calls() != 1 {
		t.Fatalf("unlisted tool reached backend! calls = %d, want 1", fb.Calls())
	}

	// 4. Confirm-required tool without confirmation header returns distinct -32004 error and does not call backend.
	status, resp = postWithHeaders(t, endpoint, plainKey,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"deploy_prod","arguments":{}}}`, nil)
	if status != http.StatusForbidden || resp.Error == nil || resp.Error.Code != gateway.JSONRPCErrorConfirmationRequired {
		t.Fatalf("deploy_prod unconfirmed = (%d, %+v), want 403 / %d", status, resp, gateway.JSONRPCErrorConfirmationRequired)
	}
	if !strings.Contains(resp.Error.Message, "confirmation required") {
		t.Errorf("confirm error message = %q, want 'confirmation required'", resp.Error.Message)
	}
	if fb.Calls() != 1 {
		t.Fatalf("unconfirmed tool reached backend! calls = %d, want 1", fb.Calls())
	}

	// 5. Retry confirm-required tool with X-Mcpgate-Confirm: true succeeds.
	status, resp = postWithHeaders(t, endpoint, plainKey,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"deploy_prod","arguments":{}}}`,
		map[string]string{gateway.ConfirmHeader: "true"})
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("deploy_prod confirmed = (%d, %+v), want 200 ok", status, resp)
	}
	if fb.Calls() != 2 {
		t.Fatalf("backend calls after confirmed deploy = %d, want 2", fb.Calls())
	}

	// Verify 5 receipts recorded in valid hash chain with exact decisions & rules.
	receipts, err := f.store.ReceiptsForUser(context.Background(), userID, "", 20)
	if err != nil {
		t.Fatalf("ReceiptsForUser: %v", err)
	}
	if len(receipts) != 5 {
		t.Fatalf("receipt count = %d, want 5", len(receipts))
	}
	slices.Reverse(receipts)
	if err := cloud.VerifyReceiptChain(receipts); err != nil {
		t.Fatalf("VerifyReceiptChain: %v", err)
	}
	wantDecisions := []struct {
		tool     string
		decision cloud.PolicyDecision
		rule     string
	}{
		{"read_logs", cloud.DecisionAllow, "allow:read_*"},
		{"delete_db", cloud.DecisionDeny, "deny:delete_*"},
		{"other_tool", cloud.DecisionDeny, "not_in_allowed_tools"},
		{"deploy_prod", cloud.DecisionConfirm, "confirm:deploy_*"},
		{"deploy_prod", cloud.DecisionAllow, "confirm:deploy_*:confirmed"},
	}
	for i, w := range wantDecisions {
		r := receipts[i]
		if r.Tool != w.tool || r.Decision != w.decision || r.Rule != w.rule {
			t.Errorf("receipt[%d] = (%q, %q, %q), want (%q, %q, %q)",
				i, r.Tool, r.Decision, r.Rule, w.tool, w.decision, w.rule)
		}
		if r.KeyID != keyID {
			t.Errorf("receipt[%d].KeyID = %q, want %q", i, r.KeyID, keyID)
		}
	}

	// Tamper check on returned chain.
	tampered := *receipts[1]
	tampered.Decision = cloud.DecisionAllow
	chainCopy := append([]*cloud.Receipt(nil), receipts...)
	chainCopy[1] = &tampered
	if err := cloud.VerifyReceiptChain(chainCopy); !errors.Is(err, cloud.ErrReceiptTampered) {
		t.Fatalf("VerifyReceiptChain(tampered) = %v, want ErrReceiptTampered", err)
	}
}

type failReceiptStore struct {
	cloud.Store
}

func (f *failReceiptStore) AppendReceipt(context.Context, *cloud.Receipt) (*cloud.Receipt, error) {
	return nil, errors.New("disk full")
}

func TestCloudPolicyReceiptFailureFailsClosed(t *testing.T) {
	mem := cloud.NewMemStore(testCloudEncKey)
	store := &failReceiptStore{Store: mem}
	ctx := context.Background()
	u, err := mem.CreateUser(ctx, 5003, "fail-closed", "")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, _, err := mem.CreateAPIKey(ctx, u.ID, "k")
	if err != nil {
		t.Fatal(err)
	}
	fb := toolsBackend("echo")
	if _, err := mem.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv", URL: "http://fake-fc"}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Listen: ":0", DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100}}
	g := gateway.NewTestCloudGateway(t, cfg, store, cloudTestOpts(), func(config.Backend) (backend.Backend, error) {
		return fb, nil
	})
	defer g.Close()
	srv := newHTTPTestServer(t, g)

	status, resp := postWithHeaders(t, srv.URL+"/mcp/"+u.ID+"/srv", plainKey,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{}}}`, nil)
	if status != http.StatusInternalServerError || resp.Error == nil || resp.Error.Code != -32603 {
		t.Fatalf("receipt failure = (%d, %+v), want 500 / -32603", status, resp)
	}
	if fb.Calls() != 0 {
		t.Fatalf("backend called despite receipt append failure! calls = %d", fb.Calls())
	}
}

func TestCloudPolicyBlocksNotificationToolCall(t *testing.T) {
	now := time.Date(2026, 12, 28, 17, 45, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newCloudFixture(t, opts)

	userID, plainKey := f.addUser(t, 5004, "notif-user")
	f.addServer(t, userID, "ops", "http://fake-notif", "delete_db")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}
	keys, err := f.store.KeysForUser(context.Background(), userID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("KeysForUser = (%v, %v)", keys, err)
	}
	if _, err := f.store.UpdateAPIKeyPolicy(context.Background(), userID, keys[0].ID, cloud.ToolPolicy{
		DeniedTools: []string{"delete_*"},
	}); err != nil {
		t.Fatalf("UpdateAPIKeyPolicy: %v", err)
	}

	// tools/call omitting "id" (notification form) must STILL be denied and receipted.
	status, resp := postWithHeaders(t, f.srv.URL+"/mcp/"+userID+"/ops", plainKey,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_db","arguments":{}}}`, nil)
	if status != http.StatusForbidden || resp.Error == nil || resp.Error.Code != gateway.JSONRPCErrorPolicyDenied {
		t.Fatalf("notification tools/call = (%d, %+v), want 403 / %d", status, resp, gateway.JSONRPCErrorPolicyDenied)
	}
	if got := f.fakes["http://fake-notif"].NotificationCount(); got != 0 {
		t.Fatalf("denied notification tools/call reached backend! notifCount = %d", got)
	}
	receipts, err := f.store.ReceiptsForUser(context.Background(), userID, "", 10)
	if err != nil || len(receipts) != 1 || receipts[0].Decision != cloud.DecisionDeny {
		t.Fatalf("receipts = (%+v, %v), want 1 deny receipt", receipts, err)
	}
}

func newHTTPTestServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}
