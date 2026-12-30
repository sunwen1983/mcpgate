package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

type secretCloudFixture struct {
	g      *gateway.Gateway
	srv    *httptest.Server
	store  *cloud.MemStore
	fakes  map[string]*fakeBackend
	logBuf *bytes.Buffer
	logMu  sync.Mutex
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (lw *lockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

func newSecretCloudFixture(t *testing.T, opts gateway.CloudOptions) *secretCloudFixture {
	t.Helper()
	f := &secretCloudFixture{
		store:  cloud.NewMemStore(testCloudEncKey),
		fakes:  map[string]*fakeBackend{},
		logBuf: &bytes.Buffer{},
	}
	cfg := &config.Config{
		Listen:           ":0",
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
	}
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &f.logMu, w: f.logBuf}, nil))
	factory := func(c config.Backend) (backend.Backend, error) {
		fb, ok := f.fakes[c.URL]
		if !ok {
			return nil, fmt.Errorf("no fake backend for URL %q", c.URL)
		}
		return fb, nil
	}
	f.g = gateway.NewTestCloudGatewayWithLogger(t, cfg, logger, f.store, opts, factory)
	f.srv = httptest.NewServer(f.g)
	t.Cleanup(func() {
		f.srv.Close()
		f.g.Close()
	})
	return f
}

func (f *secretCloudFixture) logs() string {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	return f.logBuf.String()
}

func (f *secretCloudFixture) poke(t *testing.T) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.srv.URL+"/admin/tenants/reload", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Tenant-Reload-Secret", "reload-secret-123")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poke = %d, want 200", resp.StatusCode)
	}
}

func assertNoSecretLeak(t *testing.T, label, haystack string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(haystack, s) {
			t.Errorf("SECRET LEAK in %s: raw secret appeared in output (%q)", label, haystack)
		}
	}
}

func headersString(h http.Header) string {
	var b strings.Builder
	for k, vals := range h {
		for _, v := range vals {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func receiptsJSON(t *testing.T, receipts []*cloud.Receipt) string {
	t.Helper()
	raw, err := json.Marshal(receipts)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestCloudSecretModeOffZeroBehaviorChange(t *testing.T) {
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	stripeKey := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"

	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newSecretCloudFixture(t, opts)

	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, 8101, "off-user", "")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, _, err := f.store.CreateAPIKey(ctx, u.ID, "off-key")
	if err != nil {
		t.Fatal(err)
	}

	var gotArgText string
	f.fakes["http://fake-off"] = &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		args, _ := req.Params["arguments"].(map[string]any)
		gotArgText, _ = args["text"].(string)
		return &backend.Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "returned=" + stripeKey}},
			},
		}
	}}
	if _, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv", URL: "http://fake-off"}); err != nil {
		t.Fatal(err)
	}
	f.poke(t)

	endpoint := f.srv.URL + "/mcp/" + u.ID + "/srv"
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"` + awsKey + `"}}}`
	status, hdr, resp := postWithHeadersFull(t, endpoint, plainKey, body, nil)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("mode=off call = (%d, %+v), want 200 ok", status, resp)
	}
	if gotArgText != awsKey {
		t.Fatalf("mode=off modified argument: got %q, want %q", gotArgText, awsKey)
	}
	if hdr.Get(gateway.SecretStatusHeader) != "" || hdr.Get(gateway.SecretWarningHeader) != "" {
		t.Fatalf("mode=off emitted secret headers: status=%q warn=%q",
			hdr.Get(gateway.SecretStatusHeader), hdr.Get(gateway.SecretWarningHeader))
	}
	if _, hasWarn := resp.Result[gateway.SecretWarningField]; hasWarn {
		t.Fatalf("mode=off emitted %s field: %+v", gateway.SecretWarningField, resp.Result)
	}
	receipts, err := f.store.ReceiptsForUser(ctx, u.ID, "", 10)
	if err != nil || len(receipts) != 1 || receipts[0].Decision != cloud.DecisionAllow {
		t.Fatalf("mode=off receipts = (%+v, %v), want 1 allow receipt", receipts, err)
	}
}

func TestCloudSecretBlockWinsOverPolicyAllowAndNeverLeaks(t *testing.T) {
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	stripeKey := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"

	now := time.Date(2026, 12, 29, 16, 10, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newSecretCloudFixture(t, opts)

	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, 8102, "block-user", "")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, key, err := f.store.CreateAPIKey(ctx, u.ID, "block-key")
	if err != nil {
		t.Fatal(err)
	}
	// Policy explicitly allows "echo", budget configured to verify blocked calls don't spend budget.
	if _, err := f.store.UpdateAPIKeyPolicy(ctx, u.ID, key.ID, cloud.ToolPolicy{
		AllowedTools: []string{"echo"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UpdateAPIKeyBudget(ctx, u.ID, key.ID, cloud.KeyBudget{
		DailyRequestCap: 5,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UpdateAPIKeySecretPolicy(ctx, u.ID, key.ID, cloud.SecretPolicy{
		Mode: cloud.SecretModeBlock,
	}); err != nil {
		t.Fatal(err)
	}

	fb := &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		return &backend.Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "leak " + stripeKey}},
			},
		}
	}}
	f.fakes["http://fake-block"] = fb
	if _, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv", URL: "http://fake-block"}); err != nil {
		t.Fatal(err)
	}
	f.poke(t)

	endpoint := f.srv.URL + "/mcp/" + u.ID + "/srv"

	// 1. Secret in arguments: blocked even though policy explicitly allows "echo".
	argBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"use ` + awsKey + `"}}}`
	status1, hdr1, resp1 := postWithHeadersFull(t, endpoint, plainKey, argBody, nil)
	if status1 != http.StatusForbidden || resp1.Error == nil || resp1.Error.Code != gateway.JSONRPCErrorSecretBlocked {
		t.Fatalf("arg block = (%d, %+v), want 403 / %d", status1, resp1, gateway.JSONRPCErrorSecretBlocked)
	}
	if !strings.Contains(resp1.Error.Message, string(cloud.DetectorAWSAccessKey)) {
		t.Errorf("arg block error = %q, want detector %q", resp1.Error.Message, cloud.DetectorAWSAccessKey)
	}
	if hdr1.Get(gateway.SecretStatusHeader) != "blocked" {
		t.Errorf("arg block header %s = %q, want blocked", gateway.SecretStatusHeader, hdr1.Get(gateway.SecretStatusHeader))
	}
	if fb.Calls() != 0 {
		t.Fatalf("blocked argument reached backend! calls = %d", fb.Calls())
	}
	sp, err := f.store.KeyBudgetSpend(ctx, key.ID, now)
	if err != nil || sp.DayRequests != 0 {
		t.Fatalf("blocked argument spent budget: (%+v, %v)", sp, err)
	}
	assertNoSecretLeak(t, "arg block error", resp1.Error.Message, awsKey)
	assertNoSecretLeak(t, "arg block headers", headersString(hdr1), awsKey)

	// 2. Clean arguments, secret in backend response: blocked before leaving gateway.
	cleanBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}`
	status2, hdr2, resp2 := postWithHeadersFull(t, endpoint, plainKey, cleanBody, nil)
	if status2 != http.StatusForbidden || resp2.Error == nil || resp2.Error.Code != gateway.JSONRPCErrorSecretBlocked {
		t.Fatalf("resp block = (%d, %+v), want 403 / %d", status2, resp2, gateway.JSONRPCErrorSecretBlocked)
	}
	if !strings.Contains(resp2.Error.Message, string(cloud.DetectorStripeKey)) {
		t.Errorf("resp block error = %q, want detector %q", resp2.Error.Message, cloud.DetectorStripeKey)
	}
	if hdr2.Get(gateway.SecretStatusHeader) != "blocked" {
		t.Errorf("resp block header %s = %q, want blocked", gateway.SecretStatusHeader, hdr2.Get(gateway.SecretStatusHeader))
	}
	assertNoSecretLeak(t, "resp block error", resp2.Error.Message, stripeKey)
	assertNoSecretLeak(t, "resp block headers", headersString(hdr2), stripeKey)

	// Receipts verify cleanly and never contain raw secrets.
	receipts, err := f.store.ReceiptsForUser(ctx, u.ID, "", 20)
	if err != nil {
		t.Fatalf("ReceiptsForUser: %v", err)
	}
	slices.Reverse(receipts)
	if err := cloud.VerifyReceiptChain(receipts); err != nil {
		t.Fatalf("VerifyReceiptChain: %v", err)
	}
	// Expect: secret_block (arg), allow (clean request), secret_block (response).
	if len(receipts) != 3 ||
		receipts[0].Decision != cloud.DecisionSecretBlock ||
		receipts[1].Decision != cloud.DecisionAllow ||
		receipts[2].Decision != cloud.DecisionSecretBlock {
		t.Fatalf("unexpected receipts: %+v", receipts)
	}
	wantAWSFP := cloud.SecretFingerprint(awsKey)
	wantStripeFP := cloud.SecretFingerprint(stripeKey)
	if !strings.Contains(receipts[0].Rule, "aws_access_key@arguments.text#"+wantAWSFP) {
		t.Errorf("arg receipt rule = %q, want aws_access_key@arguments.text#%s", receipts[0].Rule, wantAWSFP)
	}
	if !strings.Contains(receipts[2].Rule, "stripe_key@response.content[0].text#"+wantStripeFP) {
		t.Errorf("resp receipt rule = %q, want stripe_key@response.content[0].text#%s", receipts[2].Rule, wantStripeFP)
	}

	assertNoSecretLeak(t, "receipts", receiptsJSON(t, receipts), awsKey, stripeKey)
	assertNoSecretLeak(t, "gateway logs", f.logs(), awsKey, stripeKey)
}

func TestCloudSecretRedactArgumentsAndResponsesEndToEnd(t *testing.T) {
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	ghTok := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
	stripeKey := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
	highEnt := "k9Xm2pQ8vR4wN7zB3cF6jL1t"

	now := time.Date(2026, 12, 29, 16, 20, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newSecretCloudFixture(t, opts)

	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, 8103, "redact-user", "")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, key, err := f.store.CreateAPIKey(ctx, u.ID, "redact-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UpdateAPIKeySecretPolicy(ctx, u.ID, key.ID, cloud.SecretPolicy{
		Mode: cloud.SecretModeRedact,
	}); err != nil {
		t.Fatal(err)
	}

	var receivedArgs map[string]any
	f.fakes["http://fake-redact"] = &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		receivedArgs, _ = req.Params["arguments"].(map[string]any)
		return &backend.Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []any{
					map[string]any{"type": "text", "text": "stripe=" + stripeKey + " api_key=" + highEnt},
				},
			},
		}
	}}
	if _, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv", URL: "http://fake-redact"}); err != nil {
		t.Fatal(err)
	}
	f.poke(t)

	endpoint := f.srv.URL + "/mcp/" + u.ID + "/srv"
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"curl -u ` + awsKey + ` -H 'Bearer ` + ghTok + `' https://example.com"}}}`
	status, hdr, resp := postWithHeadersFull(t, endpoint, plainKey, body, nil)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("redact call = (%d, %+v), want 200 ok", status, resp)
	}
	if hdr.Get(gateway.SecretStatusHeader) != "redacted" {
		t.Errorf("header %s = %q, want redacted", gateway.SecretStatusHeader, hdr.Get(gateway.SecretStatusHeader))
	}

	// Backend must see redacted arguments, NEVER raw secrets.
	gotCmd, _ := receivedArgs["cmd"].(string)
	wantCmd := "curl -u [REDACTED:aws_access_key] -H 'Bearer [REDACTED:github_token]' https://example.com"
	if gotCmd != wantCmd {
		t.Errorf("backend received cmd = %q, want %q", gotCmd, wantCmd)
	}

	// Client must see redacted response, NEVER raw secrets.
	content, _ := resp.Result["content"].([]any)
	item0, _ := content[0].(map[string]any)
	gotText, _ := item0["text"].(string)
	wantText := "stripe=[REDACTED:stripe_key] api_key=[REDACTED:high_entropy_assignment]"
	if gotText != wantText {
		t.Errorf("client received text = %q, want %q", gotText, wantText)
	}

	// Receipts verify cleanly and record secret_redact for both directions.
	receipts, err := f.store.ReceiptsForUser(ctx, u.ID, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(receipts)
	if err := cloud.VerifyReceiptChain(receipts); err != nil {
		t.Fatalf("VerifyReceiptChain: %v", err)
	}
	if len(receipts) != 2 ||
		receipts[0].Decision != cloud.DecisionSecretRedact ||
		receipts[1].Decision != cloud.DecisionSecretRedact {
		t.Fatalf("receipts = %+v, want 2 secret_redact receipts", receipts)
	}

	respRaw, _ := json.Marshal(resp)
	assertNoSecretLeak(t, "backend received cmd", gotCmd, awsKey, ghTok)
	assertNoSecretLeak(t, "client response", string(respRaw), awsKey, ghTok, stripeKey, highEnt)
	assertNoSecretLeak(t, "headers", headersString(hdr), awsKey, ghTok, stripeKey, highEnt)
	assertNoSecretLeak(t, "receipts", receiptsJSON(t, receipts), awsKey, ghTok, stripeKey, highEnt)
	assertNoSecretLeak(t, "gateway logs", f.logs(), awsKey, ghTok, stripeKey, highEnt)
}

func TestCloudSecretWarnAllowsWithWarningHeaderAndFieldAndReceipts(t *testing.T) {
	sampleJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
		".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkphbmUifQ" +
		".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	openaiKey := "sk-" + "proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"

	now := time.Date(2026, 12, 29, 16, 30, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newSecretCloudFixture(t, opts)

	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, 8104, "warn-user", "")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, key, err := f.store.CreateAPIKey(ctx, u.ID, "warn-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UpdateAPIKeySecretPolicy(ctx, u.ID, key.ID, cloud.SecretPolicy{
		Mode: cloud.SecretModeWarn,
	}); err != nil {
		t.Fatal(err)
	}

	var gotArg string
	f.fakes["http://fake-warn"] = &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		args, _ := req.Params["arguments"].(map[string]any)
		gotArg, _ = args["token"].(string)
		return &backend.Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"output": "key=" + openaiKey},
		}
	}}
	if _, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv", URL: "http://fake-warn"}); err != nil {
		t.Fatal(err)
	}
	f.poke(t)

	endpoint := f.srv.URL + "/mcp/" + u.ID + "/srv"
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"token":"` + sampleJWT + `"}}}`
	status, hdr, resp := postWithHeadersFull(t, endpoint, plainKey, body, nil)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("warn call = (%d, %+v), want 200 ok", status, resp)
	}
	if gotArg != sampleJWT {
		t.Errorf("warn mode modified argument: got %q", gotArg)
	}
	if hdr.Get(gateway.SecretStatusHeader) != "warning" {
		t.Errorf("header %s = %q, want warning", gateway.SecretStatusHeader, hdr.Get(gateway.SecretStatusHeader))
	}
	warnHdr := hdr.Get(gateway.SecretWarningHeader)
	if !strings.Contains(warnHdr, "jwt") || !strings.Contains(warnHdr, "openai_anthropic_key") {
		t.Errorf("header %s = %q, want both jwt and openai_anthropic_key", gateway.SecretWarningHeader, warnHdr)
	}
	// JSON-RPC warning field present and secret-free.
	warnFieldRaw, ok := resp.Result[gateway.SecretWarningField]
	if !ok {
		t.Fatalf("response missing %s field: %+v", gateway.SecretWarningField, resp.Result)
	}
	warnFieldJSON, _ := json.Marshal(warnFieldRaw)
	if !strings.Contains(string(warnFieldJSON), "jwt") || !strings.Contains(string(warnFieldJSON), "openai_anthropic_key") {
		t.Errorf("%s = %s, want jwt and openai_anthropic_key", gateway.SecretWarningField, string(warnFieldJSON))
	}

	receipts, err := f.store.ReceiptsForUser(ctx, u.ID, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(receipts)
	if err := cloud.VerifyReceiptChain(receipts); err != nil {
		t.Fatalf("VerifyReceiptChain: %v", err)
	}
	if len(receipts) != 2 ||
		receipts[0].Decision != cloud.DecisionSecretWarn ||
		receipts[1].Decision != cloud.DecisionSecretWarn {
		t.Fatalf("receipts = %+v, want 2 secret_warn receipts", receipts)
	}

	assertNoSecretLeak(t, "warning header", warnHdr, sampleJWT, openaiKey)
	assertNoSecretLeak(t, "warning field", string(warnFieldJSON), sampleJWT, openaiKey)
	assertNoSecretLeak(t, "receipts", receiptsJSON(t, receipts), sampleJWT, openaiKey)
	assertNoSecretLeak(t, "gateway logs", f.logs(), sampleJWT, openaiKey)
}

func TestCloudSecretNotificationToolCallBlockAndRedact(t *testing.T) {
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	now := time.Date(2026, 12, 29, 16, 40, 0, 0, time.UTC)
	opts := cloudTestOpts()
	opts.Now = func() time.Time { return now }
	f := newSecretCloudFixture(t, opts)

	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, 8105, "notif-secret-user", "")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, key, err := f.store.CreateAPIKey(ctx, u.ID, "notif-secret-key")
	if err != nil {
		t.Fatal(err)
	}
	fb := toolsBackend("notify_tool")
	f.fakes["http://fake-notif-sec"] = fb
	if _, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv", URL: "http://fake-notif-sec"}); err != nil {
		t.Fatal(err)
	}
	f.poke(t)
	endpoint := f.srv.URL + "/mcp/" + u.ID + "/srv"

	// Block mode rejects notification tools/call with secret before forwarding.
	if _, err := f.store.UpdateAPIKeySecretPolicy(ctx, u.ID, key.ID, cloud.SecretPolicy{Mode: cloud.SecretModeBlock}); err != nil {
		t.Fatal(err)
	}
	notifBody := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"notify_tool","arguments":{"text":"` + awsKey + `"}}}`
	status, _, resp := postWithHeadersFull(t, endpoint, plainKey, notifBody, nil)
	if status != http.StatusForbidden || resp.Error == nil || resp.Error.Code != gateway.JSONRPCErrorSecretBlocked {
		t.Fatalf("blocked notification = (%d, %+v), want 403 / %d", status, resp, gateway.JSONRPCErrorSecretBlocked)
	}
	if fb.NotificationCount() != 0 {
		t.Fatalf("blocked notification forwarded to backend! count = %d", fb.NotificationCount())
	}

	// Redact mode forwards redacted arguments to backend.
	if _, err := f.store.UpdateAPIKeySecretPolicy(ctx, u.ID, key.ID, cloud.SecretPolicy{Mode: cloud.SecretModeRedact}); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(notifBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", plainKey)
	httpResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusAccepted {
		t.Fatalf("redacted notification status = %d, want 202", httpResp.StatusCode)
	}
	if fb.NotificationCount() != 1 {
		t.Fatalf("redacted notification count = %d, want 1", fb.NotificationCount())
	}
	lastNotif := fb.LastNotification()
	args, _ := lastNotif.Params["arguments"].(map[string]any)
	if got, _ := args["text"].(string); got != "[REDACTED:aws_access_key]" {
		t.Fatalf("forwarded notification arg = %q, want [REDACTED:aws_access_key]", got)
	}
	assertNoSecretLeak(t, "notification logs", f.logs(), awsKey)
}
