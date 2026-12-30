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

func TestSecretPolicyAndEventsAPIAuthTenantIsolationAndValidation(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	uA, cookieA := f.createSessionCookie(t, 7601, "alice-sec")
	uB, _ := f.createSessionCookie(t, 7602, "bob-sec")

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
		{http.MethodGet, "/api/v1/keys/" + keyA.ID + "/secret-policy", ""},
		{http.MethodPut, "/api/v1/keys/" + keyA.ID + "/secret-policy", `{"mode":"block"}`},
		{http.MethodGet, "/api/v1/secret-events", ""},
	} {
		rr := doReq(f.srv, tc.method, tc.path, tc.body)
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("unauth %s %s = %d, want 401", tc.method, tc.path, rr.Code)
		}
	}

	// Cross-tenant GET/PUT returns 404.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/keys/"+keyB.ID+"/secret-policy", "", cookieA); rr.Code != http.StatusNotFound {
		t.Errorf("cross-tenant GET secret-policy = %d, want 404", rr.Code)
	}
	if rr := doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyB.ID+"/secret-policy", `{"mode":"block"}`, cookieA); rr.Code != http.StatusNotFound {
		t.Errorf("cross-tenant PUT secret-policy = %d, want 404", rr.Code)
	}

	// Invalid mode returns 400.
	if rr := doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyA.ID+"/secret-policy", `{"mode":"mask"}`, cookieA); rr.Code != http.StatusBadRequest {
		t.Errorf("invalid mode PUT = %d, want 400; body=%q", rr.Code, rr.Body.String())
	}

	// Default mode is "off".
	rr := doReq(f.srv, http.MethodGet, "/api/v1/keys/"+keyA.ID+"/secret-policy", "", cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET default secret-policy = %d, body=%q", rr.Code, rr.Body.String())
	}
	var defResp secretPolicyDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &defResp); err != nil {
		t.Fatalf("decode default secret-policy: %v", err)
	}
	if defResp.KeyID != keyA.ID || defResp.Mode != string(cloud.SecretModeOff) {
		t.Fatalf("default secret-policy = %+v, want key=%s mode=off", defResp, keyA.ID)
	}

	// PUT normalizes and persists mode.
	rr = doReq(f.srv, http.MethodPut, "/api/v1/keys/"+keyA.ID+"/secret-policy", `{"mode":" REDACT "}`, cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT secret-policy = %d, body=%q", rr.Code, rr.Body.String())
	}
	var updated secretPolicyDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated secret-policy: %v", err)
	}
	if updated.KeyID != keyA.ID || updated.Mode != string(cloud.SecretModeRedact) {
		t.Fatalf("updated secret-policy = %+v, want redact", updated)
	}

	// Seed mixed receipts for Alice and Bob; secret-events returns only Alice's secret decisions.
	awsFP := cloud.SecretFingerprint("AKIA" + "IOSFODNN7EXAMPLE")
	if _, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: uA.ID, KeyID: keyA.ID, Server: "srv", Tool: "echo",
		Decision: cloud.DecisionAllow, Rule: "default:allow", Timestamp: f.now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: uA.ID, KeyID: keyA.ID, Server: "srv", Tool: "deploy",
		Decision: cloud.DecisionSecretBlock, Rule: "secret:aws_access_key@arguments.text#" + awsFP, Timestamp: f.now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: uB.ID, KeyID: keyB.ID, Server: "srv", Tool: "bob_tool",
		Decision: cloud.DecisionSecretWarn, Rule: "secret:jwt@response.token#deadbeef", Timestamp: f.now,
	}); err != nil {
		t.Fatal(err)
	}

	evRR := doReq(f.srv, http.MethodGet, "/api/v1/secret-events", "", cookieA)
	if evRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/secret-events = %d, body=%q", evRR.Code, evRR.Body.String())
	}
	if strings.Contains(evRR.Body.String(), "bob_tool") {
		t.Fatal("GET /api/v1/secret-events leaked another tenant's event")
	}
	var evResp secretEventsResponseDTO
	if err := json.Unmarshal(evRR.Body.Bytes(), &evResp); err != nil {
		t.Fatalf("decode secret-events: %v", err)
	}
	if !evResp.ChainValid || len(evResp.Events) != 1 {
		t.Fatalf("secret-events = %+v, want chain_valid=true len=1", evResp)
	}
	ev := evResp.Events[0]
	if ev.Decision != string(cloud.DecisionSecretBlock) || ev.Tool != "deploy" || len(ev.Findings) != 1 {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Findings[0].Type != cloud.DetectorAWSAccessKey || ev.Findings[0].Path != "arguments.text" || ev.Findings[0].Fingerprint != awsFP {
		t.Fatalf("finding = %+v, want aws_access_key@arguments.text#%s", ev.Findings[0], awsFP)
	}

	// Invalid limit returns 400.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/secret-events?limit=9999", "", cookieA); rr.Code != http.StatusBadRequest {
		t.Errorf("invalid limit = %d, want 400", rr.Code)
	}
}

func TestEndToEndSecretGateThroughCloudProxyAndGatewayWithSQLite(t *testing.T) {
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	stripeKey := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"

	dbPath := filepath.Join(t.TempDir(), "secretgate_e2e.db")
	store, err := cloud.Open(dbPath, testEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	var backendCalls int
	var lastUpstreamBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalls++
		raw, _ := io.ReadAll(r.Body)
		lastUpstreamBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"resp=`+stripeKey+`"}]}}`)
	}))
	t.Cleanup(upstream.Close)

	now := time.Date(2026, 12, 30, 9, 30, 0, 0, time.UTC)
	gw, err := gateway.NewCloud(
		&config.Config{Listen: ":0", DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100}},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		"",
		store,
		gateway.CloudOptions{
			TenantReloadSecret:     "reload-sg",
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
		TenantReloadSecret: "reload-sg",
		DemoServerURL:      upstream.URL,
		SSRFLookup:         fakeLookup,
		Now:                func() time.Time { return now },
		PruneInterval:      -1,
		AlertInterval:      -1,
	})
	cpSrv := httptest.NewServer(cp)
	t.Cleanup(cpSrv.Close)

	ctx := context.Background()
	u, err := store.CreateUser(ctx, 7610, "sg-owner", "")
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
	keyRR := doReq(cp, http.MethodPost, "/api/v1/keys", `{"name":"secret-agent"}`, cookie)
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

	// Explicitly allow "echo", set secret policy to "block".
	if rr := doReq(cp, http.MethodPut, "/api/v1/keys/"+createdKey.ID+"/policy", `{"allowed_tools":["echo"]}`, cookie); rr.Code != http.StatusOK {
		t.Fatalf("PUT policy = %d", rr.Code)
	}
	if rr := doReq(cp, http.MethodPut, "/api/v1/keys/"+createdKey.ID+"/secret-policy", `{"mode":"block"}`, cookie); rr.Code != http.StatusOK {
		t.Fatalf("PUT secret-policy block = %d, body=%q", rr.Code, rr.Body.String())
	}

	callEcho := func(argText string) (int, http.Header, string) {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"` + argText + `"}}}`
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

	// 1. Block mode blocks secret in arguments before upstream.
	code1, hdr1, body1 := callEcho("key=" + awsKey)
	if code1 != http.StatusForbidden || !strings.Contains(body1, "-32006") || hdr1.Get(gateway.SecretStatusHeader) != "blocked" {
		t.Fatalf("block call = (%d, status=%q, %q), want 403 / -32006 / blocked", code1, hdr1.Get(gateway.SecretStatusHeader), body1)
	}
	if backendCalls != 0 {
		t.Fatalf("blocked call reached upstream! calls = %d", backendCalls)
	}
	if strings.Contains(body1, awsKey) {
		t.Fatalf("block error leaked raw secret: %q", body1)
	}

	// 2. Switch to redact mode: arguments and response are both redacted end-to-end.
	if rr := doReq(cp, http.MethodPut, "/api/v1/keys/"+createdKey.ID+"/secret-policy", `{"mode":"redact"}`, cookie); rr.Code != http.StatusOK {
		t.Fatalf("PUT secret-policy redact = %d", rr.Code)
	}
	code2, hdr2, body2 := callEcho("key=" + awsKey)
	if code2 != http.StatusOK || hdr2.Get(gateway.SecretStatusHeader) != "redacted" {
		t.Fatalf("redact call = (%d, status=%q, %q), want 200 / redacted", code2, hdr2.Get(gateway.SecretStatusHeader), body2)
	}
	if backendCalls != 1 {
		t.Fatalf("backendCalls = %d, want 1", backendCalls)
	}
	if !strings.Contains(lastUpstreamBody, "[REDACTED:aws_access_key]") || strings.Contains(lastUpstreamBody, awsKey) {
		t.Fatalf("upstream received unredacted body: %q", lastUpstreamBody)
	}
	if !strings.Contains(body2, "[REDACTED:stripe_key]") || strings.Contains(body2, stripeKey) || strings.Contains(body2, awsKey) {
		t.Fatalf("client received unredacted body: %q", body2)
	}

	// 3. Secret events API lists all 3 events with chain_valid=true and zero raw secrets.
	evRR := doReq(cp, http.MethodGet, "/api/v1/secret-events", "", cookie)
	if evRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/secret-events = %d, body=%q", evRR.Code, evRR.Body.String())
	}
	if strings.Contains(evRR.Body.String(), awsKey) || strings.Contains(evRR.Body.String(), stripeKey) || strings.Contains(evRR.Body.String(), createdKey.Key) {
		t.Fatalf("secret-events leaked secret or API key: %q", evRR.Body.String())
	}
	var evResp secretEventsResponseDTO
	if err := json.Unmarshal(evRR.Body.Bytes(), &evResp); err != nil {
		t.Fatal(err)
	}
	if !evResp.ChainValid || len(evResp.Events) != 3 {
		t.Fatalf("secret-events = %+v, want chain_valid=true len=3", evResp)
	}
	if evResp.Events[0].Decision != "secret_redact" ||
		evResp.Events[1].Decision != "secret_redact" ||
		evResp.Events[2].Decision != "secret_block" {
		t.Fatalf("event decisions = [%s, %s, %s]",
			evResp.Events[0].Decision, evResp.Events[1].Decision, evResp.Events[2].Decision)
	}
}
