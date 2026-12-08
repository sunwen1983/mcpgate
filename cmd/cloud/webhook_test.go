package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

// newWebhookTestTransport returns an *http.Transport cloned from ts.Client()
// whose DialContext routes all outbound TCP connections to ts's local listener
// while keeping full TLS verification against ts's certificate (valid for
// *.example.com).
func newWebhookTestTransport(ts *httptest.Server) *http.Transport {
	base := ts.Client().Transport.(*http.Transport).Clone()
	targetAddr := ts.Listener.Addr().String()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	base.Proxy = nil
	base.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, targetAddr)
	}
	return base
}

// TestAlertChannelSSRFAndCRUD covers spec §7 D13 acceptance criterion 1:
//   - PUT with each URL in the §6.3 SSRF table -> 400
//   - http:// public URL -> 400 (https required)
//   - Valid https (with fake resolver to public IP) -> 200 and returns secret once
//   - Subsequent GET has no secret and no url, only url_host
//   - Plus update without rotate_secret, rotate_secret: true, DELETE, 401, 415,
//     tenant isolation, and secret scrubbing from logs.
func TestAlertChannelSSRFAndCRUD(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	_, cookieA := f.createSessionCookie(t, 9301, "chan-user-a")
	_, cookieB := f.createSessionCookie(t, 9302, "chan-user-b")

	// Unauthenticated requests -> 401.
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/api/v1/alert-channel"},
		{http.MethodPut, "/api/v1/alert-channel"},
		{http.MethodDelete, "/api/v1/alert-channel"},
		{http.MethodPost, "/api/v1/alert-channel/test"},
	} {
		rr := doRawReq(f.srv, tc.method, tc.path, "application/json", `{}`)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s = %d, want 401", tc.method, tc.path, rr.Code)
		}
	}

	// Missing Content-Type: application/json on state-changing routes -> 415 (§6.2).
	for _, tc := range []struct {
		method, path, ct string
	}{
		{http.MethodPut, "/api/v1/alert-channel", ""},
		{http.MethodPut, "/api/v1/alert-channel", "text/plain"},
		{http.MethodDelete, "/api/v1/alert-channel", ""},
		{http.MethodDelete, "/api/v1/alert-channel", "application/x-www-form-urlencoded"},
		{http.MethodPost, "/api/v1/alert-channel/test", ""},
		{http.MethodPost, "/api/v1/alert-channel/test", "text/plain"},
	} {
		rr := doRawReq(f.srv, tc.method, tc.path, tc.ct, `{}`, cookieA)
		if rr.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("%s %s with Content-Type=%q = %d, want 415", tc.method, tc.path, tc.ct, rr.Code)
		}
	}

	// Initial GET when unconfigured.
	rrGet0 := doRawReq(f.srv, http.MethodGet, "/api/v1/alert-channel", "", "", cookieA)
	if rrGet0.Code != http.StatusOK {
		t.Fatalf("initial GET /api/v1/alert-channel = %d, body=%q", rrGet0.Code, rrGet0.Body.String())
	}
	var rawGet0 map[string]any
	if err := json.Unmarshal(rrGet0.Body.Bytes(), &rawGet0); err != nil {
		t.Fatalf("decode initial GET: %v", err)
	}
	if configured, ok := rawGet0["configured"].(bool); !ok || configured {
		t.Fatalf("initial configured = %v, want false", rawGet0["configured"])
	}
	for _, forbidden := range []string{"url", "secret"} {
		if _, exists := rawGet0[forbidden]; exists {
			t.Fatalf("initial GET unexpectedly contains %q: %v", forbidden, rawGet0)
		}
	}

	// DELETE / test when unconfigured -> 404.
	if rr := doRawReq(f.srv, http.MethodDelete, "/api/v1/alert-channel", "application/json", `{}`, cookieA); rr.Code != http.StatusNotFound {
		t.Fatalf("DELETE unconfigured = %d, want 404", rr.Code)
	}
	if rr := doRawReq(f.srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookieA); rr.Code != http.StatusNotFound {
		t.Fatalf("POST /test unconfigured = %d, want 404", rr.Code)
	}

	// §6.3 SSRF table + https-only requirement -> all 400.
	ssrfURLs := []string{
		// Exact §6.3 table (http and https variants)
		"http://127.0.0.1/",
		"http://2130706433/",
		"http://localhost./",
		"http://169.254.169.254/",
		"http://100.100.100.200/",
		"gopher://example.com/",
		"ftp://example.com/",
		"//127.0.0.1/",
		// Same targets over https must still be blocked by ValidateUpstreamURL
		"https://127.0.0.1/",
		"https://2130706433/",
		"https://localhost./",
		"https://169.254.169.254/",
		"https://100.100.100.200/",
		"https://10.0.0.5/",
		"https://192.168.1.1/",
		"https://[::1]/",
		"https://metadata.google.internal/",
		"https://private.internal/hook",
		"https://loopback.test/hook",
		// Public host over plain http -> 400 (https required)
		"http://public.example.com/webhook",
		// Empty / malformed
		"",
		"not-a-url",
	}
	for _, u := range ssrfURLs {
		body, _ := json.Marshal(map[string]any{
			"url":     u,
			"format":  "json",
			"enabled": true,
		})
		rr := doRawReq(f.srv, http.MethodPut, "/api/v1/alert-channel", "application/json", string(body), cookieA)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("PUT url=%q got %d (%s), want 400", u, rr.Code, rr.Body.String())
		}
	}

	// Invalid format -> 400.
	rrBadFmt := doRawReq(f.srv, http.MethodPut, "/api/v1/alert-channel", "application/json",
		`{"url":"https://public.example.com/hook","format":"email","enabled":true}`, cookieA)
	if rrBadFmt.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid format = %d, want 400", rrBadFmt.Code)
	}

	// Valid https URL -> 200 and returns secret once (whsec_ + 32 chars).
	secretWebhookURL := "https://hooks.slack.com/services/T00000/B00000/SUPER_SECRET_SLACK_TOKEN"
	putBody, _ := json.Marshal(map[string]any{
		"url":     secretWebhookURL,
		"format":  "slack",
		"enabled": true,
	})
	rrPut1 := doRawReq(f.srv, http.MethodPut, "/api/v1/alert-channel", "application/json", string(putBody), cookieA)
	if rrPut1.Code != http.StatusOK {
		t.Fatalf("valid PUT /api/v1/alert-channel = %d, body=%q, want 200", rrPut1.Code, rrPut1.Body.String())
	}
	var rawPut1 map[string]any
	if err := json.Unmarshal(rrPut1.Body.Bytes(), &rawPut1); err != nil {
		t.Fatalf("decode PUT response: %v", err)
	}
	if _, hasURL := rawPut1["url"]; hasURL {
		t.Fatalf("PUT response leaked url: %v", rawPut1)
	}
	if strings.Contains(rrPut1.Body.String(), "SUPER_SECRET_SLACK_TOKEN") {
		t.Fatal("PUT response body contains secret webhook URL token")
	}
	secret1, ok := rawPut1["secret"].(string)
	if !ok {
		t.Fatalf("PUT create response missing secret: %v", rawPut1)
	}
	secretRe := regexp.MustCompile(`^whsec_[a-zA-Z0-9]{32}$`)
	if !secretRe.MatchString(secret1) {
		t.Fatalf("secret %q does not match whsec_ + 32 alphanumeric chars", secret1)
	}
	if rawPut1["configured"] != true || rawPut1["kind"] != "webhook" || rawPut1["format"] != "slack" ||
		rawPut1["url_host"] != "hooks.slack.com" || rawPut1["enabled"] != true {
		t.Fatalf("unexpected PUT response fields: %v", rawPut1)
	}

	// Subsequent GET has no secret and no url, only url_host and exact §2.2 E7 fields.
	rrGet1 := doRawReq(f.srv, http.MethodGet, "/api/v1/alert-channel", "", "", cookieA)
	if rrGet1.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/alert-channel = %d, body=%q", rrGet1.Code, rrGet1.Body.String())
	}
	if strings.Contains(rrGet1.Body.String(), secret1) || strings.Contains(rrGet1.Body.String(), "SUPER_SECRET_SLACK_TOKEN") {
		t.Fatal("GET response leaked secret or webhook URL")
	}
	var rawGet1 map[string]any
	if err := json.Unmarshal(rrGet1.Body.Bytes(), &rawGet1); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	wantGetFields := []string{
		"configured", "kind", "format", "url_host", "enabled",
		"last_success_at", "last_failure_at", "consecutive_failures",
	}
	if len(rawGet1) != len(wantGetFields) {
		t.Fatalf("GET field count = %d (%v), want %d", len(rawGet1), rawGet1, len(wantGetFields))
	}
	for _, field := range wantGetFields {
		if _, exists := rawGet1[field]; !exists {
			t.Fatalf("GET missing field %q (got %v)", field, rawGet1)
		}
	}
	if rawGet1["configured"] != true || rawGet1["url_host"] != "hooks.slack.com" || rawGet1["format"] != "slack" {
		t.Fatalf("unexpected GET values: %v", rawGet1)
	}

	// Update without rotate_secret does NOT return secret again.
	rrPut2 := doRawReq(f.srv, http.MethodPut, "/api/v1/alert-channel", "application/json",
		`{"url":"https://public.example.com/new-path","format":"json","enabled":false}`, cookieA)
	if rrPut2.Code != http.StatusOK {
		t.Fatalf("update PUT = %d, body=%q", rrPut2.Code, rrPut2.Body.String())
	}
	var rawPut2 map[string]any
	if err := json.Unmarshal(rrPut2.Body.Bytes(), &rawPut2); err != nil {
		t.Fatalf("decode update PUT: %v", err)
	}
	if _, hasSecret := rawPut2["secret"]; hasSecret {
		t.Fatalf("update PUT without rotate_secret must not return secret: %v", rawPut2)
	}
	if rawPut2["url_host"] != "public.example.com" || rawPut2["format"] != "json" || rawPut2["enabled"] != false {
		t.Fatalf("unexpected update PUT fields: %v", rawPut2)
	}

	// Update WITH rotate_secret: true returns a brand new secret once (immediate invalidation).
	rrPut3 := doRawReq(f.srv, http.MethodPut, "/api/v1/alert-channel", "application/json",
		`{"rotate_secret":true,"enabled":true}`, cookieA)
	if rrPut3.Code != http.StatusOK {
		t.Fatalf("rotate PUT = %d, body=%q", rrPut3.Code, rrPut3.Body.String())
	}
	var rawPut3 map[string]any
	if err := json.Unmarshal(rrPut3.Body.Bytes(), &rawPut3); err != nil {
		t.Fatalf("decode rotate PUT: %v", err)
	}
	secret2, ok := rawPut3["secret"].(string)
	if !ok || !secretRe.MatchString(secret2) {
		t.Fatalf("rotate PUT secret = %q, want whsec_ + 32 chars", secret2)
	}
	if secret2 == secret1 {
		t.Fatal("rotate_secret returned the same secret")
	}

	// Tenant isolation: user B sees unconfigured and cannot delete user A's channel.
	rrGetB := doRawReq(f.srv, http.MethodGet, "/api/v1/alert-channel", "", "", cookieB)
	if rrGetB.Code != http.StatusOK {
		t.Fatalf("user B GET = %d", rrGetB.Code)
	}
	var rawGetB map[string]any
	_ = json.Unmarshal(rrGetB.Body.Bytes(), &rawGetB)
	if rawGetB["configured"] != false {
		t.Fatalf("user B saw configured=%v, want false", rawGetB["configured"])
	}
	if rrDelB := doRawReq(f.srv, http.MethodDelete, "/api/v1/alert-channel", "application/json", `{}`, cookieB); rrDelB.Code != http.StatusNotFound {
		t.Fatalf("user B DELETE = %d, want 404", rrDelB.Code)
	}

	// User A DELETE removes channel; subsequent GET shows configured: false.
	rrDelA := doRawReq(f.srv, http.MethodDelete, "/api/v1/alert-channel", "application/json", `{}`, cookieA)
	if rrDelA.Code != http.StatusOK {
		t.Fatalf("user A DELETE = %d, body=%q, want 200", rrDelA.Code, rrDelA.Body.String())
	}
	rrGetAfterDel := doRawReq(f.srv, http.MethodGet, "/api/v1/alert-channel", "", "", cookieA)
	var rawAfterDel map[string]any
	_ = json.Unmarshal(rrGetAfterDel.Body.Bytes(), &rawAfterDel)
	if rawAfterDel["configured"] != false {
		t.Fatalf("after DELETE configured=%v, want false", rawAfterDel["configured"])
	}

	// Logs must never contain the webhook URL path/token or signing secrets.
	logs := f.logBuf.String()
	for _, secret := range []string{"SUPER_SECRET_SLACK_TOKEN", secret1, secret2, "/new-path"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("logs leaked sensitive value %q:\n%s", secret, logs)
		}
	}
}

// TestAlertChannelSignatureAndPayloadPrivacy covers spec §7 D13 acceptance criterion 2
// plus §4.4 headers, payload v1 fields, and secret/PII exclusion.
func TestAlertChannelSignatureAndPayloadPrivacy(t *testing.T) {
	var (
		mu          sync.Mutex
		gotHeaders  http.Header
		gotBody     []byte
		gotMethod   string
		gotPath     string
		recvCounter int
	)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		recvCounter++
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotHeaders = r.Header.Clone()
		gotBody = body
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()

	store := cloud.NewMemStore(testEncKey)
	logBuf := &bytes.Buffer{}
	now := time.Date(2026, 12, 16, 12, 34, 56, 0, time.UTC)
	srv := NewServer(store, Options{
		Logger:           slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		PublicBaseURL:    "https://mcpgate.fly.dev",
		SSRFLookup:       fakeLookup,
		WebhookTransport: newWebhookTestTransport(receiver),
		Now:              func() time.Time { return now },
	})

	ctx := context.Background()
	user, err := store.UpsertUser(ctx, 9401, "secret-github-login-xyz", "")
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	sess, err := store.CreateSession(ctx, user.ID, now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: sess.ID}

	// Seed a server and API key to verify none of their sensitive fields appear in payloads.
	_, err = store.CreateServer(ctx, user.ID, &cloud.Server{
		Name:      "backend-one",
		URL:       "https://secret-backend-host.example.com/mcp",
		AuthType:  "bearer",
		AuthToken: "secret-backend-token-999",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	plainKey, keyRow, err := store.CreateAPIKey(ctx, user.ID, "my-key")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	// Configure json webhook channel.
	webhookURL := "https://hooks.example.com/secret-hook-path/token123"
	putBody, _ := json.Marshal(map[string]any{
		"url":     webhookURL,
		"format":  "json",
		"enabled": true,
	})
	rrPut := doRawReq(srv, http.MethodPut, "/api/v1/alert-channel", "application/json", string(putBody), cookie)
	if rrPut.Code != http.StatusOK {
		t.Fatalf("PUT channel = %d, body=%q", rrPut.Code, rrPut.Body.String())
	}
	var putResp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(rrPut.Body.Bytes(), &putResp); err != nil {
		t.Fatalf("decode PUT: %v", err)
	}
	if putResp.Secret == "" {
		t.Fatal("expected secret on channel create")
	}

	// Trigger POST /api/v1/alert-channel/test.
	rrTest := doRawReq(srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookie)
	if rrTest.Code != http.StatusOK {
		t.Fatalf("POST /test = %d, body=%q", rrTest.Code, rrTest.Body.String())
	}
	var testResp struct {
		Delivered  bool   `json:"delivered"`
		HTTPStatus int    `json:"http_status"`
		ErrorClass string `json:"error_class"`
	}
	if err := json.Unmarshal(rrTest.Body.Bytes(), &testResp); err != nil {
		t.Fatalf("decode /test: %v", err)
	}
	if !testResp.Delivered || testResp.HTTPStatus != http.StatusNoContent || testResp.ErrorClass != "" {
		t.Fatalf("unexpected /test response: %+v", testResp)
	}

	mu.Lock()
	if recvCounter != 1 {
		mu.Unlock()
		t.Fatalf("receiver got %d calls, want 1", recvCounter)
	}
	if gotMethod != http.MethodPost || gotPath != "/secret-hook-path/token123" {
		mu.Unlock()
		t.Fatalf("receiver got %s %s", gotMethod, gotPath)
	}
	headers1 := gotHeaders.Clone()
	body1 := append([]byte(nil), gotBody...)
	mu.Unlock()

	// Verify required headers (§4.4).
	if ct := headers1.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if ua := headers1.Get("User-Agent"); ua != "mcpgate-cloud-alerts/1" {
		t.Fatalf("User-Agent = %q, want mcpgate-cloud-alerts/1", ua)
	}
	eventID := headers1.Get("X-Mcpgate-Event-Id")
	if eventID == "" {
		t.Fatal("missing X-Mcpgate-Event-Id header")
	}
	ts := headers1.Get("X-Mcpgate-Timestamp")
	if ts != strconv.FormatInt(now.Unix(), 10) {
		t.Fatalf("X-Mcpgate-Timestamp = %q, want %d", ts, now.Unix())
	}
	sig := headers1.Get("X-Mcpgate-Signature")
	mac := hmac.New(sha256.New, []byte(putResp.Secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body1)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sig != wantSig {
		t.Fatalf("X-Mcpgate-Signature = %q, want %q", sig, wantSig)
	}

	// Verify v1 JSON payload structure.
	var payload map[string]any
	if err := json.Unmarshal(body1, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload["version"] != float64(1) || payload["event"] != "test" || payload["scope"] != "tenant" ||
		payload["user_id"] != user.ID || payload["dashboard_url"] != "https://mcpgate.fly.dev/dashboard" {
		t.Fatalf("unexpected v1 payload: %v", payload)
	}
	if _, hasResolvedAt := payload["resolved_at"]; !hasResolvedAt || payload["resolved_at"] != nil {
		t.Fatalf("payload resolved_at = %v (exists=%v), want null", payload["resolved_at"], hasResolvedAt)
	}

	// Tenant payload privacy: never contains GitHub login, backend URLs, tokens, key prefixes/hashes, or webhook secret.
	bodyStr := string(body1)
	for _, forbidden := range []string{
		"secret-github-login-xyz",
		"secret-backend-host.example.com",
		"secret-backend-token-999",
		plainKey,
		keyRow.KeyPrefix,
		keyRow.KeyHash,
		putResp.Secret,
		"token123",
	} {
		if strings.Contains(bodyStr, forbidden) {
			t.Fatalf("webhook payload leaked forbidden value %q: %s", forbidden, bodyStr)
		}
	}

	// Rotate secret (OQ-19): immediate invalidation — next send signs with new secret only.
	rrRot := doRawReq(srv, http.MethodPut, "/api/v1/alert-channel", "application/json", `{"rotate_secret":true}`, cookie)
	if rrRot.Code != http.StatusOK {
		t.Fatalf("rotate PUT = %d, body=%q", rrRot.Code, rrRot.Body.String())
	}
	var rotResp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(rrRot.Body.Bytes(), &rotResp); err != nil {
		t.Fatalf("decode rotate PUT: %v", err)
	}
	if rotResp.Secret == "" || rotResp.Secret == putResp.Secret {
		t.Fatalf("expected new rotated secret, got %q", rotResp.Secret)
	}
	rrTest2 := doRawReq(srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookie)
	if rrTest2.Code != http.StatusOK {
		t.Fatalf("POST /test after rotate = %d, body=%q", rrTest2.Code, rrTest2.Body.String())
	}
	mu.Lock()
	ts2 := gotHeaders.Get("X-Mcpgate-Timestamp")
	sig2 := gotHeaders.Get("X-Mcpgate-Signature")
	body2 := append([]byte(nil), gotBody...)
	mu.Unlock()
	if sig2 != signWebhookBody(rotResp.Secret, ts2, body2) {
		t.Fatalf("post-rotate signature %q did not match new secret", sig2)
	}
	if sig2 == signWebhookBody(putResp.Secret, ts2, body2) {
		t.Fatal("post-rotate signature still matched old secret")
	}
}

// TestAlertChannelSlackAndDiscordFormats covers spec §7 D13 acceptance criterion 3:
//   - format=slack body is {"text": ...}
//   - format=discord body is {"content": ...}
func TestAlertChannelSlackAndDiscordFormats(t *testing.T) {
	var (
		mu      sync.Mutex
		gotBody []byte
		gotSig  string
		gotTS   string
	)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = b
		gotSig = r.Header.Get("X-Mcpgate-Signature")
		gotTS = r.Header.Get("X-Mcpgate-Timestamp")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	store := cloud.NewMemStore(testEncKey)
	now := time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC)
	srv := NewServer(store, Options{
		SSRFLookup:       fakeLookup,
		WebhookTransport: newWebhookTestTransport(receiver),
		Now:              func() time.Time { return now },
	})

	ctx := context.Background()
	user, _ := store.UpsertUser(ctx, 9402, "fmt-user-login", "")
	sess, _ := store.CreateSession(ctx, user.ID, now.Add(24*time.Hour))
	cookie := &http.Cookie{Name: sessionCookieName, Value: sess.ID}

	cases := []struct {
		format    string
		wantField string
	}{
		{"slack", "text"},
		{"discord", "content"},
	}

	var currentSecret string
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			putBody, _ := json.Marshal(map[string]any{
				"url":     "https://hooks.example.com/" + tc.format,
				"format":  tc.format,
				"enabled": true,
			})
			rrPut := doRawReq(srv, http.MethodPut, "/api/v1/alert-channel", "application/json", string(putBody), cookie)
			if rrPut.Code != http.StatusOK {
				t.Fatalf("PUT %s = %d, body=%q", tc.format, rrPut.Code, rrPut.Body.String())
			}
			var putResp struct {
				Secret string `json:"secret"`
			}
			_ = json.Unmarshal(rrPut.Body.Bytes(), &putResp)
			if putResp.Secret != "" {
				currentSecret = putResp.Secret
			}

			rrTest := doRawReq(srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookie)
			if rrTest.Code != http.StatusOK {
				t.Fatalf("POST /test (%s) = %d, body=%q", tc.format, rrTest.Code, rrTest.Body.String())
			}
			var resp struct {
				Delivered  bool   `json:"delivered"`
				HTTPStatus int    `json:"http_status"`
				ErrorClass string `json:"error_class"`
			}
			_ = json.Unmarshal(rrTest.Body.Bytes(), &resp)
			if !resp.Delivered || resp.HTTPStatus != http.StatusOK {
				t.Fatalf("test response (%s) = %+v, want delivered=true http_status=200", tc.format, resp)
			}

			mu.Lock()
			bodyCopy := append([]byte(nil), gotBody...)
			sigCopy := gotSig
			tsCopy := gotTS
			mu.Unlock()

			var parsed map[string]any
			if err := json.Unmarshal(bodyCopy, &parsed); err != nil {
				t.Fatalf("unmarshal %s body %q: %v", tc.format, string(bodyCopy), err)
			}
			if len(parsed) != 1 {
				t.Fatalf("%s body has %d keys (%v), want 1 (%q)", tc.format, len(parsed), parsed, tc.wantField)
			}
			msg, ok := parsed[tc.wantField].(string)
			if !ok || strings.TrimSpace(msg) == "" {
				t.Fatalf("%s body[%q] = %v, want non-empty string", tc.format, tc.wantField, parsed[tc.wantField])
			}
			if strings.Contains(msg, "fmt-user-login") {
				t.Fatalf("%s body leaked GitHub login: %q", tc.format, msg)
			}

			// Signature still matches the exact serialized body.
			mac := hmac.New(sha256.New, []byte(currentSecret))
			mac.Write([]byte(tsCopy + "."))
			mac.Write(bodyCopy)
			wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
			if sigCopy != wantSig {
				t.Fatalf("%s signature = %q, want %q", tc.format, sigCopy, wantSig)
			}
		})
	}
}

// TestAlertChannelNoRedirects covers spec §7 D13 acceptance criterion 4:
//   - A receiver returning 302 -> not followed, recorded http_status=302, delivered=false.
func TestAlertChannelNoRedirects(t *testing.T) {
	var redirectTargetHits atomic.Int32
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			redirectTargetHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/redirected", http.StatusFound)
	}))
	defer receiver.Close()

	store := cloud.NewMemStore(testEncKey)
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	srv := NewServer(store, Options{
		SSRFLookup:       fakeLookup,
		WebhookTransport: newWebhookTestTransport(receiver),
		Now:              func() time.Time { return now },
	})

	ctx := context.Background()
	user, _ := store.UpsertUser(ctx, 9403, "redir-user", "")
	sess, _ := store.CreateSession(ctx, user.ID, now.Add(24*time.Hour))
	cookie := &http.Cookie{Name: sessionCookieName, Value: sess.ID}

	rrPut := doRawReq(srv, http.MethodPut, "/api/v1/alert-channel", "application/json",
		`{"url":"https://hooks.example.com/start","format":"json","enabled":true}`, cookie)
	if rrPut.Code != http.StatusOK {
		t.Fatalf("PUT = %d, body=%q", rrPut.Code, rrPut.Body.String())
	}

	rrTest := doRawReq(srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookie)
	if rrTest.Code != http.StatusOK {
		t.Fatalf("POST /test = %d, body=%q", rrTest.Code, rrTest.Body.String())
	}
	var resp struct {
		Delivered  bool   `json:"delivered"`
		HTTPStatus int    `json:"http_status"`
		ErrorClass string `json:"error_class"`
	}
	if err := json.Unmarshal(rrTest.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /test: %v", err)
	}
	if resp.Delivered {
		t.Fatalf("expected delivered=false on 302, got %+v", resp)
	}
	if resp.HTTPStatus != http.StatusFound {
		t.Fatalf("http_status = %d, want 302", resp.HTTPStatus)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times, want 0 (redirects must not be followed)", redirectTargetHits.Load())
	}
}

// TestAlertChannelDialTimeRebinding covers spec §7 D13 acceptance criterion 5:
//   - Fake resolver returns a public IP at save time and 127.0.0.1 at send time
//   - Blocked at dial time via real cloud.SSRFResolver.DialContext with error_class="ssrf_blocked"
func TestAlertChannelDialTimeRebinding(t *testing.T) {
	var rebindToLoopback atomic.Bool
	rebindLookup := func(_ context.Context, host string) ([]net.IP, error) {
		if rebindToLoopback.Load() {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}

	store := cloud.NewMemStore(testEncKey)
	logBuf := &bytes.Buffer{}
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	// No WebhookTransport override: exercises the production SSRFResolver.DialContext path.
	srv := NewServer(store, Options{
		Logger:     slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		SSRFLookup: rebindLookup,
		Now:        func() time.Time { return now },
	})

	ctx := context.Background()
	user, _ := store.UpsertUser(ctx, 9404, "rebind-user", "")
	sess, _ := store.CreateSession(ctx, user.ID, now.Add(24*time.Hour))
	cookie := &http.Cookie{Name: sessionCookieName, Value: sess.ID}

	secretURL := "https://rebind.example.com/secret-rebind-token-777"
	putBody, _ := json.Marshal(map[string]any{
		"url":     secretURL,
		"format":  "json",
		"enabled": true,
	})
	rrPut := doRawReq(srv, http.MethodPut, "/api/v1/alert-channel", "application/json", string(putBody), cookie)
	if rrPut.Code != http.StatusOK {
		t.Fatalf("PUT at save time = %d, body=%q, want 200", rrPut.Code, rrPut.Body.String())
	}

	// Flip DNS to 127.0.0.1 before sending.
	rebindToLoopback.Store(true)

	rrTest := doRawReq(srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookie)
	if rrTest.Code != http.StatusOK {
		t.Fatalf("POST /test = %d, body=%q, want 200", rrTest.Code, rrTest.Body.String())
	}
	var resp struct {
		Delivered  bool   `json:"delivered"`
		HTTPStatus int    `json:"http_status"`
		ErrorClass string `json:"error_class"`
	}
	if err := json.Unmarshal(rrTest.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /test: %v", err)
	}
	if resp.Delivered || resp.HTTPStatus != 0 || resp.ErrorClass != "ssrf_blocked" {
		t.Fatalf("rebind response = %+v, want delivered=false http_status=0 error_class=ssrf_blocked", resp)
	}

	// Ensure the secret URL token never leaked into logs on dial failure.
	if strings.Contains(logBuf.String(), "secret-rebind-token-777") {
		t.Fatalf("logs leaked webhook URL on dial failure:\n%s", logBuf.String())
	}
}

// TestAlertChannelTestRateLimit covers spec §7 D13 acceptance criterion 6:
//   - 6th test send within an hour -> 429
//   - Another user is not affected
//   - After 1 hour window passes, sends are allowed again
func TestAlertChannelTestRateLimit(t *testing.T) {
	var hits atomic.Int32
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	store := cloud.NewMemStore(testEncKey)
	now := time.Date(2026, 12, 16, 16, 0, 0, 0, time.UTC)
	srv := NewServer(store, Options{
		SSRFLookup:       fakeLookup,
		WebhookTransport: newWebhookTestTransport(receiver),
		Now:              func() time.Time { return now },
	})

	ctx := context.Background()
	uA, _ := store.UpsertUser(ctx, 9405, "rl-user-a", "")
	sA, _ := store.CreateSession(ctx, uA.ID, now.Add(24*time.Hour))
	cookieA := &http.Cookie{Name: sessionCookieName, Value: sA.ID}

	uB, _ := store.UpsertUser(ctx, 9406, "rl-user-b", "")
	sB, _ := store.CreateSession(ctx, uB.ID, now.Add(24*time.Hour))
	cookieB := &http.Cookie{Name: sessionCookieName, Value: sB.ID}

	for _, c := range []*http.Cookie{cookieA, cookieB} {
		rr := doRawReq(srv, http.MethodPut, "/api/v1/alert-channel", "application/json",
			`{"url":"https://hooks.example.com/rl","format":"json","enabled":true}`, c)
		if rr.Code != http.StatusOK {
			t.Fatalf("PUT channel = %d, body=%q", rr.Code, rr.Body.String())
		}
	}

	// First 5 test sends for user A succeed.
	for i := 1; i <= 5; i++ {
		rr := doRawReq(srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookieA)
		if rr.Code != http.StatusOK {
			t.Fatalf("test send #%d = %d, body=%q, want 200", i, rr.Code, rr.Body.String())
		}
	}
	if hits.Load() != 5 {
		t.Fatalf("receiver hits = %d, want 5", hits.Load())
	}

	// 6th test send within the same hour -> 429 (and no outbound request).
	rr6 := doRawReq(srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookieA)
	if rr6.Code != http.StatusTooManyRequests {
		t.Fatalf("6th test send = %d, body=%q, want 429", rr6.Code, rr6.Body.String())
	}
	if hits.Load() != 5 {
		t.Fatalf("receiver hits after 429 = %d, want 5 (must not dial when rate limited)", hits.Load())
	}

	// User B still has their own independent 5/hour allowance.
	rrB := doRawReq(srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookieB)
	if rrB.Code != http.StatusOK {
		t.Fatalf("user B 1st test send = %d, want 200", rrB.Code)
	}

	// Advance clock by 1 hour -> user A can send again.
	now = now.Add(time.Hour)
	rrAfter := doRawReq(srv, http.MethodPost, "/api/v1/alert-channel/test", "application/json", `{}`, cookieA)
	if rrAfter.Code != http.StatusOK {
		t.Fatalf("user A test send after 1h = %d, body=%q, want 200", rrAfter.Code, rrAfter.Body.String())
	}
}

// TestWebhookSenderErrorClassesAndResponseCap verifies 4xx/5xx classification,
// timeout classification, TLS error classification, and the 4 KiB body read cap.
func TestWebhookSenderErrorClassesAndResponseCap(t *testing.T) {
	now := time.Date(2026, 12, 16, 17, 0, 0, 0, time.UTC)

	t.Run("http_4xx_and_5xx", func(t *testing.T) {
		var status atomic.Int32
		receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(int(status.Load()))
			_, _ = w.Write([]byte("secret-upstream-error-body-must-never-leak"))
		}))
		defer receiver.Close()

		sender := newWebhookSender(fakeLookup, func() time.Time { return now }, newWebhookTestTransport(receiver), webhookTimeout)
		ch := &cloud.AlertChannel{
			Format: "json",
			URL:    "https://hooks.example.com/err",
			Secret: "whsec_01234567890123456789012345678901",
		}
		p := webhookPayload{Version: 1, ID: "al_test", Event: "test", Rule: "test", Scope: "tenant", FiredAt: now}

		status.Store(http.StatusBadRequest)
		res := sender.Send(context.Background(), ch, "evt_1", p)
		if res.Delivered || res.HTTPStatus != 400 || res.ErrorClass != "http_4xx" {
			t.Fatalf("400 result = %+v, want delivered=false http_status=400 error_class=http_4xx", res)
		}

		status.Store(http.StatusInternalServerError)
		res = sender.Send(context.Background(), ch, "evt_2", p)
		if res.Delivered || res.HTTPStatus != 500 || res.ErrorClass != "http_5xx" {
			t.Fatalf("500 result = %+v, want delivered=false http_status=500 error_class=http_5xx", res)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		unblock := make(chan struct{})
		receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-unblock:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(unblock)
			receiver.Close()
		}()

		sender := newWebhookSender(fakeLookup, func() time.Time { return now }, newWebhookTestTransport(receiver), 100*time.Millisecond)
		ch := &cloud.AlertChannel{
			Format: "json",
			URL:    "https://hooks.example.com/slow",
			Secret: "whsec_01234567890123456789012345678901",
		}
		p := webhookPayload{Version: 1, ID: "al_test", Event: "test", Rule: "test", Scope: "tenant", FiredAt: now}

		res := sender.Send(context.Background(), ch, "evt_slow", p)
		if res.Delivered || res.HTTPStatus != 0 || res.ErrorClass != "timeout" {
			t.Fatalf("timeout result = %+v, want delivered=false http_status=0 error_class=timeout", res)
		}
	})

	t.Run("large_response_capped_at_4KiB", func(t *testing.T) {
		receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("A"), 256*1024))
		}))
		defer receiver.Close()

		sender := newWebhookSender(fakeLookup, func() time.Time { return now }, newWebhookTestTransport(receiver), webhookTimeout)
		ch := &cloud.AlertChannel{
			Format: "json",
			URL:    "https://hooks.example.com/big",
			Secret: "whsec_01234567890123456789012345678901",
		}
		p := webhookPayload{Version: 1, ID: "al_test", Event: "test", Rule: "test", Scope: "tenant", FiredAt: now}

		res := sender.Send(context.Background(), ch, "evt_big", p)
		if !res.Delivered || res.HTTPStatus != http.StatusOK || res.ErrorClass != "" {
			t.Fatalf("large response result = %+v, want delivered=true http_status=200", res)
		}
	})

	t.Run("non_https_rejected_at_send_time", func(t *testing.T) {
		sender := newWebhookSender(fakeLookup, func() time.Time { return now }, nil, webhookTimeout)
		ch := &cloud.AlertChannel{
			Format: "json",
			URL:    "http://hooks.example.com/plain",
			Secret: "whsec_01234567890123456789012345678901",
		}
		p := webhookPayload{Version: 1, ID: "al_test", Event: "test", Rule: "test", Scope: "tenant", FiredAt: now}

		res := sender.Send(context.Background(), ch, "evt_http", p)
		if res.Delivered || res.HTTPStatus != 0 || res.ErrorClass != "ssrf_blocked" {
			t.Fatalf("non-https result = %+v, want delivered=false http_status=0 error_class=ssrf_blocked", res)
		}
	})

	t.Run("tls_and_dns_classification", func(t *testing.T) {
		// Untrusted self-signed TLS cert -> error_class="tls".
		receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer receiver.Close()

		targetAddr := receiver.Listener.Addr().String()
		untrustedTr := &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, targetAddr)
			},
		}
		senderTLS := newWebhookSender(fakeLookup, func() time.Time { return now }, untrustedTr, webhookTimeout)
		ch := &cloud.AlertChannel{
			Format: "json",
			URL:    "https://hooks.example.com/tls",
			Secret: "whsec_01234567890123456789012345678901",
		}
		p := webhookPayload{Version: 1, ID: "al_test", Event: "test", Rule: "test", Scope: "tenant", FiredAt: now}
		resTLS := senderTLS.Send(context.Background(), ch, "evt_tls", p)
		if resTLS.Delivered || resTLS.HTTPStatus != 0 || resTLS.ErrorClass != "tls" {
			t.Fatalf("tls error result = %+v, want delivered=false http_status=0 error_class=tls", resTLS)
		}

		// DNS failure -> error_class="dns".
		dnsFailLookup := func(_ context.Context, host string) ([]net.IP, error) {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		senderDNS := newWebhookSender(dnsFailLookup, func() time.Time { return now }, nil, webhookTimeout)
		resDNS := senderDNS.Send(context.Background(), ch, "evt_dns", p)
		if resDNS.Delivered || resDNS.HTTPStatus != 0 || resDNS.ErrorClass != "dns" {
			t.Fatalf("dns error result = %+v, want delivered=false http_status=0 error_class=dns", resDNS)
		}
	})
}

// TestAlertChannelEncryptedAtRestSQLite verifies that saving a channel via
// PUT /api/v1/alert-channel against SQLiteStore encrypts both URL and secret
// on disk (neither appears in plaintext in the SQLite file).
func TestAlertChannelEncryptedAtRestSQLite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cloud.db")
	store, err := cloud.Open(dbPath, testEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	now := time.Date(2026, 12, 16, 18, 0, 0, 0, time.UTC)
	srv := NewServer(store, Options{
		SSRFLookup: fakeLookup,
		Now:        func() time.Time { return now },
	})

	ctx := context.Background()
	u, err := store.UpsertUser(ctx, 9499, "sqlite-chan-user", "")
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	sess, err := store.CreateSession(ctx, u.ID, now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: sess.ID}

	secretToken := "UNIQUE_WEBHOOK_PATH_SECRET_987654"
	putBody, _ := json.Marshal(map[string]any{
		"url":     "https://hooks.slack.com/services/" + secretToken,
		"format":  "slack",
		"enabled": true,
	})
	rrPut := doRawReq(srv, http.MethodPut, "/api/v1/alert-channel", "application/json", string(putBody), cookie)
	if rrPut.Code != http.StatusOK {
		t.Fatalf("PUT = %d, body=%q", rrPut.Code, rrPut.Body.String())
	}
	var putResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rrPut.Body.Bytes(), &putResp)
	if putResp.Secret == "" {
		t.Fatal("missing secret on PUT")
	}

	if err := store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if bytes.Contains(raw, []byte(secretToken)) {
		t.Fatal("SQLite file contains webhook URL plaintext")
	}
	if bytes.Contains(raw, []byte(putResp.Secret)) {
		t.Fatal("SQLite file contains webhook signing secret plaintext")
	}
}
