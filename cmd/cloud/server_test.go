package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

var testEncKey = []byte("0123456789abcdef0123456789abcdef")

// fakeLookup resolves "public.example.com" and "other.example.com" to a
// public IP, "private.internal" to RFC 1918, and "loopback.test" to 127.0.0.1
// so no test ever hits real DNS or the network.
func fakeLookup(_ context.Context, host string) ([]net.IP, error) {
	switch host {
	case "public.example.com", "other.example.com", "updated.example.com":
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	case "private.internal":
		return []net.IP{net.ParseIP("10.0.0.5")}, nil
	case "loopback.test":
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	case "localhost":
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	default:
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
}

type testFixture struct {
	store     *cloud.MemStore
	srv       *Server
	logBuf    *bytes.Buffer
	now       time.Time
	pokeCount atomic.Int32
	pokeSrv   *httptest.Server
	ghSrv     *httptest.Server
	ghUser    struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		AvatarURL string `json:"avatar_url"`
	}
}

func newTestFixture(t *testing.T, configureOAuth bool) *testFixture {
	t.Helper()
	f := &testFixture{
		store:  cloud.NewMemStore(testEncKey),
		logBuf: &bytes.Buffer{},
		now:    time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC),
	}
	f.ghUser.ID = 424242
	f.ghUser.Login = "octocat"
	f.ghUser.AvatarURL = "https://avatars.example.com/u/424242"

	// Local stub standing in for github.com OAuth token + user info API.
	f.ghSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth/access_token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if r.FormValue("code") == "bad-code" {
				http.Error(w, `{"error":"bad_verification_code"}`, http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "gho_SUPER_SECRET_OAUTH_TOKEN_12345",
				"token_type":   "bearer",
				"scope":        "read:user",
			})
		case "/user":
			if r.Header.Get("Authorization") != "Bearer gho_SUPER_SECRET_OAUTH_TOKEN_12345" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(f.ghUser)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.ghSrv.Close)

	// Local stub standing in for the gateway's POST /admin/tenants/reload.
	f.pokeSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/admin/tenants/reload" {
			http.Error(w, "unexpected poke", http.StatusBadRequest)
			return
		}
		if r.Header.Get("X-Tenant-Reload-Secret") != "reload-secret-xyz" {
			http.Error(w, "bad secret", http.StatusUnauthorized)
			return
		}
		f.pokeCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","tenant_backends":1}`))
	}))
	t.Cleanup(f.pokeSrv.Close)

	opts := Options{
		Logger:             slog.New(slog.NewJSONHandler(f.logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		GatewayPokeURL:     f.pokeSrv.URL + "/admin/tenants/reload",
		TenantReloadSecret: "reload-secret-xyz",
		SSRFLookup:         fakeLookup,
		HTTPClient:         f.ghSrv.Client(),
		Now:                func() time.Time { return f.now },
	}
	if configureOAuth {
		opts.GitHubClientID = "test-client-id"
		opts.GitHubClientSecret = "test-client-secret-SHOULD-NOT-LOG"
		opts.OAuthCallbackURL = "https://cloud.example.com/auth/github/callback"
		opts.OAuthEndpoint = oauth2.Endpoint{
			AuthURL:  f.ghSrv.URL + "/login/oauth/authorize",
			TokenURL: f.ghSrv.URL + "/login/oauth/access_token",
		}
		opts.GitHubAPIBaseURL = f.ghSrv.URL
	}
	f.srv = NewServer(f.store, opts)
	return f
}

func (f *testFixture) createSessionCookie(t *testing.T, githubID int64, login string) (*cloud.User, *http.Cookie) {
	t.Helper()
	ctx := context.Background()
	u, err := f.store.UpsertUser(ctx, githubID, login, "")
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	sess, err := f.store.CreateSession(ctx, u.ID, f.now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return u, &http.Cookie{Name: sessionCookieName, Value: sess.ID}
}

func doReq(h http.Handler, method, target string, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	req.RemoteAddr = "198.51.100.10:54321"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func findCookie(rr *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rr.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestHealthzWithoutOAuthEnv(t *testing.T) {
	f := newTestFixture(t, false)
	rr := doReq(f.srv, http.MethodGet, "/healthz", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"ok"`) {
		t.Fatalf("/healthz body = %q, want ok", rr.Body.String())
	}
}

func TestOAuthMissingEnvReturns503(t *testing.T) {
	for _, tc := range []struct {
		name     string
		id       string
		secret   string
		callback string
	}{
		{"all missing", "", "", ""},
		{"missing id", "", "sec", "https://example.com/cb"},
		{"missing secret", "id", "", "https://example.com/cb"},
		{"missing callback", "id", "sec", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := cloud.NewMemStore(testEncKey)
			srv := NewServer(store, Options{
				GitHubClientID:     tc.id,
				GitHubClientSecret: tc.secret,
				OAuthCallbackURL:   tc.callback,
			})
			for _, path := range []string{"/auth/github/login", "/auth/github/callback?state=x&code=y"} {
				rr := doReq(srv, http.MethodGet, path, "")
				if rr.Code != http.StatusServiceUnavailable {
					t.Fatalf("%s status = %d, want 503", path, rr.Code)
				}
				if !strings.Contains(strings.ToLower(rr.Body.String()), "oauth") {
					t.Fatalf("%s body = %q, want clear OAuth-not-configured message", path, rr.Body.String())
				}
			}
		})
	}
}

func TestOAuthLoginCallbackHappyPathAndLogout(t *testing.T) {
	f := newTestFixture(t, true)

	// Step 1: GET /auth/github/login redirects to GitHub with random state cookie.
	loginRR := doReq(f.srv, http.MethodGet, "/auth/github/login", "")
	if loginRR.Code != http.StatusFound {
		t.Fatalf("login status = %d, want 302", loginRR.Code)
	}
	loc, err := url.Parse(loginRR.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}
	state := loc.Query().Get("state")
	if len(state) < 32 {
		t.Fatalf("state length = %d, want >= 32", len(state))
	}
	stateCookie := findCookie(loginRR, oauthStateCookieName)
	if stateCookie == nil || stateCookie.Value != state {
		t.Fatalf("state cookie = %+v, want value %q", stateCookie, state)
	}
	if !stateCookie.HttpOnly || !stateCookie.Secure || stateCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("state cookie flags insecure: %+v", stateCookie)
	}

	// Step 2: GET /auth/github/callback verifies state, exchanges code, upserts user, sets session cookie.
	cbURL := "/auth/github/callback?state=" + url.QueryEscape(state) + "&code=valid-code"
	cbRR := doReq(f.srv, http.MethodGet, cbURL, "", stateCookie)
	if cbRR.Code != http.StatusFound {
		t.Fatalf("callback status = %d, body=%q, want 302", cbRR.Code, cbRR.Body.String())
	}
	if cbRR.Header().Get("Location") != "/dashboard" {
		t.Fatalf("callback redirect = %q, want /dashboard", cbRR.Header().Get("Location"))
	}
	sessCookie := findCookie(cbRR, sessionCookieName)
	if sessCookie == nil || len(sessCookie.Value) != 64 {
		t.Fatalf("session cookie = %+v, want 64-char hex token", sessCookie)
	}
	if !sessCookie.HttpOnly || !sessCookie.Secure || sessCookie.SameSite != http.SameSiteLaxMode || sessCookie.Path != "/" {
		t.Fatalf("session cookie flags = %+v, want HttpOnly; Secure; SameSite=Lax; Path=/", sessCookie)
	}
	sessRow, err := f.store.SessionByID(context.Background(), sessCookie.Value)
	if err != nil {
		t.Fatalf("SessionByID: %v", err)
	}
	if !sessCookie.Expires.UTC().Truncate(time.Second).Equal(sessRow.ExpiresAt.UTC().Truncate(time.Second)) {
		t.Fatalf("cookie Expires=%v != session ExpiresAt=%v", sessCookie.Expires, sessRow.ExpiresAt)
	}
	firstUserID := sessRow.UserID

	// Step 3: Returning login with same GitHub ID (even renamed) keeps the exact same tenant ID.
	f.ghUser.Login = "octocat-newname"
	loginRR2 := doReq(f.srv, http.MethodGet, "/auth/github/login", "")
	state2 := findCookie(loginRR2, oauthStateCookieName)
	cbRR2 := doReq(f.srv, http.MethodGet, "/auth/github/callback?state="+url.QueryEscape(state2.Value)+"&code=valid-code", "", state2)
	if cbRR2.Code != http.StatusFound {
		t.Fatalf("second callback status = %d, want 302", cbRR2.Code)
	}
	sessCookie2 := findCookie(cbRR2, sessionCookieName)
	sessRow2, err := f.store.SessionByID(context.Background(), sessCookie2.Value)
	if err != nil {
		t.Fatalf("SessionByID (2nd): %v", err)
	}
	if sessRow2.UserID != firstUserID {
		t.Fatalf("second login created new user %q, want same tenant %q", sessRow2.UserID, firstUserID)
	}
	u, err := f.store.UserByID(context.Background(), firstUserID)
	if err != nil || u.GitHubLogin != "octocat-newname" {
		t.Fatalf("user after upsert = %+v, err=%v", u, err)
	}

	// Step 4: GET /auth/logout deletes session from store and clears cookie.
	logoutRR := doReq(f.srv, http.MethodGet, "/auth/logout", "", sessCookie)
	if logoutRR.Code != http.StatusFound {
		t.Fatalf("logout status = %d, want 302", logoutRR.Code)
	}
	if _, err := f.store.SessionByID(context.Background(), sessCookie.Value); err == nil {
		t.Fatal("session still exists in store after logout")
	}
	cleared := findCookie(logoutRR, sessionCookieName)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("logout did not clear session cookie: %+v", cleared)
	}

	// Logs must never contain the session token, OAuth access token, or client secret.
	logs := f.logBuf.String()
	for _, secret := range []string{sessCookie.Value, sessCookie2.Value, "gho_SUPER_SECRET_OAUTH_TOKEN_12345", "test-client-secret-SHOULD-NOT-LOG"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret %q leaked into logs", secret)
		}
	}
}

func TestOAuthBadStateRejected(t *testing.T) {
	f := newTestFixture(t, true)

	// Missing state cookie.
	rr := doReq(f.srv, http.MethodGet, "/auth/github/callback?state=abc&code=123", "")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("missing cookie status = %d, want 400", rr.Code)
	}
	// Mismatched state.
	rr = doReq(f.srv, http.MethodGet, "/auth/github/callback?state=wrong&code=123", "", &http.Cookie{
		Name: oauthStateCookieName, Value: "expected",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("mismatched state status = %d, want 400", rr.Code)
	}
	// Missing code.
	rr = doReq(f.srv, http.MethodGet, "/auth/github/callback?state=same", "", &http.Cookie{
		Name: oauthStateCookieName, Value: "same",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("missing code status = %d, want 400", rr.Code)
	}
}

func TestSessionRequiredOnEveryAPAndDashboardRoute(t *testing.T) {
	f := newTestFixture(t, true)

	apiRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/servers"},
		{http.MethodPost, "/api/v1/servers"},
		{http.MethodPut, "/api/v1/servers/srv_12345678"},
		{http.MethodDelete, "/api/v1/servers/srv_12345678"},
		{http.MethodPost, "/api/v1/servers/demo"},
		{http.MethodGet, "/api/v1/keys"},
		{http.MethodPost, "/api/v1/keys"},
		{http.MethodPost, "/api/v1/keys/k_12345678/roll"},
		{http.MethodPost, "/api/v1/keys/k_12345678/revoke"},
		{http.MethodGet, "/api/v1/usage"},
	}

	// Create an expired session to test expiry rejection too.
	u, err := f.store.UpsertUser(context.Background(), 9001, "expireduser", "")
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	expSess, err := f.store.CreateSession(context.Background(), u.ID, f.now.Add(-1*time.Minute))
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	expiredCookie := &http.Cookie{Name: sessionCookieName, Value: expSess.ID}
	bogusCookie := &http.Cookie{Name: sessionCookieName, Value: "not-a-real-session"}

	for _, r := range apiRoutes {
		for _, tc := range []struct {
			label  string
			cookie *http.Cookie
		}{
			{"no cookie", nil},
			{"bogus cookie", bogusCookie},
			{"expired cookie", expiredCookie},
		} {
			var rr *httptest.ResponseRecorder
			if tc.cookie != nil {
				rr = doReq(f.srv, r.method, r.path, "", tc.cookie)
			} else {
				rr = doReq(f.srv, r.method, r.path, "")
			}
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s (%s): status = %d, want 401", r.method, r.path, tc.label, rr.Code)
			}
		}
	}

	for _, path := range []string{"/", "/dashboard"} {
		for _, cookie := range []*http.Cookie{nil, bogusCookie, expiredCookie} {
			var rr *httptest.ResponseRecorder
			if cookie != nil {
				rr = doReq(f.srv, http.MethodGet, path, "", cookie)
			} else {
				rr = doReq(f.srv, http.MethodGet, path, "")
			}
			if rr.Code != http.StatusFound {
				t.Fatalf("GET %s: status = %d, want 302 redirect to login", path, rr.Code)
			}
			loc := rr.Header().Get("Location")
			if !strings.Contains(loc, "login") {
				t.Fatalf("GET %s redirect Location = %q, want login", path, loc)
			}
		}
	}
}

func TestServerCRUDLimitSSRFAndPoke(t *testing.T) {
	f := newTestFixture(t, true)
	u, cookie := f.createSessionCookie(t, 1001, "alice")

	// SSRF rejection at registration time.
	ssrfURLs := []string{
		"http://127.0.0.1:9000/mcp",
		"http://localhost:9000/mcp",
		"http://localhost./mcp",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/",
		"http://private.internal/mcp",
		"http://loopback.test/mcp",
		"http://2130706433/",
		"gopher://public.example.com/",
		"ftp://public.example.com/",
		"//127.0.0.1/mcp",
	}
	for _, badURL := range ssrfURLs {
		body, _ := json.Marshal(map[string]any{"name": "bad", "url": badURL})
		rr := doReq(f.srv, http.MethodPost, "/api/v1/servers", string(body), cookie)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("SSRF URL %q: status = %d, want 400 (body=%q)", badURL, rr.Code, rr.Body.String())
		}
	}

	// Create a valid server with a secret bearer token.
	secretToken := "sk-backend-SUPER-SECRET-9999"
	createBody := `{"name":"github","url":"https://public.example.com/mcp","auth_type":"bearer","auth_token":"` + secretToken + `","timeout_ms":5000,"tool_filter":["search"]}`
	rr := doReq(f.srv, http.MethodPost, "/api/v1/servers", createBody, cookie)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/servers status = %d, body=%q, want 201", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), secretToken) {
		t.Fatal("backend auth_token leaked in POST /api/v1/servers response")
	}
	var created struct {
		ID           string   `json:"id"`
		Name         string   `json:"name"`
		URL          string   `json:"url"`
		AuthType     string   `json:"auth_type"`
		HasAuthToken bool     `json:"has_auth_token"`
		TimeoutMS    int      `json:"timeout_ms"`
		ToolFilter   []string `json:"tool_filter"`
		GatewayPath  string   `json:"gateway_path"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.ID == "" || created.Name != "github" || !created.HasAuthToken || created.GatewayPath != "/mcp/"+u.ID+"/github" {
		t.Fatalf("created = %+v", created)
	}
	if f.pokeCount.Load() != 1 {
		t.Fatalf("pokeCount after create = %d, want 1", f.pokeCount.Load())
	}

	// List servers: never leaks backend token.
	listRR := doReq(f.srv, http.MethodGet, "/api/v1/servers", "", cookie)
	if listRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/servers status = %d", listRR.Code)
	}
	if strings.Contains(listRR.Body.String(), secretToken) {
		t.Fatal("backend auth_token leaked in GET /api/v1/servers response")
	}

	// PUT updates server, preserves ID and existing auth_token when omitted, rejects SSRF on edit.
	ssrfEdit := `{"name":"github","url":"http://127.0.0.1:9000/mcp"}`
	if rr := doReq(f.srv, http.MethodPut, "/api/v1/servers/"+created.ID, ssrfEdit, cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT SSRF status = %d, want 400", rr.Code)
	}
	editBody := `{"name":"github-v2","url":"https://updated.example.com/mcp","auth_type":"bearer","timeout_ms":8000,"tool_filter":["search","issues"]}`
	editRR := doReq(f.srv, http.MethodPut, "/api/v1/servers/"+created.ID, editBody, cookie)
	if editRR.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/servers/{id} status = %d, body=%q, want 200", editRR.Code, editRR.Body.String())
	}
	if strings.Contains(editRR.Body.String(), secretToken) {
		t.Fatal("backend auth_token leaked in PUT response")
	}
	// Verify stored token was preserved encrypted in store.
	stored, err := f.store.ServersForUser(context.Background(), u.ID)
	if err != nil || len(stored) != 1 || stored[0].ID != created.ID || stored[0].AuthToken != secretToken {
		t.Fatalf("stored server after PUT = %+v, err=%v", stored, err)
	}
	if f.pokeCount.Load() != 2 {
		t.Fatalf("pokeCount after update = %d, want 2", f.pokeCount.Load())
	}

	// Enforce 5-server limit: add 4 more (total 5), 6th fails with 409.
	for i := 0; i < 4; i++ {
		name := "srv" + string(rune('a'+i))
		body := `{"name":"` + name + `","url":"https://public.example.com/mcp"}`
		rr := doReq(f.srv, http.MethodPost, "/api/v1/servers", body, cookie)
		if rr.Code != http.StatusCreated {
			t.Fatalf("create server %d status = %d, body=%q", i+2, rr.Code, rr.Body.String())
		}
	}
	sixthRR := doReq(f.srv, http.MethodPost, "/api/v1/servers", `{"name":"sixth","url":"https://public.example.com/mcp"}`, cookie)
	if sixthRR.Code != http.StatusConflict {
		t.Fatalf("6th server status = %d, want 409", sixthRR.Code)
	}

	// DELETE removes server and pokes gateway.
	delRR := doReq(f.srv, http.MethodDelete, "/api/v1/servers/"+created.ID, "", cookie)
	if delRR.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/servers/{id} status = %d, body=%q", delRR.Code, delRR.Body.String())
	}
	if delRR := doReq(f.srv, http.MethodDelete, "/api/v1/servers/"+created.ID, "", cookie); delRR.Code != http.StatusNotFound {
		t.Fatalf("second DELETE status = %d, want 404", delRR.Code)
	}

	// Poke failure must be logged, NOT fatal to API mutations.
	f.pokeSrv.Close()
	afterCloseRR := doReq(f.srv, http.MethodPost, "/api/v1/servers", `{"name":"after-poke-fail","url":"https://public.example.com/mcp"}`, cookie)
	if afterCloseRR.Code != http.StatusCreated {
		t.Fatalf("create with down gateway poke status = %d, want 201", afterCloseRR.Code)
	}
	if strings.Contains(f.logBuf.String(), secretToken) || strings.Contains(f.logBuf.String(), "reload-secret-xyz") {
		t.Fatal("backend token or reload secret leaked into logs")
	}
}

func TestKeyCreateRollRevokeAndImmediate401OnGateway(t *testing.T) {
	f := newTestFixture(t, true)
	u, cookie := f.createSessionCookie(t, 2001, "bob")

	// Spin up a real cloud-mode gateway sharing the same MemStore so we can
	// verify a revoked key returns 401 IMMEDIATELY after revoke/roll.
	gwCfg := &config.Config{
		Listen:           ":0",
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
	}
	gw, err := gateway.NewCloud(gwCfg, slog.New(slog.NewTextHandler(io.Discard, nil)), "", f.store, gateway.CloudOptions{
		ReloadPollInterval: -1,
	})
	if err != nil {
		t.Fatalf("gateway.NewCloud: %v", err)
	}
	defer gw.Close()

	// Create 1st key: full value shown ONCE in POST response.
	createRR := doReq(f.srv, http.MethodPost, "/api/v1/keys", `{"name":"claude-desktop"}`, cookie)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/keys status = %d, body=%q", createRR.Code, createRR.Body.String())
	}
	var k1 struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		KeyPrefix string `json:"key_prefix"`
		Key       string `json:"key"`
	}
	if err := json.Unmarshal(createRR.Body.Bytes(), &k1); err != nil {
		t.Fatalf("decode key create: %v", err)
	}
	if !strings.HasPrefix(k1.Key, "mgk_") || len(k1.Key) != 36 || k1.KeyPrefix != k1.Key[:8] {
		t.Fatalf("created key invalid: %+v", k1)
	}

	// GET /api/v1/keys lists prefix ONLY, never full key value or hash.
	listRR := doReq(f.srv, http.MethodGet, "/api/v1/keys", "", cookie)
	if listRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/keys status = %d", listRR.Code)
	}
	if strings.Contains(listRR.Body.String(), k1.Key) || strings.Contains(listRR.Body.String(), cloud.HashAPIKey(k1.Key)) {
		t.Fatal("GET /api/v1/keys leaked plaintext key or key hash")
	}
	if !strings.Contains(listRR.Body.String(), k1.KeyPrefix) {
		t.Fatalf("GET /api/v1/keys missing prefix %q", k1.KeyPrefix)
	}

	// Before roll: k1 authenticates at gateway (gets 404 for missing server, NOT 401).
	callGateway := func(apiKey string) int {
		req := httptest.NewRequest(http.MethodPost, "/mcp/"+u.ID+"/nosuchserver", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", apiKey)
		rr := httptest.NewRecorder()
		gw.ServeHTTP(rr, req)
		return rr.Code
	}
	if code := callGateway(k1.Key); code != http.StatusNotFound {
		t.Fatalf("gateway with valid k1 = %d, want 404 (authenticated, server missing)", code)
	}

	// Roll k1 -> returns k2 plaintext once, revokes k1 immediately!
	rollRR := doReq(f.srv, http.MethodPost, "/api/v1/keys/"+k1.ID+"/roll", "", cookie)
	if rollRR.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/keys/{id}/roll status = %d, body=%q", rollRR.Code, rollRR.Body.String())
	}
	var k2 struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		KeyPrefix    string `json:"key_prefix"`
		Key          string `json:"key"`
		RevokedKeyID string `json:"revoked_key_id"`
	}
	if err := json.Unmarshal(rollRR.Body.Bytes(), &k2); err != nil {
		t.Fatalf("decode roll: %v", err)
	}
	if !strings.HasPrefix(k2.Key, "mgk_") || k2.Key == k1.Key || k2.RevokedKeyID != k1.ID || k2.Name != "claude-desktop" {
		t.Fatalf("rolled key invalid: %+v", k2)
	}
	// Old key 401s immediately; new key works immediately.
	if code := callGateway(k1.Key); code != http.StatusUnauthorized {
		t.Fatalf("gateway with rolled-out k1 = %d, want 401 immediately", code)
	}
	if code := callGateway(k2.Key); code != http.StatusNotFound {
		t.Fatalf("gateway with new k2 = %d, want 404 (authenticated)", code)
	}

	// Revoke k2 -> k2 401s immediately.
	revRR := doReq(f.srv, http.MethodPost, "/api/v1/keys/"+k2.ID+"/revoke", "", cookie)
	if revRR.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/keys/{id}/revoke status = %d, body=%q", revRR.Code, revRR.Body.String())
	}
	if code := callGateway(k2.Key); code != http.StatusUnauthorized {
		t.Fatalf("gateway with revoked k2 = %d, want 401 immediately", code)
	}
	// Revoking again returns 409.
	if rr := doReq(f.srv, http.MethodPost, "/api/v1/keys/"+k2.ID+"/revoke", "", cookie); rr.Code != http.StatusConflict {
		t.Fatalf("double revoke status = %d, want 409", rr.Code)
	}

	// Max 3 keys per user: k1 + k2 already exist (2 rows), 3rd succeeds, 4th returns 409.
	if rr := doReq(f.srv, http.MethodPost, "/api/v1/keys", `{"name":"third"}`, cookie); rr.Code != http.StatusCreated {
		t.Fatalf("3rd key status = %d, want 201", rr.Code)
	}
	if rr := doReq(f.srv, http.MethodPost, "/api/v1/keys", `{"name":"fourth"}`, cookie); rr.Code != http.StatusConflict {
		t.Fatalf("4th key status = %d, want 409", rr.Code)
	}

	// Logs must never contain any API key plaintext.
	logs := f.logBuf.String()
	if strings.Contains(logs, k1.Key) || strings.Contains(logs, k2.Key) {
		t.Fatal("API key plaintext leaked into logs")
	}
}

func TestUsageEndpointMatchesUsageDayAndQuota(t *testing.T) {
	f := newTestFixture(t, true)
	u, cookie := f.createSessionCookie(t, 3001, "carol")

	ctx := context.Background()
	s1, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "alpha", URL: "https://public.example.com/a"})
	if err != nil {
		t.Fatalf("CreateServer s1: %v", err)
	}
	s2, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "beta", URL: "https://public.example.com/b"})
	if err != nil {
		t.Fatalf("CreateServer s2: %v", err)
	}

	today := f.now
	yesterday := f.now.AddDate(0, 0, -1)
	if err := f.store.RecordUsage(ctx, u.ID, s1.ID, today, 12, 4, 2, 350); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, s1.ID, yesterday, 8, 1, 0, 150); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, s2.ID, today, 5, 2, 1, 100); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	// Query specific server for 1 day (today): numbers must match UsageDay(s1, today).
	rr := doReq(f.srv, http.MethodGet, "/api/v1/usage?server="+s1.ID+"&days=1", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage status = %d, body=%q", rr.Code, rr.Body.String())
	}
	var resp struct {
		ServerID  string `json:"server_id"`
		Calls     int    `json:"calls"`
		ListCalls int    `json:"list_calls"`
		Errors    int    `json:"errors"`
		TotalMS   int64  `json:"total_ms"`
		Today     struct {
			Calls     int   `json:"calls"`
			ListCalls int   `json:"list_calls"`
			Errors    int   `json:"errors"`
			TotalMS   int64 `json:"total_ms"`
		} `json:"today"`
		Month struct {
			Calls     int   `json:"calls"`
			ListCalls int   `json:"list_calls"`
			Errors    int   `json:"errors"`
			TotalMS   int64 `json:"total_ms"`
			Quota     int64 `json:"quota"`
			Used      int64 `json:"used"`
		} `json:"month"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode usage: %v", err)
	}
	wantCalls, wantLists, wantErrs, wantMS, _ := f.store.UsageDay(ctx, u.ID, s1.ID, today)
	if resp.Calls != wantCalls || resp.ListCalls != wantLists || resp.Errors != wantErrs || resp.TotalMS != wantMS {
		t.Fatalf("usage(days=1) = (%d,%d,%d,%d), want UsageDay (%d,%d,%d,%d)",
			resp.Calls, resp.ListCalls, resp.Errors, resp.TotalMS, wantCalls, wantLists, wantErrs, wantMS)
	}
	if resp.Today.Calls != 12 || resp.Today.ListCalls != 4 || resp.Today.Errors != 2 || resp.Today.TotalMS != 350 {
		t.Fatalf("today = %+v", resp.Today)
	}
	if resp.Month.Quota != cloud.FreeTierMonthlyQuota || resp.Month.Used != 25 {
		t.Fatalf("month quota/used = %d/%d, want %d/25", resp.Month.Used, resp.Month.Quota, cloud.FreeTierMonthlyQuota)
	}

	// Query 2 days for s1: aggregates today + yesterday.
	rr2 := doReq(f.srv, http.MethodGet, "/api/v1/usage?server="+s1.ID+"&days=2", "", cookie)
	if rr2.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage?days=2 status = %d", rr2.Code)
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode usage 2d: %v", err)
	}
	if resp.Calls != 20 || resp.ListCalls != 5 || resp.Errors != 2 || resp.TotalMS != 500 {
		t.Fatalf("usage(s1, 2d) = (%d,%d,%d,%d), want (20,5,2,500)", resp.Calls, resp.ListCalls, resp.Errors, resp.TotalMS)
	}

	// Query across all servers for 2 days: includes s1 + s2.
	rrAll := doReq(f.srv, http.MethodGet, "/api/v1/usage?days=2", "", cookie)
	if rrAll.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage all status = %d", rrAll.Code)
	}
	if err := json.Unmarshal(rrAll.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode usage all: %v", err)
	}
	if resp.Calls != 25 || resp.ListCalls != 7 || resp.Errors != 3 || resp.TotalMS != 600 {
		t.Fatalf("usage(all, 2d) = (%d,%d,%d,%d), want (25,7,3,600)", resp.Calls, resp.ListCalls, resp.Errors, resp.TotalMS)
	}

	// Unknown server ID returns 404.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/usage?server=srv_unknown", "", cookie); rr.Code != http.StatusNotFound {
		t.Fatalf("usage unknown server status = %d, want 404", rr.Code)
	}
}

func TestDemoServerRegistrationLoopbackOnlyPath(t *testing.T) {
	f := newTestFixture(t, true)
	u, cookie := f.createSessionCookie(t, 4001, "dave")

	// Normal POST /api/v1/servers MUST reject localhost:9000.
	if rr := doReq(f.srv, http.MethodPost, "/api/v1/servers", `{"name":"demo-echo","url":"http://127.0.0.1:9000"}`, cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("normal server registration with loopback = %d, want 400", rr.Code)
	}

	// One-click POST /api/v1/servers/demo succeeds and registers demo-echo on localhost:9000.
	rr := doReq(f.srv, http.MethodPost, "/api/v1/servers/demo", "", cookie)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/servers/demo status = %d, body=%q, want 201", rr.Code, rr.Body.String())
	}
	servers, err := f.store.ServersForUser(context.Background(), u.ID)
	if err != nil || len(servers) != 1 {
		t.Fatalf("ServersForUser = %+v, err=%v", servers, err)
	}
	if servers[0].Name != "demo-echo" {
		t.Fatalf("demo server name = %q, want demo-echo", servers[0].Name)
	}
	parsed, err := url.Parse(servers[0].URL)
	if err != nil {
		t.Fatalf("parse demo URL: %v", err)
	}
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && host != "localhost" {
		t.Fatalf("demo server URL %q is not loopback", servers[0].URL)
	}
	if parsed.Port() != "9000" {
		t.Fatalf("demo server port = %q, want 9000", parsed.Port())
	}
	if f.pokeCount.Load() != 1 {
		t.Fatalf("pokeCount after demo registration = %d, want 1", f.pokeCount.Load())
	}

	// Duplicate demo registration returns 409.
	if rr := doReq(f.srv, http.MethodPost, "/api/v1/servers/demo", "", cookie); rr.Code != http.StatusConflict {
		t.Fatalf("duplicate demo status = %d, want 409", rr.Code)
	}
}

func TestDashboardHTMLRenderingAndSecretsRedacted(t *testing.T) {
	f := newTestFixture(t, true)
	u, cookie := f.createSessionCookie(t, 5001, "eve")

	ctx := context.Background()
	srv, _ := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name:      "my-mcp",
		URL:       "https://public.example.com/mcp",
		AuthType:  "bearer",
		AuthToken: "BACKEND-SECRET-NEVER-IN-HTML",
	})
	plainKey, keyRow, _ := f.store.CreateAPIKey(ctx, u.ID, "laptop")
	_ = f.store.RecordUsage(ctx, u.ID, srv.ID, f.now, 42, 7, 1, 900)

	for _, path := range []string{"/", "/dashboard"} {
		rr := doReq(f.srv, http.MethodGet, path, "", cookie)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rr.Code)
		}
		html := rr.Body.String()
		for _, want := range []string{
			"eve",
			"my-mcp",
			"/mcp/" + u.ID + "/my-mcp",
			keyRow.KeyPrefix,
			"Add demo server",
			"SQLite",
			"10000",
			"42",
		} {
			if !strings.Contains(html, want) {
				t.Fatalf("GET %s missing expected text %q", path, want)
			}
		}
		for _, secret := range []string{plainKey, keyRow.KeyHash, "BACKEND-SECRET-NEVER-IN-HTML", cookie.Value} {
			if strings.Contains(html, secret) {
				t.Fatalf("GET %s leaked secret %q in HTML", path, secret)
			}
		}
	}
}

func TestAuthPerIPRateLimit(t *testing.T) {
	f := newTestFixture(t, true)

	// Default threshold: 10 attempts/IP/minute -> first 10 succeed (302), 11th returns 429.
	for i := 1; i <= 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/auth/github/login", nil)
		req.RemoteAddr = "203.0.113.5:1000"
		rr := httptest.NewRecorder()
		f.srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusFound {
			t.Fatalf("attempt %d from IP A: status = %d, want 302", i, rr.Code)
		}
	}
	req11 := httptest.NewRequest(http.MethodGet, "/auth/github/login", nil)
	req11.RemoteAddr = "203.0.113.5:1001"
	rr11 := httptest.NewRecorder()
	f.srv.ServeHTTP(rr11, req11)
	if rr11.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 11 from IP A: status = %d, want 429", rr11.Code)
	}

	// Callback endpoint shares the same per-IP budget and is also rate limited.
	reqCB := httptest.NewRequest(http.MethodGet, "/auth/github/callback?state=x&code=y", nil)
	reqCB.RemoteAddr = "203.0.113.5:1002"
	rrCB := httptest.NewRecorder()
	f.srv.ServeHTTP(rrCB, reqCB)
	if rrCB.Code != http.StatusTooManyRequests {
		t.Fatalf("callback from rate-limited IP A: status = %d, want 429", rrCB.Code)
	}

	// A different IP is unaffected.
	reqOther := httptest.NewRequest(http.MethodGet, "/auth/github/login", nil)
	reqOther.RemoteAddr = "203.0.113.99:2000"
	rrOther := httptest.NewRecorder()
	f.srv.ServeHTTP(rrOther, reqOther)
	if rrOther.Code != http.StatusFound {
		t.Fatalf("attempt 1 from IP B: status = %d, want 302", rrOther.Code)
	}

	// Advancing the clock past the 1-minute window resets IP A's quota.
	f.now = f.now.Add(61 * time.Second)
	reqReset := httptest.NewRequest(http.MethodGet, "/auth/github/login", nil)
	reqReset.RemoteAddr = "203.0.113.5:1003"
	rrReset := httptest.NewRecorder()
	f.srv.ServeHTTP(rrReset, reqReset)
	if rrReset.Code != http.StatusFound {
		t.Fatalf("attempt after window reset from IP A: status = %d, want 302", rrReset.Code)
	}
}

func TestControlPlaneTenantIsolationAndBasicAuthRedaction(t *testing.T) {
	f := newTestFixture(t, true)
	_, cookieA := f.createSessionCookie(t, 6001, "userA")
	userB, cookieB := f.createSessionCookie(t, 6002, "userB")

	// User B creates a basic-auth server and an API key.
	srvRR := doReq(f.srv, http.MethodPost, "/api/v1/servers",
		`{"name":"private-b","url":"https://public.example.com/b","auth_type":"basic","auth_user":"buser","auth_pass":"SUPER-SECRET-PASS"}`,
		cookieB)
	if srvRR.Code != http.StatusCreated {
		t.Fatalf("userB create server status = %d, body=%q", srvRR.Code, srvRR.Body.String())
	}
	if strings.Contains(srvRR.Body.String(), "SUPER-SECRET-PASS") || strings.Contains(srvRR.Body.String(), "buser") {
		t.Fatal("basic auth credentials leaked in POST response")
	}
	var srvB struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(srvRR.Body.Bytes(), &srvB)

	keyRR := doReq(f.srv, http.MethodPost, "/api/v1/keys", `{"name":"b-key"}`, cookieB)
	if keyRR.Code != http.StatusCreated {
		t.Fatalf("userB create key status = %d", keyRR.Code)
	}
	var keyB struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(keyRR.Body.Bytes(), &keyB)

	// User A must not be able to edit, delete, roll, revoke, or view usage for User B's resources.
	if rr := doReq(f.srv, http.MethodPut, "/api/v1/servers/"+srvB.ID, `{"name":"hijack","url":"https://public.example.com/x"}`, cookieA); rr.Code != http.StatusNotFound {
		t.Fatalf("userA PUT userB server = %d, want 404", rr.Code)
	}
	if rr := doReq(f.srv, http.MethodDelete, "/api/v1/servers/"+srvB.ID, "", cookieA); rr.Code != http.StatusNotFound {
		t.Fatalf("userA DELETE userB server = %d, want 404", rr.Code)
	}
	if rr := doReq(f.srv, http.MethodPost, "/api/v1/keys/"+keyB.ID+"/roll", "", cookieA); rr.Code != http.StatusNotFound {
		t.Fatalf("userA roll userB key = %d, want 404", rr.Code)
	}
	if rr := doReq(f.srv, http.MethodPost, "/api/v1/keys/"+keyB.ID+"/revoke", "", cookieA); rr.Code != http.StatusNotFound {
		t.Fatalf("userA revoke userB key = %d, want 404", rr.Code)
	}
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/usage?server="+srvB.ID, "", cookieA); rr.Code != http.StatusNotFound {
		t.Fatalf("userA usage userB server = %d, want 404", rr.Code)
	}

	// Verify User B's server and key are intact and credentials never logged.
	servers, err := f.store.ServersForUser(context.Background(), userB.ID)
	if err != nil || len(servers) != 1 || servers[0].Name != "private-b" {
		t.Fatalf("userB servers after userA attempts = %+v, err=%v", servers, err)
	}
	keys, err := f.store.KeysForUser(context.Background(), userB.ID)
	if err != nil || len(keys) != 1 || keys[0].Revoked() {
		t.Fatalf("userB keys after userA attempts = %+v, err=%v", keys, err)
	}
	if strings.Contains(f.logBuf.String(), "SUPER-SECRET-PASS") {
		t.Fatal("basic auth password leaked into logs")
	}
}
