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
	"regexp"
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

	// Local stub standing in for the gateway's /admin/tenants/{reload,health}.
	f.pokeSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Tenant-Reload-Secret") != "reload-secret-xyz" {
			http.Error(w, "bad secret", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/admin/tenants/reload":
			f.pokeCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","tenant_backends":1}`))
		case r.Method == http.MethodGet && r.URL.Path == "/admin/tenants/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"as_of":"2026-12-07T15:00:00Z","tenant_backends":0,"servers":[]}`))
		default:
			http.Error(w, "unexpected gateway admin request", http.StatusBadRequest)
		}
	}))
	t.Cleanup(f.pokeSrv.Close)

	opts := Options{
		Logger:             slog.New(slog.NewJSONHandler(f.logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		GatewayPokeURL:     f.pokeSrv.URL + "/admin/tenants/reload",
		GatewayHealthURL:   f.pokeSrv.URL + "/admin/tenants/health",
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
		{http.MethodGet, "/api/v1/usage/servers"},
		{http.MethodGet, "/api/v1/usage/keys"},
		{http.MethodGet, "/api/v1/alerts"},
		{http.MethodPost, "/api/v1/alerts/al_12345678/ack"},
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

func TestUsageQuotaPositionSnapshot(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 3101, "quota-user")

	ctx := context.Background()
	srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "alpha", URL: "https://public.example.com/a"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srv.ID, f.now, 8000, 12, 3, 4500); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/api/v1/usage", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage status = %d, body=%q", rr.Code, rr.Body.String())
	}

	var resp struct {
		AsOf  string `json:"as_of"`
		Month struct {
			Quota       int64   `json:"quota"`
			Used        int64   `json:"used"`
			Remaining   int64   `json:"remaining"`
			PercentUsed float64 `json:"percent_used"`
			Status      string  `json:"status"`
			ResetAt     string  `json:"reset_at"`
		} `json:"month"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode usage: %v", err)
	}
	if resp.AsOf != "2026-12-15T10:00:00Z" {
		t.Fatalf("as_of = %q, want %q", resp.AsOf, "2026-12-15T10:00:00Z")
	}
	if resp.Month.Quota != cloud.FreeTierMonthlyQuota || resp.Month.Used != 8000 {
		t.Fatalf("month quota/used = %d/%d, want %d/8000", resp.Month.Quota, resp.Month.Used, cloud.FreeTierMonthlyQuota)
	}
	if resp.Month.Remaining != 2000 {
		t.Fatalf("month.remaining = %d, want 2000", resp.Month.Remaining)
	}
	if resp.Month.PercentUsed != 80.0 {
		t.Fatalf("month.percent_used = %v, want 80.0", resp.Month.PercentUsed)
	}
	if resp.Month.Status != "warning" {
		t.Fatalf("month.status = %q, want %q", resp.Month.Status, "warning")
	}
	if resp.Month.ResetAt != "2027-01-01T00:00:00Z" {
		t.Fatalf("month.reset_at = %q, want %q", resp.Month.ResetAt, "2027-01-01T00:00:00Z")
	}
}

func TestUsageQuotaStatusThresholds(t *testing.T) {
	// Verify shared threshold constants exist in internal/cloud with spec values.
	if cloud.QuotaWarnPercent != 80 || cloud.QuotaExhaustedPercent != 100 {
		t.Fatalf("quota constants = (%d, %d), want (80, 100)", cloud.QuotaWarnPercent, cloud.QuotaExhaustedPercent)
	}

	cases := []struct {
		name            string
		used            int
		wantRemaining   int64
		wantPercentUsed float64
		wantStatus      string
	}{
		{name: "zero", used: 0, wantRemaining: 10000, wantPercentUsed: 0.0, wantStatus: "ok"},
		{name: "just_below_warn", used: 7999, wantRemaining: 2001, wantPercentUsed: 80.0, wantStatus: "ok"},
		{name: "at_warn", used: 8000, wantRemaining: 2000, wantPercentUsed: 80.0, wantStatus: "warning"},
		{name: "just_below_exhausted", used: 9999, wantRemaining: 1, wantPercentUsed: 100.0, wantStatus: "warning"},
		{name: "at_exhausted", used: 10000, wantRemaining: 0, wantPercentUsed: 100.0, wantStatus: "exhausted"},
		{name: "over_quota_flush_window", used: 10050, wantRemaining: 0, wantPercentUsed: 100.5, wantStatus: "exhausted"},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestFixture(t, true)
			f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
			u, cookie := f.createSessionCookie(t, int64(3200+i), "u-"+tc.name)

			ctx := context.Background()
			srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "alpha", URL: "https://public.example.com/a"})
			if err != nil {
				t.Fatalf("CreateServer: %v", err)
			}
			if tc.used > 0 {
				if err := f.store.RecordUsage(ctx, u.ID, srv.ID, f.now, tc.used, 0, 0, 0); err != nil {
					t.Fatalf("RecordUsage: %v", err)
				}
			}

			rr := doReq(f.srv, http.MethodGet, "/api/v1/usage", "", cookie)
			if rr.Code != http.StatusOK {
				t.Fatalf("GET /api/v1/usage status = %d, body=%q", rr.Code, rr.Body.String())
			}

			var resp struct {
				Month struct {
					Used        int64   `json:"used"`
					Remaining   int64   `json:"remaining"`
					PercentUsed float64 `json:"percent_used"`
					Status      string  `json:"status"`
				} `json:"month"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode usage: %v", err)
			}
			if resp.Month.Used != int64(tc.used) {
				t.Errorf("used = %d, want %d", resp.Month.Used, tc.used)
			}
			if resp.Month.Remaining != tc.wantRemaining {
				t.Errorf("remaining = %d, want %d", resp.Month.Remaining, tc.wantRemaining)
			}
			if resp.Month.PercentUsed != tc.wantPercentUsed {
				t.Errorf("percent_used = %v, want %v", resp.Month.PercentUsed, tc.wantPercentUsed)
			}
			if resp.Month.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q", resp.Month.Status, tc.wantStatus)
			}
		})
	}
}

func TestUsageMonthRolloverResetAtAndUsed(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 3301, "rollover-user")

	ctx := context.Background()
	srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "alpha", URL: "https://public.example.com/a"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srv.ID, time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC), 8500, 0, 0, 100); err != nil {
		t.Fatalf("RecordUsage Dec: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srv.ID, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), 120, 0, 0, 50); err != nil {
		t.Fatalf("RecordUsage Jan: %v", err)
	}

	type usageResp struct {
		AsOf  string `json:"as_of"`
		Month struct {
			Month       string  `json:"month"`
			Used        int64   `json:"used"`
			Remaining   int64   `json:"remaining"`
			PercentUsed float64 `json:"percent_used"`
			Status      string  `json:"status"`
			ResetAt     string  `json:"reset_at"`
		} `json:"month"`
	}

	// One second before UTC year/month rollover.
	rrDec := doReq(f.srv, http.MethodGet, "/api/v1/usage", "", cookie)
	if rrDec.Code != http.StatusOK {
		t.Fatalf("Dec GET /api/v1/usage status = %d, body=%q", rrDec.Code, rrDec.Body.String())
	}
	var dec usageResp
	if err := json.Unmarshal(rrDec.Body.Bytes(), &dec); err != nil {
		t.Fatalf("decode Dec usage: %v", err)
	}
	if dec.AsOf != "2026-12-31T23:59:59Z" {
		t.Fatalf("Dec as_of = %q, want 2026-12-31T23:59:59Z", dec.AsOf)
	}
	if dec.Month.Month != "2026-12" || dec.Month.Used != 8500 || dec.Month.ResetAt != "2027-01-01T00:00:00Z" || dec.Month.Status != "warning" {
		t.Fatalf("Dec month = %+v", dec.Month)
	}

	// Exact instant of UTC month rollover: reset_at moves to Feb 1 and used counts January only.
	f.now = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	rrJan := doReq(f.srv, http.MethodGet, "/api/v1/usage", "", cookie)
	if rrJan.Code != http.StatusOK {
		t.Fatalf("Jan GET /api/v1/usage status = %d, body=%q", rrJan.Code, rrJan.Body.String())
	}
	var jan usageResp
	if err := json.Unmarshal(rrJan.Body.Bytes(), &jan); err != nil {
		t.Fatalf("decode Jan usage: %v", err)
	}
	if jan.AsOf != "2027-01-01T00:00:00Z" {
		t.Fatalf("Jan as_of = %q, want 2027-01-01T00:00:00Z", jan.AsOf)
	}
	if jan.Month.Month != "2027-01" || jan.Month.Used != 120 || jan.Month.Remaining != 9880 || jan.Month.PercentUsed != 1.2 || jan.Month.Status != "ok" || jan.Month.ResetAt != "2027-02-01T00:00:00Z" {
		t.Fatalf("Jan month = %+v", jan.Month)
	}
}

func TestUsageResponseGoldenKeysBackwardsCompatible(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 3401, "golden-user")

	ctx := context.Background()
	srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "alpha", URL: "https://public.example.com/a"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srv.ID, f.now, 10, 2, 1, 250); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/api/v1/usage?server="+srv.ID+"&days=1", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage status = %d, body=%q", rr.Code, rr.Body.String())
	}

	var raw map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw usage JSON: %v", err)
	}

	assertKeys := func(label string, obj map[string]any, want []string) {
		t.Helper()
		if len(obj) != len(want) {
			t.Fatalf("%s key count = %d (%v), want %d (%v)", label, len(obj), obj, len(want), want)
		}
		for _, k := range want {
			if _, ok := obj[k]; !ok {
				t.Fatalf("%s missing expected key %q", label, k)
			}
		}
	}

	// Pre-existing top-level keys + additive as_of.
	assertKeys("top-level", raw, []string{
		"server_id", "calls", "list_calls", "errors", "total_ms",
		"today", "month", "days", "as_of",
	})
	// Pre-existing today keys unchanged.
	todayObj, ok := raw["today"].(map[string]any)
	if !ok {
		t.Fatalf("today is not an object: %T", raw["today"])
	}
	assertKeys("today", todayObj, []string{
		"day", "calls", "list_calls", "errors", "total_ms",
	})
	// Pre-existing month keys + additive quota-position fields.
	monthObj, ok := raw["month"].(map[string]any)
	if !ok {
		t.Fatalf("month is not an object: %T", raw["month"])
	}
	assertKeys("month", monthObj, []string{
		"month", "calls", "list_calls", "errors", "total_ms", "quota", "used",
		"remaining", "percent_used", "status", "reset_at",
	})
	// Pre-existing days entry keys unchanged.
	daysSlice, ok := raw["days"].([]any)
	if !ok || len(daysSlice) != 1 {
		t.Fatalf("days = %#v, want length 1", raw["days"])
	}
	dayObj, ok := daysSlice[0].(map[string]any)
	if !ok {
		t.Fatalf("days[0] is not an object: %T", daysSlice[0])
	}
	assertKeys("days[0]", dayObj, []string{
		"day", "calls", "list_calls", "errors", "total_ms",
	})

	// Pre-existing values intact.
	if raw["server_id"] != srv.ID || raw["calls"] != float64(10) || raw["list_calls"] != float64(2) || raw["errors"] != float64(1) || raw["total_ms"] != float64(250) {
		t.Fatalf("pre-existing top-level values altered: %v", raw)
	}
	if todayObj["day"] != "2026-12-15" || todayObj["calls"] != float64(10) {
		t.Fatalf("pre-existing today values altered: %v", todayObj)
	}
	if monthObj["month"] != "2026-12" || monthObj["quota"] != float64(cloud.FreeTierMonthlyQuota) || monthObj["used"] != float64(10) {
		t.Fatalf("pre-existing month values altered: %v", monthObj)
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

func TestUsageServersDeletedServerUnattributedMatchesQuota(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 7001, "srv-usage-user")

	ctx := context.Background()
	srvGitHub, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com/gh"})
	if err != nil {
		t.Fatalf("CreateServer github: %v", err)
	}
	srvLegacy, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "legacy", URL: "https://public.example.com/old"})
	if err != nil {
		t.Fatalf("CreateServer legacy: %v", err)
	}
	srvIdle, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{Name: "idle", URL: "https://public.example.com/idle"})
	if err != nil {
		t.Fatalf("CreateServer idle: %v", err)
	}

	nov30 := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	dec3 := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	dec15 := f.now

	// Nov 30 usage (must not be counted in December, must be counted in ?month=2026-11).
	if err := f.store.RecordUsage(ctx, u.ID, srvGitHub.ID, nov30, 50, 5, 1, 500); err != nil {
		t.Fatalf("RecordUsage nov30: %v", err)
	}
	// December usage for github: 800 on Dec 3 + 12 today (Dec 15) = 812 calls (8.1% of 10,000).
	if err := f.store.RecordUsage(ctx, u.ID, srvGitHub.ID, dec3, 800, 30, 2, 90000); err != nil {
		t.Fatalf("RecordUsage github dec3: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srvGitHub.ID, dec15, 12, 10, 1, 1234); err != nil {
		t.Fatalf("RecordUsage github dec15: %v", err)
	}
	// December usage for legacy before deletion.
	if err := f.store.RecordUsage(ctx, u.ID, srvLegacy.ID, dec3, 250, 15, 4, 4200); err != nil {
		t.Fatalf("RecordUsage legacy dec3: %v", err)
	}
	// Delete legacy server; usage_daily rows remain and must land in unattributed.
	if err := f.store.DeleteServer(ctx, u.ID, srvLegacy.ID); err != nil {
		t.Fatalf("DeleteServer legacy: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/servers", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage/servers status = %d, body=%q", rr.Code, rr.Body.String())
	}

	var resp struct {
		Month   string `json:"month"`
		Servers []struct {
			ServerID          string  `json:"server_id"`
			Name              string  `json:"name"`
			TodayCalls        int     `json:"today_calls"`
			Calls             int     `json:"calls"`
			ListCalls         int     `json:"list_calls"`
			Errors            int     `json:"errors"`
			TotalMS           int64   `json:"total_ms"`
			QuotaSharePercent float64 `json:"quota_share_percent"`
		} `json:"servers"`
		Unattributed struct {
			Calls     int   `json:"calls"`
			ListCalls int   `json:"list_calls"`
			Errors    int   `json:"errors"`
			TotalMS   int64 `json:"total_ms"`
		} `json:"unattributed"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode usage/servers: %v", err)
	}

	if resp.Month != "2026-12" {
		t.Fatalf("month = %q, want 2026-12", resp.Month)
	}
	if len(resp.Servers) != 2 {
		t.Fatalf("len(servers) = %d, want 2 (github + idle): %+v", len(resp.Servers), resp.Servers)
	}

	byID := map[string]int{}
	var sumCalls int64
	for i, s := range resp.Servers {
		byID[s.ServerID] = i
		sumCalls += int64(s.Calls)
	}
	ghIdx, ok := byID[srvGitHub.ID]
	if !ok {
		t.Fatalf("missing github server %q in response: %+v", srvGitHub.ID, resp.Servers)
	}
	gh := resp.Servers[ghIdx]
	if gh.Name != "github" || gh.TodayCalls != 12 || gh.Calls != 812 || gh.ListCalls != 40 || gh.Errors != 3 || gh.TotalMS != 91234 || gh.QuotaSharePercent != 8.1 {
		t.Fatalf("github row = %+v, want calls=812 today=12 list=40 err=3 ms=91234 share=8.1", gh)
	}
	idleIdx, ok := byID[srvIdle.ID]
	if !ok {
		t.Fatalf("missing idle server %q in response: %+v", srvIdle.ID, resp.Servers)
	}
	idle := resp.Servers[idleIdx]
	if idle.Name != "idle" || idle.TodayCalls != 0 || idle.Calls != 0 || idle.QuotaSharePercent != 0 {
		t.Fatalf("idle row = %+v, want all zeros", idle)
	}
	if resp.Unattributed.Calls != 250 || resp.Unattributed.ListCalls != 15 || resp.Unattributed.Errors != 4 || resp.Unattributed.TotalMS != 4200 {
		t.Fatalf("unattributed = %+v, want (250, 15, 4, 4200)", resp.Unattributed)
	}

	// Acceptance: sum(servers[].calls) + unattributed.calls == month.used from /api/v1/usage (and QuotaForUser).
	usageRR := doReq(f.srv, http.MethodGet, "/api/v1/usage", "", cookie)
	if usageRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage status = %d", usageRR.Code)
	}
	var usageResp struct {
		Month struct {
			Used int64 `json:"used"`
		} `json:"month"`
	}
	if err := json.Unmarshal(usageRR.Body.Bytes(), &usageResp); err != nil {
		t.Fatalf("decode /api/v1/usage: %v", err)
	}
	if sumCalls+int64(resp.Unattributed.Calls) != usageResp.Month.Used {
		t.Fatalf("sum(servers[].calls) + unattributed.calls = %d, want month.used = %d",
			sumCalls+int64(resp.Unattributed.Calls), usageResp.Month.Used)
	}

	// Querying a past month within retention (?month=2026-11) returns Nov counts and today_calls=0.
	novRR := doReq(f.srv, http.MethodGet, "/api/v1/usage/servers?month=2026-11", "", cookie)
	if novRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage/servers?month=2026-11 status = %d, body=%q", novRR.Code, novRR.Body.String())
	}
	var novResp struct {
		Month   string `json:"month"`
		Servers []struct {
			ServerID   string `json:"server_id"`
			TodayCalls int    `json:"today_calls"`
			Calls      int    `json:"calls"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(novRR.Body.Bytes(), &novResp); err != nil {
		t.Fatalf("decode nov usage/servers: %v", err)
	}
	if novResp.Month != "2026-11" {
		t.Fatalf("nov month = %q, want 2026-11", novResp.Month)
	}
	for _, s := range novResp.Servers {
		if s.TodayCalls != 0 {
			t.Fatalf("past month server %q had today_calls=%d, want 0", s.ServerID, s.TodayCalls)
		}
		if s.ServerID == srvGitHub.ID && s.Calls != 50 {
			t.Fatalf("nov github calls = %d, want 50", s.Calls)
		}
	}
}

func TestUsageServersTenantIsolation(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	uA, cookieA := f.createSessionCookie(t, 7101, "iso-user-a")
	uB, _ := f.createSessionCookie(t, 7102, "iso-user-b")

	ctx := context.Background()
	srvA, err := f.store.CreateServer(ctx, uA.ID, &cloud.Server{Name: "github", URL: "https://public.example.com/a"})
	if err != nil {
		t.Fatalf("CreateServer A: %v", err)
	}
	srvB, err := f.store.CreateServer(ctx, uB.ID, &cloud.Server{Name: "github", URL: "https://public.example.com/b"})
	if err != nil {
		t.Fatalf("CreateServer B: %v", err)
	}
	if err := f.store.RecordUsage(ctx, uA.ID, srvA.ID, f.now, 11, 2, 0, 110); err != nil {
		t.Fatalf("RecordUsage A: %v", err)
	}
	if err := f.store.RecordUsage(ctx, uB.ID, srvB.ID, f.now, 999, 88, 7, 9999); err != nil {
		t.Fatalf("RecordUsage B: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/servers", "", cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage/servers status = %d, body=%q", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), srvB.ID) {
		t.Fatalf("user A response leaked user B server_id %q: %s", srvB.ID, rr.Body.String())
	}
	var resp struct {
		Servers []struct {
			ServerID string `json:"server_id"`
			Name     string `json:"name"`
			Calls    int    `json:"calls"`
		} `json:"servers"`
		Unattributed struct {
			Calls int `json:"calls"`
		} `json:"unattributed"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Servers) != 1 || resp.Servers[0].ServerID != srvA.ID || resp.Servers[0].Calls != 11 || resp.Unattributed.Calls != 0 {
		t.Fatalf("user A response = %+v, want only srvA (%q) with calls=11", resp, srvA.ID)
	}
}

func TestUsageServersValidationAndAuth(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	_, cookie := f.createSessionCookie(t, 7201, "val-user")

	// Unauthenticated -> 401.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/servers", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", rr.Code)
	}

	// Invalid month formats -> 400.
	for _, bad := range []string{"2026-13", "2026-00", "2026-1", "not-a-month", "2026-12-01"} {
		rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/servers?month="+bad, "", cookie)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("?month=%s status = %d, want 400 (body=%q)", bad, rr.Code, rr.Body.String())
		}
	}

	// Month completely older than 90 days (today is 2026-12-07 -> cutoff 2026-09-08; 2026-08 ends 2026-08-31 < cutoff) -> 400.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/servers?month=2026-08", "", cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("?month=2026-08 status = %d, want 400 (body=%q)", rr.Code, rr.Body.String())
	}
	// Month overlapping 90-day retention (2026-09 has days >= 2026-09-08) -> 200.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/servers?month=2026-09", "", cookie); rr.Code != http.StatusOK {
		t.Fatalf("?month=2026-09 status = %d, want 200 (body=%q)", rr.Code, rr.Body.String())
	}
}

type countingUsageStore struct {
	cloud.Store

	serversForUser atomic.Int32
	usageDay       atomic.Int32
	usageRange     atomic.Int32
	usageByServer  atomic.Int32
	quotaForUser   atomic.Int32
	sessionByID    atomic.Int32
	userByID       atomic.Int32
}

func (c *countingUsageStore) ServersForUser(ctx context.Context, userID string) ([]*cloud.Server, error) {
	c.serversForUser.Add(1)
	return c.Store.ServersForUser(ctx, userID)
}

func (c *countingUsageStore) UsageDay(ctx context.Context, userID, serverID string, day time.Time) (int, int, int, int64, error) {
	c.usageDay.Add(1)
	return c.Store.UsageDay(ctx, userID, serverID, day)
}

func (c *countingUsageStore) UsageRange(ctx context.Context, userID, serverID string, from, to time.Time) ([]cloud.UsageRow, error) {
	c.usageRange.Add(1)
	return c.Store.UsageRange(ctx, userID, serverID, from, to)
}

func (c *countingUsageStore) UsageByServer(ctx context.Context, userID string, from, to time.Time) ([]cloud.UsageRow, error) {
	c.usageByServer.Add(1)
	return c.Store.UsageByServer(ctx, userID, from, to)
}

func (c *countingUsageStore) QuotaForUser(ctx context.Context, userID string, month time.Time) (int64, error) {
	c.quotaForUser.Add(1)
	return c.Store.QuotaForUser(ctx, userID, month)
}

func (c *countingUsageStore) SessionByID(ctx context.Context, id string) (*cloud.Session, error) {
	c.sessionByID.Add(1)
	return c.Store.SessionByID(ctx, id)
}

func (c *countingUsageStore) UserByID(ctx context.Context, id string) (*cloud.User, error) {
	c.userByID.Add(1)
	return c.Store.UserByID(ctx, id)
}

func (c *countingUsageStore) reset() {
	c.serversForUser.Store(0)
	c.usageDay.Store(0)
	c.usageRange.Store(0)
	c.usageByServer.Store(0)
	c.quotaForUser.Store(0)
	c.sessionByID.Store(0)
	c.userByID.Store(0)
}

func (c *countingUsageStore) usageQueryCalls() int32 {
	return c.serversForUser.Load() + c.usageDay.Load() + c.usageRange.Load() + c.usageByServer.Load() + c.quotaForUser.Load()
}

func (c *countingUsageStore) allCalls() int32 {
	return c.usageQueryCalls() + c.sessionByID.Load() + c.userByID.Load()
}

func TestUsageRangeEliminatesNPlusOneStoreCalls(t *testing.T) {
	ctx := context.Background()
	mem := cloud.NewMemStore(testEncKey)
	wrapped := &countingUsageStore{Store: mem}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	srv := NewServer(wrapped, Options{
		Now:        func() time.Time { return now },
		SSRFLookup: fakeLookup,
	})

	u, err := mem.UpsertUser(ctx, 7301, "batch-user", "")
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	sess, err := mem.CreateSession(ctx, u.ID, now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: sess.ID}

	// Register 5 servers and seed usage across 30 days (the old ~300-query scenario).
	var servers []*cloud.Server
	for i := 0; i < cloud.MaxServersPerUser; i++ {
		s, err := mem.CreateServer(ctx, u.ID, &cloud.Server{
			Name: "srv-" + string(rune('a'+i)),
			URL:  "https://public.example.com/" + string(rune('a'+i)),
		})
		if err != nil {
			t.Fatalf("CreateServer %d: %v", i, err)
		}
		servers = append(servers, s)
		for d := 0; d < 30; d++ {
			day := now.AddDate(0, 0, -d)
			if err := mem.RecordUsage(ctx, u.ID, s.ID, day, 2, 1, 0, 10); err != nil {
				t.Fatalf("RecordUsage: %v", err)
			}
		}
	}

	// 1. Direct computeUsage call: total store calls <= 3, zero UsageDay calls.
	wrapped.reset()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/usage?days=30", nil)
	resp, status, errMsg := srv.computeUsage(req, u.ID, "", 30)
	if status != http.StatusOK || errMsg != "" {
		t.Fatalf("computeUsage status=%d err=%q", status, errMsg)
	}
	if resp.Calls != 5*30*2 || resp.Month.Used != 5*20*2 {
		t.Fatalf("computeUsage totals = (calls=%d, month.used=%d), want (300, 200)", resp.Calls, resp.Month.Used)
	}
	if wrapped.usageDay.Load() != 0 {
		t.Fatalf("computeUsage called UsageDay %d times, want 0", wrapped.usageDay.Load())
	}
	if got := wrapped.allCalls(); got > 3 {
		t.Fatalf("computeUsage store calls = %d, want <= 3", got)
	}

	// 2. Full HTTP request GET /api/v1/usage?days=30: <= 3 usage store calls, zero UsageDay calls.
	wrapped.reset()
	rr := doReq(srv, http.MethodGet, "/api/v1/usage?days=30", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage status = %d, body=%q", rr.Code, rr.Body.String())
	}
	if wrapped.usageDay.Load() != 0 {
		t.Fatalf("GET /api/v1/usage called UsageDay %d times, want 0", wrapped.usageDay.Load())
	}
	if got := wrapped.usageQueryCalls(); got > 3 {
		t.Fatalf("GET /api/v1/usage usage store calls = %d, want <= 3", got)
	}

	// 3. Single-server query GET /api/v1/usage?server=<id>&days=30: <= 3 usage store calls.
	wrapped.reset()
	rrOne := doReq(srv, http.MethodGet, "/api/v1/usage?server="+servers[0].ID+"&days=30", "", cookie)
	if rrOne.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage?server=... status = %d, body=%q", rrOne.Code, rrOne.Body.String())
	}
	if wrapped.usageDay.Load() != 0 {
		t.Fatalf("single-server usage called UsageDay %d times, want 0", wrapped.usageDay.Load())
	}
	if got := wrapped.usageQueryCalls(); got > 3 {
		t.Fatalf("single-server usage store calls = %d, want <= 3", got)
	}
}

func TestUsageKeysRevokedHistoryAndNoSecretsOrWrongTenant(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 7401, "keys-usage-user")

	ctx := context.Background()
	activePlain, activeKey, err := f.store.CreateAPIKey(ctx, u.ID, "claude-desktop")
	if err != nil {
		t.Fatalf("CreateAPIKey active: %v", err)
	}
	revokedPlain, revokedKey, err := f.store.CreateAPIKey(ctx, u.ID, "old-laptop")
	if err != nil {
		t.Fatalf("CreateAPIKey revoked: %v", err)
	}

	nov30 := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	dec3 := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	dec15 := f.now
	lastUsedActive := time.Date(2026, 12, 15, 13, 30, 0, 0, time.UTC)
	lastUsedRevoked := time.Date(2026, 12, 4, 9, 15, 0, 0, time.UTC)

	if err := f.store.TouchKey(ctx, activeKey.ID, lastUsedActive); err != nil {
		t.Fatalf("TouchKey active: %v", err)
	}
	if err := f.store.TouchKey(ctx, revokedKey.ID, lastUsedRevoked); err != nil {
		t.Fatalf("TouchKey revoked: %v", err)
	}

	// Nov 30 row (must be excluded from Dec, included in ?month=2026-11).
	if err := f.store.RecordKeyUsage(ctx, activeKey.ID, u.ID, nov30, cloud.KeyUsageDelta{
		Calls: 99, ListCalls: 11, Errors: 2, RateLimited: 3, WrongTenant: 5,
	}); err != nil {
		t.Fatalf("RecordKeyUsage nov30: %v", err)
	}
	// Active key Dec usage: Dec 3 (405 calls, 20 list, 1 err, 2 rl, 7 wt) + Dec 15 today (5 calls, 2 list, 0 err, 1 rl, 3 wt).
	if err := f.store.RecordKeyUsage(ctx, activeKey.ID, u.ID, dec3, cloud.KeyUsageDelta{
		Calls: 405, ListCalls: 20, Errors: 1, RateLimited: 2, WrongTenant: 7,
	}); err != nil {
		t.Fatalf("RecordKeyUsage active dec3: %v", err)
	}
	if err := f.store.RecordKeyUsage(ctx, activeKey.ID, u.ID, dec15, cloud.KeyUsageDelta{
		Calls: 5, ListCalls: 2, Errors: 0, RateLimited: 1, WrongTenant: 3,
	}); err != nil {
		t.Fatalf("RecordKeyUsage active dec15: %v", err)
	}
	// Revoked key Dec usage before revocation (including non-zero WrongTenant that must never leak).
	if err := f.store.RecordKeyUsage(ctx, revokedKey.ID, u.ID, dec3, cloud.KeyUsageDelta{
		Calls: 120, ListCalls: 8, Errors: 4, RateLimited: 15, WrongTenant: 19,
	}); err != nil {
		t.Fatalf("RecordKeyUsage revoked dec3: %v", err)
	}
	if err := f.store.RevokeAPIKey(ctx, u.ID, revokedKey.ID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/keys", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage/keys status = %d, body=%q", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()

	// Acceptance 2: never contains key_hash or any mgk_ string longer than 8-char prefix.
	longMgkRe := regexp.MustCompile(`mgk_[A-Za-z0-9]{5,}`)
	if match := longMgkRe.FindString(body); match != "" {
		t.Fatalf("GET /api/v1/usage/keys leaked mgk_ token longer than 8 chars: %q", match)
	}
	for _, forbidden := range []string{
		"key_hash",
		activeKey.KeyHash,
		revokedKey.KeyHash,
		activePlain,
		revokedPlain,
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("GET /api/v1/usage/keys body leaked forbidden string %q", forbidden)
		}
	}

	// Acceptance 5: wrong_tenant appears nowhere in the tenant endpoint response.
	if strings.Contains(strings.ToLower(body), "wrong_tenant") {
		t.Fatalf("GET /api/v1/usage/keys body must never contain wrong_tenant: %s", body)
	}

	var resp struct {
		Month string `json:"month"`
		Keys  []struct {
			KeyID       string     `json:"key_id"`
			Name        string     `json:"name"`
			KeyPrefix   string     `json:"key_prefix"`
			Revoked     bool       `json:"revoked"`
			TodayCalls  int        `json:"today_calls"`
			Calls       int        `json:"calls"`
			ListCalls   int        `json:"list_calls"`
			Errors      int        `json:"errors"`
			RateLimited int        `json:"rate_limited"`
			LastUsedAt  *time.Time `json:"last_used_at"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode usage/keys: %v", err)
	}
	if resp.Month != "2026-12" {
		t.Fatalf("month = %q, want 2026-12", resp.Month)
	}
	if len(resp.Keys) != 2 {
		t.Fatalf("len(keys) = %d, want 2: %+v", len(resp.Keys), resp.Keys)
	}

	byID := map[string]int{}
	for i, k := range resp.Keys {
		byID[k.KeyID] = i
	}

	actIdx, ok := byID[activeKey.ID]
	if !ok {
		t.Fatalf("missing active key %q: %+v", activeKey.ID, resp.Keys)
	}
	act := resp.Keys[actIdx]
	if act.Name != "claude-desktop" || act.KeyPrefix != activeKey.KeyPrefix || act.Revoked ||
		act.TodayCalls != 5 || act.Calls != 410 || act.ListCalls != 22 || act.Errors != 1 || act.RateLimited != 3 {
		t.Fatalf("active key row = %+v", act)
	}
	if act.LastUsedAt == nil || !act.LastUsedAt.Equal(lastUsedActive) {
		t.Fatalf("active key last_used_at = %v, want %v", act.LastUsedAt, lastUsedActive)
	}

	// Acceptance 1: revoked key with history appears with revoked=true and its counts.
	revIdx, ok := byID[revokedKey.ID]
	if !ok {
		t.Fatalf("missing revoked key %q: %+v", revokedKey.ID, resp.Keys)
	}
	rev := resp.Keys[revIdx]
	if rev.Name != "old-laptop" || rev.KeyPrefix != revokedKey.KeyPrefix || !rev.Revoked ||
		rev.TodayCalls != 0 || rev.Calls != 120 || rev.ListCalls != 8 || rev.Errors != 4 || rev.RateLimited != 15 {
		t.Fatalf("revoked key row = %+v", rev)
	}
	if rev.LastUsedAt == nil || !rev.LastUsedAt.Equal(lastUsedRevoked) {
		t.Fatalf("revoked key last_used_at = %v, want %v", rev.LastUsedAt, lastUsedRevoked)
	}

	// Verify exact JSON field set per key (no extra secret or wrong_tenant fields).
	var raw struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw usage/keys: %v", err)
	}
	allowedFields := map[string]bool{
		"key_id": true, "name": true, "key_prefix": true, "revoked": true,
		"today_calls": true, "calls": true, "list_calls": true, "errors": true,
		"rate_limited": true, "last_used_at": true,
	}
	for i, obj := range raw.Keys {
		for k := range obj {
			if !allowedFields[k] {
				t.Fatalf("keys[%d] has unexpected field %q (full object: %v)", i, k, obj)
			}
		}
	}

	// Past month within retention (?month=2026-11) returns Nov counts and today_calls=0.
	novRR := doReq(f.srv, http.MethodGet, "/api/v1/usage/keys?month=2026-11", "", cookie)
	if novRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage/keys?month=2026-11 status = %d, body=%q", novRR.Code, novRR.Body.String())
	}
	var novResp struct {
		Month string `json:"month"`
		Keys  []struct {
			KeyID       string `json:"key_id"`
			TodayCalls  int    `json:"today_calls"`
			Calls       int    `json:"calls"`
			RateLimited int    `json:"rate_limited"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(novRR.Body.Bytes(), &novResp); err != nil {
		t.Fatalf("decode nov usage/keys: %v", err)
	}
	if novResp.Month != "2026-11" {
		t.Fatalf("nov month = %q, want 2026-11", novResp.Month)
	}
	for _, k := range novResp.Keys {
		if k.TodayCalls != 0 {
			t.Fatalf("past month key %q had today_calls=%d, want 0", k.KeyID, k.TodayCalls)
		}
		if k.KeyID == activeKey.ID && (k.Calls != 99 || k.RateLimited != 3) {
			t.Fatalf("nov active key = %+v, want calls=99 rate_limited=3", k)
		}
	}
}

func TestUsageKeysTenantIsolationIdenticalKeyNames(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	uA, cookieA := f.createSessionCookie(t, 7501, "keys-iso-a")
	uB, _ := f.createSessionCookie(t, 7502, "keys-iso-b")

	ctx := context.Background()
	_, keyA, err := f.store.CreateAPIKey(ctx, uA.ID, "claude-desktop")
	if err != nil {
		t.Fatalf("CreateAPIKey A: %v", err)
	}
	_, keyB, err := f.store.CreateAPIKey(ctx, uB.ID, "claude-desktop")
	if err != nil {
		t.Fatalf("CreateAPIKey B: %v", err)
	}
	if err := f.store.RecordKeyUsage(ctx, keyA.ID, uA.ID, f.now, cloud.KeyUsageDelta{
		Calls: 14, ListCalls: 3, Errors: 1, RateLimited: 2,
	}); err != nil {
		t.Fatalf("RecordKeyUsage A: %v", err)
	}
	if err := f.store.RecordKeyUsage(ctx, keyB.ID, uB.ID, f.now, cloud.KeyUsageDelta{
		Calls: 888, ListCalls: 77, Errors: 66, RateLimited: 55, WrongTenant: 44,
	}); err != nil {
		t.Fatalf("RecordKeyUsage B: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/keys", "", cookieA)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/usage/keys status = %d, body=%q", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if strings.Contains(body, keyB.ID) || strings.Contains(body, keyB.KeyPrefix) {
		t.Fatalf("user A usage/keys leaked user B key: %s", body)
	}

	var resp struct {
		Keys []struct {
			KeyID       string `json:"key_id"`
			Name        string `json:"name"`
			Calls       int    `json:"calls"`
			RateLimited int    `json:"rate_limited"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Keys) != 1 || resp.Keys[0].KeyID != keyA.ID || resp.Keys[0].Name != "claude-desktop" ||
		resp.Keys[0].Calls != 14 || resp.Keys[0].RateLimited != 2 {
		t.Fatalf("user A keys = %+v, want only keyA (%q) with calls=14 rate_limited=2", resp.Keys, keyA.ID)
	}
}

func TestUsageKeysValidationAndEmpty(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	_, cookie := f.createSessionCookie(t, 7601, "keys-val-user")

	// Unauthenticated -> 401.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/keys", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", rr.Code)
	}

	// Zero keys returns empty JSON array [].
	emptyRR := doReq(f.srv, http.MethodGet, "/api/v1/usage/keys", "", cookie)
	if emptyRR.Code != http.StatusOK {
		t.Fatalf("empty keys status = %d, body=%q", emptyRR.Code, emptyRR.Body.String())
	}
	if !strings.Contains(emptyRR.Body.String(), `"keys":[]`) {
		t.Fatalf("expected empty JSON array for keys, got %s", emptyRR.Body.String())
	}

	// Invalid month formats -> 400.
	for _, bad := range []string{"2026-13", "2026-00", "2026-1", "not-a-month", "2026-12-01"} {
		rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/keys?month="+bad, "", cookie)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("?month=%s status = %d, want 400 (body=%q)", bad, rr.Code, rr.Body.String())
		}
	}

	// Outside 90-day retention -> 400; overlapping 90-day retention -> 200.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/keys?month=2026-08", "", cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("?month=2026-08 status = %d, want 400 (body=%q)", rr.Code, rr.Body.String())
	}
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/usage/keys?month=2026-09", "", cookie); rr.Code != http.StatusOK {
		t.Fatalf("?month=2026-09 status = %d, want 200 (body=%q)", rr.Code, rr.Body.String())
	}
}
