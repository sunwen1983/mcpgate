package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

const (
	testOperatorKey      = "op-secret-key-DO-NOT-LOG-9f8e7d6c"
	testOperatorGitHubID = int64(44888483)
	testTenantGitHubID   = int64(99001122)
)

func newOperatorTestServer(t *testing.T, opKey, opGitHubIDs string) (*cloud.MemStore, *Server, *bytes.Buffer, time.Time) {
	t.Helper()
	store := cloud.NewMemStore(testEncKey)
	logBuf := &bytes.Buffer{}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	srv := NewServer(store, Options{
		Logger:            slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:               func() time.Time { return now },
		PruneInterval:     -1,
		AlertInterval:     -1,
		OperatorKey:       opKey,
		OperatorGitHubIDs: opGitHubIDs,
	})
	return store, srv, logBuf, now
}

func createUserSessionCookie(t *testing.T, store *cloud.MemStore, now time.Time, githubID int64, login string, expiresAt time.Time) (*cloud.User, *http.Cookie) {
	t.Helper()
	ctx := context.Background()
	u, err := store.UpsertUser(ctx, githubID, login, "")
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	sess, err := store.CreateSession(ctx, u.ID, expiresAt)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return u, &http.Cookie{Name: sessionCookieName, Value: sess.ID}
}

func assertJSONError(t *testing.T, rr *httptest.ResponseRecorder, wantStatus int, wantErr string) {
	t.Helper()
	if rr.Code != wantStatus {
		t.Fatalf("status = %d, want %d; body=%q", rr.Code, wantStatus, rr.Body.String())
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var payload map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON body %q: %v", rr.Body.String(), err)
	}
	if payload["error"] != wantErr {
		t.Fatalf("error = %q, want %q", payload["error"], wantErr)
	}
}

func assertPlainNotFound(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%q", rr.Code, rr.Body.String())
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", ct)
	}
	if strings.Contains(rr.Body.String(), "not implemented") {
		t.Fatalf("expected middleware plain 404, got stub body %q", rr.Body.String())
	}
}

// Acceptance 1: No env set -> every /api/v1/operator/* call returns 401, even with a key presented.
func TestOperatorAuth_NoEnvFailsClosed(t *testing.T) {
	store, srv, _, now := newOperatorTestServer(t, "", "")
	_, opCookie := createUserSessionCookie(t, store, now, testOperatorGitHubID, "sunwen1983", now.Add(time.Hour))

	cases := []struct {
		name   string
		reqFn  func() *http.Request
		target string
	}{
		{
			name: "no credentials",
			reqFn: func() *http.Request {
				return httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
			},
		},
		{
			name: "empty X-API-Key header",
			reqFn: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
				r.Header.Set("X-API-Key", "")
				return r
			},
		},
		{
			name: "non-empty X-API-Key header",
			reqFn: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/operator/tenants", nil)
				r.Header.Set("X-API-Key", testOperatorKey)
				return r
			},
		},
		{
			name: "Authorization Bearer header",
			reqFn: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/operator/health", nil)
				r.Header.Set("Authorization", "Bearer "+testOperatorKey)
				return r
			},
		},
		{
			name: "valid session when allowlist is empty",
			reqFn: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/operator/alerts", nil)
				r.AddCookie(opCookie)
				return r
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, tc.reqFn())
			assertJSONError(t, rr, http.StatusUnauthorized, "unauthorized")
			if got := rr.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want %q", got, "no-store")
			}
		})
	}

	// /operator page also fails closed with plain 404 when allowlist is empty.
	req := httptest.NewRequest(http.MethodGet, "/operator", nil)
	req.AddCookie(opCookie)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	assertPlainNotFound(t, rr)
}

// Acceptance 2: Correct key via X-API-Key and Authorization: Bearer passes middleware;
// key via ?key= or cookie returns 401.
func TestOperatorAuth_KeyHeadersAndRejection(t *testing.T) {
	_, srv, logBuf, _ := newOperatorTestServer(t, testOperatorKey, "")

	okStub := srv.requireOperator(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	})

	t.Run("X-API-Key passes direct middleware", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
		req.Header.Set("X-API-Key", testOperatorKey)
		rr := httptest.NewRecorder()
		okStub.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%q", rr.Code, rr.Body.String())
		}
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want %q", got, "no-store")
		}
	})

	t.Run("Authorization Bearer passes direct middleware", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
		req.Header.Set("Authorization", "Bearer "+testOperatorKey)
		rr := httptest.NewRecorder()
		okStub.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%q", rr.Code, rr.Body.String())
		}
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want %q", got, "no-store")
		}
	})

	t.Run("X-API-Key passes live route", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
		req.Header.Set("X-API-Key", testOperatorKey)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%q", rr.Code, rr.Body.String())
		}
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want %q", got, "no-store")
		}
	})

	t.Run("Authorization Bearer passes live route", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/tenants/u_123", nil)
		req.Header.Set("Authorization", "Bearer "+testOperatorKey)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		assertJSONError(t, rr, http.StatusNotFound, "user not found")
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want %q", got, "no-store")
		}
	})

	t.Run("key in query param rejected with 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary?key="+testOperatorKey, nil)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		assertJSONError(t, rr, http.StatusUnauthorized, "unauthorized")
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want %q", got, "no-store")
		}
	})

	t.Run("key in cookie rejected with 401", func(t *testing.T) {
		for _, cookieName := range []string{sessionCookieName, "key", "operator_key", "X-API-Key"} {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
			req.AddCookie(&http.Cookie{Name: cookieName, Value: testOperatorKey})
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			assertJSONError(t, rr, http.StatusUnauthorized, "unauthorized")
		}
	})

	t.Run("wrong key in header rejected with 401", func(t *testing.T) {
		wrongKey := strings.Repeat("x", len(testOperatorKey))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
		req.Header.Set("X-API-Key", wrongKey)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		assertJSONError(t, rr, http.StatusUnauthorized, "unauthorized")
	})

	t.Run("operator key header does NOT grant access to /operator page", func(t *testing.T) {
		for _, setHeader := range []func(*http.Request){
			func(r *http.Request) { r.Header.Set("X-API-Key", testOperatorKey) },
			func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testOperatorKey) },
		} {
			req := httptest.NewRequest(http.MethodGet, "/operator", nil)
			setHeader(req)
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			assertPlainNotFound(t, rr)
		}
	})

	if strings.Contains(logBuf.String(), testOperatorKey) {
		t.Fatalf("operator key leaked into logs: %s", logBuf.String())
	}
}

// Acceptance 3: A tenant mgk_ key returns 401 on operator API and 404 on /operator.
func TestOperatorAuth_TenantAPIKeyRejected(t *testing.T) {
	store, srv, _, _ := newOperatorTestServer(t, testOperatorKey, "44888483")
	ctx := context.Background()
	tenant, err := store.UpsertUser(ctx, testTenantGitHubID, "tenant-user", "")
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	plaintextKey, _, err := store.CreateAPIKey(ctx, tenant.ID, "tenant-key")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if !strings.HasPrefix(plaintextKey, "mgk_") {
		t.Fatalf("expected mgk_ tenant key prefix, got %q", plaintextKey)
	}

	for _, tc := range []struct {
		name   string
		header string
		value  string
	}{
		{"X-API-Key", "X-API-Key", plaintextKey},
		{"Authorization Bearer", "Authorization", "Bearer " + plaintextKey},
	} {
		t.Run("API_"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
			req.Header.Set(tc.header, tc.value)
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			assertJSONError(t, rr, http.StatusUnauthorized, "unauthorized")
		})
		t.Run("Page_"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/operator", nil)
			req.Header.Set(tc.header, tc.value)
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			assertPlainNotFound(t, rr)
		})
	}
}

// Acceptance 4: Non-allowlisted user session -> API 401, /operator 404.
// Allowlisted github_id (44888483) session -> passes middleware (200 with stub) and reaches live route stub.
func TestOperatorAuth_SessionAllowlist(t *testing.T) {
	store, srv, _, now := newOperatorTestServer(t, testOperatorKey, "44888483")

	_, tenantCookie := createUserSessionCookie(t, store, now, testTenantGitHubID, "regular-tenant", now.Add(time.Hour))
	_, opCookie := createUserSessionCookie(t, store, now, testOperatorGitHubID, "sunwen1983", now.Add(time.Hour))
	_, expiredOpCookie := createUserSessionCookie(t, store, now, testOperatorGitHubID, "sunwen1983", now.Add(-time.Minute))

	t.Run("unauthenticated /operator returns plain 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/operator", nil)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		assertPlainNotFound(t, rr)
	})

	t.Run("non-allowlisted session -> API 401 and /operator plain 404", func(t *testing.T) {
		apiReq := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
		apiReq.AddCookie(tenantCookie)
		apiRR := httptest.NewRecorder()
		srv.ServeHTTP(apiRR, apiReq)
		assertJSONError(t, apiRR, http.StatusUnauthorized, "unauthorized")

		pageReq := httptest.NewRequest(http.MethodGet, "/operator", nil)
		pageReq.AddCookie(tenantCookie)
		pageRR := httptest.NewRecorder()
		srv.ServeHTTP(pageRR, pageReq)
		assertPlainNotFound(t, pageRR)
	})

	t.Run("expired allowlisted session -> API 401 and /operator plain 404", func(t *testing.T) {
		apiReq := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
		apiReq.AddCookie(expiredOpCookie)
		apiRR := httptest.NewRecorder()
		srv.ServeHTTP(apiRR, apiReq)
		assertJSONError(t, apiRR, http.StatusUnauthorized, "unauthorized")

		pageReq := httptest.NewRequest(http.MethodGet, "/operator", nil)
		pageReq.AddCookie(expiredOpCookie)
		pageRR := httptest.NewRecorder()
		srv.ServeHTTP(pageRR, pageReq)
		assertPlainNotFound(t, pageRR)
	})

	t.Run("allowlisted session passes requireOperator direct middleware (200)", func(t *testing.T) {
		h := srv.requireOperator(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]string{"role": "operator"})
		})
		req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
		req.AddCookie(opCookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%q", rr.Code, rr.Body.String())
		}
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want %q", got, "no-store")
		}
	})

	t.Run("allowlisted session passes requireOperatorPage direct middleware (200)", func(t *testing.T) {
		h := srv.requireOperatorPage(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<h1>Operator</h1>"))
		})
		req := httptest.NewRequest(http.MethodGet, "/operator", nil)
		req.AddCookie(opCookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%q", rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "<h1>Operator</h1>") {
			t.Fatalf("unexpected body %q", rr.Body.String())
		}
	})

	t.Run("allowlisted session reaches live /api/v1/operator/summary", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
		req.AddCookie(opCookie)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%q", rr.Code, rr.Body.String())
		}
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want %q", got, "no-store")
		}
	})

	t.Run("allowlisted session reaches live /operator page", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/operator", nil)
		req.AddCookie(opCookie)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%q", rr.Code, rr.Body.String())
		}
		if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("Content-Type = %q, want text/html", ct)
		}
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want %q", got, "no-store")
		}
	})
}

// Acceptance 5: Constant-time key comparison helper unit tests.
func TestOperatorKeyMatches(t *testing.T) {
	const expected = "super-secret-operator-key-012345"

	cases := []struct {
		name      string
		presented string
		expected  string
		want      bool
	}{
		{"both empty", "", "", false},
		{"expected empty", expected, "", false},
		{"presented empty", "", expected, false},
		{"shorter than expected", expected[:len(expected)-1], expected, false},
		{"longer than expected", expected + "x", expected, false},
		{"equal-length wrong first byte", "X" + expected[1:], expected, false},
		{"equal-length wrong middle byte", expected[:10] + "X" + expected[11:], expected, false},
		{"equal-length wrong last byte", expected[:len(expected)-1] + "9", expected, false},
		{"equal-length completely different", strings.Repeat("a", len(expected)), expected, false},
		{"exact match", expected, expected, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := operatorKeyMatches(tc.presented, tc.expected); got != tc.want {
				t.Errorf("operatorKeyMatches(%q, %q) = %v, want %v", tc.presented, tc.expected, got, tc.want)
			}
		})
	}
}

func TestOperatorGitHubIDsParsingAndNoKeyInLogs(t *testing.T) {
	store, srv, logBuf, now := newOperatorTestServer(
		t,
		testOperatorKey,
		" , 44888483 , not-a-number , -42 , 0 , 12345678 , ",
	)

	// Invalid entries should produce WARN logs, while valid IDs still work.
	logs := logBuf.String()
	if !strings.Contains(logs, `"level":"WARN"`) {
		t.Fatalf("expected WARN log for unparseable MGK_OPERATOR_GITHUB_IDS entries, got logs=%q", logs)
	}
	if !strings.Contains(logs, "not-a-number") {
		t.Errorf("expected WARN log to mention invalid entry not-a-number, got %q", logs)
	}
	if strings.Contains(logs, testOperatorKey) {
		t.Fatalf("operator key leaked into logs: %q", logs)
	}

	// Both valid IDs (44888483 and 12345678) should be allowlisted.
	for _, id := range []int64{44888483, 12345678} {
		_, cookie := createUserSessionCookie(t, store, now, id, "op", now.Add(time.Hour))
		req := httptest.NewRequest(http.MethodGet, "/operator", nil)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("id %d GET /operator status = %d, want 200; body=%q", id, rr.Code, rr.Body.String())
		}
	}

	// Negative / zero / unlisted IDs must not be allowlisted.
	_, otherCookie := createUserSessionCookie(t, store, now, 88888888, "other", now.Add(time.Hour))
	req := httptest.NewRequest(http.MethodGet, "/operator", nil)
	req.AddCookie(otherCookie)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	assertPlainNotFound(t, rr)
}
