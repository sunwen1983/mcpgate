package main

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

func TestDashboardQuotaWarning82Percent(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 8101, "warn-user")

	ctx := context.Background()
	srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: "github",
		URL:  "https://public.example.com/gh",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srv.ID, f.now, 8214, 150, 12, 418200); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()

	for _, want := range []string{
		"8,214 / 10,000",
		"1,786",
		"82.1%",
		"Resets 2027-01-01 00:00 UTC",
		"Counts update within ~10 seconds.",
		`class="quota-bar-fill quota-warning"`,
		`width: 82.1%`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard HTML missing %q", want)
		}
	}
	if strings.Contains(html, "ZgotmplZ") {
		t.Error("dashboard HTML contains html/template escaping sentinel ZgotmplZ")
	}
	if strings.Contains(html, "-32002 quota exceeded") {
		t.Error("warning (82.1%) dashboard should not show exhausted 429 message")
	}
}

func TestDashboardQuotaNeutralBelow80Percent(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 8102, "ok-user")

	ctx := context.Background()
	srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: "alpha",
		URL:  "https://public.example.com/a",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srv.ID, f.now, 1200, 10, 0, 24000); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()

	for _, want := range []string{
		"1,200 / 10,000",
		"8,800",
		"12.0%",
		"Resets 2027-01-01 00:00 UTC",
		`class="quota-bar-fill quota-ok"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard HTML missing %q", want)
		}
	}
	if strings.Contains(html, `class="quota-bar-fill quota-warning"`) || strings.Contains(html, `class="quota-bar-fill quota-exhausted"`) {
		t.Error("neutral quota bar should not have warning or exhausted class")
	}
	if strings.Contains(html, "-32002 quota exceeded") {
		t.Error("neutral dashboard should not show exhausted 429 message")
	}
}

func TestDashboardQuotaExhaustedAt100Percent(t *testing.T) {
	cases := []struct {
		name        string
		used        int
		wantUsed    string
		wantPercent string
	}{
		{name: "exact_100", used: 10000, wantUsed: "10,000 / 10,000", wantPercent: "100.0%"},
		{name: "over_100_flush_window", used: 10050, wantUsed: "10,050 / 10,000", wantPercent: "100.5%"},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestFixture(t, true)
			f.now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
			u, cookie := f.createSessionCookie(t, int64(8200+i), "exh-"+tc.name)

			ctx := context.Background()
			srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
				Name: "busy",
				URL:  "https://public.example.com/busy",
			})
			if err != nil {
				t.Fatalf("CreateServer: %v", err)
			}
			if err := f.store.RecordUsage(ctx, u.ID, srv.ID, f.now, tc.used, 25, 0, 50000); err != nil {
				t.Fatalf("RecordUsage: %v", err)
			}

			rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
			if rr.Code != http.StatusOK {
				t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
			}
			html := rr.Body.String()

			for _, want := range []string{
				tc.wantUsed,
				tc.wantPercent,
				"Resets 2027-01-01 00:00 UTC",
				`class="quota-bar-fill quota-exhausted"`,
				`width: 100.0%`,
				"HTTP 429",
				"-32002 quota exceeded",
				"tools/list",
			} {
				if !strings.Contains(html, want) {
					t.Errorf("exhausted dashboard HTML missing %q", want)
				}
			}
			if strings.Contains(html, "ZgotmplZ") {
				t.Error("dashboard HTML contains html/template escaping sentinel ZgotmplZ")
			}
		})
	}
}

func TestDashboardPerServerTableAndDailyTrend(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 8301, "table-user")

	ctx := context.Background()
	srvGH, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: "github",
		URL:  "https://public.example.com/gh",
	})
	if err != nil {
		t.Fatalf("CreateServer github: %v", err)
	}
	srvSlack, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: "slack",
		URL:  "https://public.example.com/slack",
	})
	if err != nil {
		t.Fatalf("CreateServer slack: %v", err)
	}

	// github: Dec 3 (800 calls, 30 list, 2 err, 80000 ms) + Dec 15 today (200 calls, 20 list, 3 err, 25000 ms)
	// Month totals: calls=1,000, list=50, errors=5 (0.5%), avg latency=105000/(1000+50)=100 ms, quota share=10.0%.
	if err := f.store.RecordUsage(ctx, u.ID, srvGH.ID, time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC), 800, 30, 2, 80000); err != nil {
		t.Fatalf("RecordUsage github dec3: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srvGH.ID, f.now, 200, 20, 3, 25000); err != nil {
		t.Fatalf("RecordUsage github today: %v", err)
	}
	// slack: Dec 10 (50 calls, 0 list, 0 err, 2500 ms). Today=0, month=50, avg=50 ms, share=0.5%.
	if err := f.store.RecordUsage(ctx, u.ID, srvSlack.ID, time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC), 50, 0, 0, 2500); err != nil {
		t.Fatalf("RecordUsage slack dec10: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()

	// Locate per-server usage table section and verify rows + columns.
	tableStart := strings.Index(html, `id="per-server-usage"`)
	if tableStart == -1 {
		t.Fatalf("missing per-server usage table (id=\"per-server-usage\")")
	}
	tableEnd := strings.Index(html[tableStart:], "</table>")
	if tableEnd == -1 {
		t.Fatalf("unterminated per-server usage table")
	}
	tableHTML := html[tableStart : tableStart+tableEnd]

	tbodyStart := strings.Index(tableHTML, "<tbody>")
	tbodyEnd := strings.Index(tableHTML, "</tbody>")
	if tbodyStart == -1 || tbodyEnd == -1 {
		t.Fatalf("per-server usage table missing tbody")
	}
	tbody := tableHTML[tbodyStart:tbodyEnd]
	if gotRows := strings.Count(tbody, "<tr>"); gotRows != 2 {
		t.Fatalf("per-server usage tbody row count = %d, want 2\n%s", gotRows, tbody)
	}

	for _, want := range []string{
		"github",
		"1,000",
		"200",
		"0.5%",
		"100 ms",
		"50",
		"10.0%",
		"slack",
		"50 ms",
	} {
		if !strings.Contains(tbody, want) {
			t.Errorf("per-server usage table missing %q\n%s", want, tbody)
		}
	}

	// Verify daily trend has 30 bars with proportional heights (peak = 800 on 2026-12-03 -> 100.0%,
	// today = 200 on 2026-12-15 -> 25.0%, 2026-12-10 = 50 -> 6.2% or 6.3%).
	if gotBars := strings.Count(html, `class="trend-bar`); gotBars != 30 {
		t.Fatalf("daily trend bar count = %d, want 30", gotBars)
	}
	for _, want := range []string{
		`data-day="2026-12-03" data-calls="800"`,
		`data-day="2026-12-15" data-calls="200"`,
		`height: 100.0%`,
		`height: 25.0%`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("daily trend missing %q", want)
		}
	}
	if strings.Contains(html, "ZgotmplZ") {
		t.Error("dashboard HTML contains html/template escaping sentinel ZgotmplZ")
	}
}

func TestDashboardZeroServersRendersWithoutError(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	_, cookie := f.createSessionCookie(t, 8401, "zero-servers-user")

	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard with zero servers status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()
	for _, want := range []string{
		"zero-servers-user",
		"0 / 10,000",
		"0.0%",
		"Resets 2027-01-01 00:00 UTC",
		"Counts update within ~10 seconds.",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("zero-server dashboard HTML missing %q", want)
		}
	}
	if gotBars := strings.Count(html, `class="trend-bar`); gotBars != 30 {
		t.Fatalf("daily trend bar count with zero servers = %d, want 30", gotBars)
	}
	if strings.Contains(html, "ZgotmplZ") {
		t.Error("dashboard HTML contains html/template escaping sentinel ZgotmplZ")
	}
}

func TestDashboardTemplateEscapesServerName(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 8501, "xss-user")

	ctx := context.Background()
	maliciousName := `<script>alert("xss")</script>`
	srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: maliciousName,
		URL:  "https://public.example.com/xss",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srv.ID, f.now, 7, 1, 0, 140); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()

	if strings.Contains(html, maliciousName) {
		t.Fatal("unescaped <script> tag found in dashboard HTML")
	}
	escaped := `&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;`
	if !strings.Contains(html, escaped) {
		t.Fatalf("expected escaped server name %q in dashboard HTML", escaped)
	}
	// Also assert escaping specifically inside the new per-server usage table.
	tableStart := strings.Index(html, `id="per-server-usage"`)
	if tableStart == -1 {
		t.Fatal("missing per-server usage table")
	}
	tableEnd := strings.Index(html[tableStart:], "</table>")
	if tableEnd == -1 {
		t.Fatal("unterminated per-server usage table")
	}
	tableHTML := html[tableStart : tableStart+tableEnd]
	if !strings.Contains(tableHTML, escaped) {
		t.Fatalf("expected escaped server name %q inside per-server usage table", escaped)
	}
	if strings.Contains(tableHTML, maliciousName) {
		t.Fatal("unescaped <script> tag found inside per-server usage table")
	}
}

func TestDashboardAPIKeysTableUsageColumnsAndNoWrongTenant(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 8601, "keys-dash-user")

	ctx := context.Background()
	activePlain, activeKey, err := f.store.CreateAPIKey(ctx, u.ID, "claude-desktop")
	if err != nil {
		t.Fatalf("CreateAPIKey active: %v", err)
	}
	revokedPlain, revokedKey, err := f.store.CreateAPIKey(ctx, u.ID, "old-key")
	if err != nil {
		t.Fatalf("CreateAPIKey revoked: %v", err)
	}
	if err := f.store.TouchKey(ctx, activeKey.ID, time.Date(2026, 12, 15, 13, 45, 0, 0, time.UTC)); err != nil {
		t.Fatalf("TouchKey active: %v", err)
	}

	// Active key: Dec 2 (1,200 calls, 4 rate-limited) + Dec 15 today (57 calls, 3 rate-limited).
	// Totals: today=57, month=1,257, rate_limited=7. Seed distinctive wrong_tenant=87654 that must NEVER appear.
	if err := f.store.RecordKeyUsage(ctx, activeKey.ID, u.ID, time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC), cloud.KeyUsageDelta{
		Calls: 1200, ListCalls: 25, Errors: 2, RateLimited: 4, WrongTenant: 87654,
	}); err != nil {
		t.Fatalf("RecordKeyUsage active dec2: %v", err)
	}
	if err := f.store.RecordKeyUsage(ctx, activeKey.ID, u.ID, f.now, cloud.KeyUsageDelta{
		Calls: 57, ListCalls: 5, Errors: 0, RateLimited: 3, WrongTenant: 12345,
	}); err != nil {
		t.Fatalf("RecordKeyUsage active today: %v", err)
	}
	// Revoked key: Dec 4 (310 calls, 19 rate-limited).
	if err := f.store.RecordKeyUsage(ctx, revokedKey.ID, u.ID, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC), cloud.KeyUsageDelta{
		Calls: 310, ListCalls: 4, Errors: 1, RateLimited: 19, WrongTenant: 98765,
	}); err != nil {
		t.Fatalf("RecordKeyUsage revoked dec4: %v", err)
	}
	if err := f.store.RevokeAPIKey(ctx, u.ID, revokedKey.ID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()

	// Acceptance 5: wrong_tenant appears nowhere in dashboard HTML (nor its seeded counts).
	lowerHTML := strings.ToLower(html)
	for _, forbidden := range []string{"wrong_tenant", "wrong-tenant", "wrong tenant", "87654", "87,654", "98765", "98,765"} {
		if strings.Contains(lowerHTML, forbidden) {
			t.Fatalf("dashboard HTML must never contain %q", forbidden)
		}
	}

	// Never leak key_hash, plaintext keys, or any mgk_ string longer than 8-char prefix.
	longMgkRe := regexp.MustCompile(`mgk_[A-Za-z0-9]{5,}`)
	if match := longMgkRe.FindString(html); match != "" {
		t.Fatalf("dashboard HTML leaked mgk_ token longer than 8 chars: %q", match)
	}
	for _, secret := range []string{activePlain, revokedPlain, activeKey.KeyHash, revokedKey.KeyHash} {
		if strings.Contains(html, secret) {
			t.Fatalf("dashboard HTML leaked secret %q", secret)
		}
	}

	// Acceptance 4: API keys table renders today calls, month calls, rate-limited count, and last used per key.
	tableStart := strings.Index(html, `id="api-keys-table"`)
	if tableStart == -1 {
		t.Fatalf("missing API keys table (id=\"api-keys-table\")")
	}
	tableEnd := strings.Index(html[tableStart:], "</table>")
	if tableEnd == -1 {
		t.Fatalf("unterminated API keys table")
	}
	tableHTML := html[tableStart : tableStart+tableEnd]

	for _, header := range []string{"Today Calls", "Month Calls", "Rate Limited", "Last Used"} {
		if !strings.Contains(tableHTML, header) {
			t.Errorf("API keys table missing column header %q\n%s", header, tableHTML)
		}
	}

	tbodyStart := strings.Index(tableHTML, "<tbody>")
	tbodyEnd := strings.Index(tableHTML, "</tbody>")
	if tbodyStart == -1 || tbodyEnd == -1 {
		t.Fatalf("API keys table missing tbody")
	}
	tbody := tableHTML[tbodyStart:tbodyEnd]
	if gotRows := strings.Count(tbody, "<tr "); gotRows != 2 {
		t.Fatalf("API keys tbody row count = %d, want 2\n%s", gotRows, tbody)
	}
	for _, want := range []string{
		"claude-desktop",
		activeKey.KeyPrefix,
		"Active",
		"57",
		"1,257",
		"7",
		"2026-12-15 13:45 UTC",
		"old-key",
		revokedKey.KeyPrefix,
		"Revoked",
		"310",
		"19",
		"never",
	} {
		if !strings.Contains(tbody, want) {
			t.Errorf("API keys table missing %q\n%s", want, tbody)
		}
	}
}

// Regression (D18 acceptance, Dec 18 2026): creating a key showed the
// shown-once flash but the keys table did not update until a manual
// refresh — createKey/rollKey never reloaded (a reload would lose the
// one-time key) and never touched the table. They must update the
// table in place: append the new row, mark a rolled-from row revoked,
// and handle the zero-keys empty state.
func TestDashboardCreateAndRollKeyUpdateTableInPlace(t *testing.T) {
	f := newTestFixture(t, true)
	u, cookie := f.createSessionCookie(t, 8602, "key-update-user")
	_, key, err := f.store.CreateAPIKey(context.Background(), u.ID, "first-key")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()
	for _, want := range []string{
		`data-key-id="` + key.ID + `"`,
		`id="api-keys-count"`,
		"function appendKeyRow(data)",
		"appendKeyRow(data);",
		"markKeyRevoked(data.revoked_key_id);",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard HTML missing %q (create/roll must update the keys table without a reload)", want)
		}
	}

	// Zero-keys state must carry the hook appendKeyRow replaces with a table.
	_, cookie2 := f.createSessionCookie(t, 8603, "no-keys-user")
	rr = doReq(f.srv, http.MethodGet, "/dashboard", "", cookie2)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (no keys) status = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `id="no-api-keys"`) {
		t.Error(`zero-keys dashboard missing id="no-api-keys" empty-state hook`)
	}
}

func extractSection(t *testing.T, html, id string) (int, string) {
	t.Helper()
	marker := `<section id="` + id + `">`
	start := strings.Index(html, marker)
	if start == -1 {
		t.Fatalf("dashboard HTML missing %s", marker)
	}
	end := strings.Index(html[start:], "</section>")
	if end == -1 {
		t.Fatalf("unterminated section id=%q", id)
	}
	return start, html[start : start+end]
}

func TestDashboardQuickstartWithServerAndKey(t *testing.T) {
	f := newTestFixture(t, true)
	srv := NewServer(f.store, Options{
		PublicBaseURL: "https://mcpgate-cloud.fly.dev",
		Now:           func() time.Time { return f.now },
	})
	u, cookie := f.createSessionCookie(t, 8701, "quickstart-user")

	ctx := context.Background()
	if _, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: "demo-echo",
		URL:  "http://127.0.0.1:9000",
	}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	plainKey, apiKey, err := f.store.CreateAPIKey(ctx, u.ID, "my-first-key")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	rr := doReq(srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()

	// Quickstart section must appear after Registered Servers and API Keys.
	serversIdx := strings.Index(html, `id="registered-servers"`)
	keysIdx := strings.Index(html, `id="api-keys-table"`)
	qsStart, qsHTML := extractSection(t, html, "quickstart")
	if serversIdx == -1 || keysIdx == -1 || qsStart <= serversIdx || qsStart <= keysIdx {
		t.Errorf("quickstart section should appear after registered-servers (%d) and api-keys-table (%d), got %d", serversIdx, keysIdx, qsStart)
	}

	wantURL := "https://mcpgate-cloud.fly.dev/mcp/" + u.ID + "/demo-echo"
	for _, want := range []string{
		"Quickstart",
		"X-API-Key",
		"Authorization: Bearer",
		"&lt;your-api-key&gt;",
		"curl",
		wantURL,
		"tools/list",
		"tools/call",
	} {
		if !strings.Contains(qsHTML, want) {
			t.Errorf("quickstart section missing %q\n%s", want, qsHTML)
		}
	}

	// Never render real API key material anywhere in the page (or prefix in quickstart).
	longMgkRe := regexp.MustCompile(`mgk_[A-Za-z0-9]{5,}`)
	if match := longMgkRe.FindString(html); match != "" {
		t.Fatalf("dashboard HTML leaked mgk_ token longer than 8 chars: %q", match)
	}
	for _, secret := range []string{plainKey, apiKey.KeyHash} {
		if strings.Contains(html, secret) {
			t.Fatalf("dashboard HTML leaked API key secret %q", secret)
		}
	}
	if strings.Contains(qsHTML, apiKey.KeyPrefix) {
		t.Errorf("quickstart section should use placeholder, not key prefix %q", apiKey.KeyPrefix)
	}
	if strings.Contains(html, "ZgotmplZ") {
		t.Error("dashboard HTML contains html/template escaping sentinel ZgotmplZ")
	}
}

func TestDashboardQuickstartURLFallbacks(t *testing.T) {
	cases := []struct {
		name          string
		publicBaseURL string
		serverName    string
		wantURL       func(userID string) string
	}{
		{
			name:          "no_servers_default_base",
			publicBaseURL: "",
			wantURL: func(_ string) string {
				return "https://mcpgate-cloud.fly.dev/mcp/&lt;user-id&gt;/&lt;server-name&gt;"
			},
		},
		{
			name:          "no_servers_custom_base",
			publicBaseURL: "https://cloud.example.com/",
			wantURL: func(_ string) string {
				return "https://cloud.example.com/mcp/&lt;user-id&gt;/&lt;server-name&gt;"
			},
		},
		{
			name:          "server_registered_default_base",
			publicBaseURL: "",
			serverName:    "github",
			wantURL: func(userID string) string {
				return "https://mcpgate-cloud.fly.dev/mcp/" + userID + "/github"
			},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestFixture(t, true)
			srv := NewServer(f.store, Options{
				PublicBaseURL: tc.publicBaseURL,
				Now:           func() time.Time { return f.now },
			})
			u, cookie := f.createSessionCookie(t, int64(8710+i), "qs-fallback-"+tc.name)
			if tc.serverName != "" {
				if _, err := f.store.CreateServer(context.Background(), u.ID, &cloud.Server{
					Name: tc.serverName,
					URL:  "https://public.example.com/mcp",
				}); err != nil {
					t.Fatalf("CreateServer: %v", err)
				}
			}

			rr := doReq(srv, http.MethodGet, "/dashboard", "", cookie)
			if rr.Code != http.StatusOK {
				t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
			}
			_, qsHTML := extractSection(t, rr.Body.String(), "quickstart")

			want := tc.wantURL(u.ID)
			if !strings.Contains(qsHTML, want) {
				t.Errorf("quickstart section missing expected URL %q\n%s", want, qsHTML)
			}
		})
	}
}

func TestDashboardShellDesignAndAccessibility(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 8801, "shell-user")

	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()

	// Design tokens matching landing page, inline CSS only, focus-visible, responsive breakpoint.
	for _, want := range []string{
		"#0a0a0f",
		"#22d3ee",
		"ui-monospace",
		"system-ui",
		":focus-visible",
		"@media (max-width: 720px)",
		`class="site-header"`,
		`class="brand"`,
		"mcpgate Cloud",
		"<nav",
		`href="/auth/logout"`,
		"Sign out",
		u.GitHubLogin,
		`class="plan-badge plan-free"`,
		"Free plan",
		"<main",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard HTML missing %q", want)
		}
	}

	if strings.Contains(html, "ZgotmplZ") {
		t.Error("dashboard HTML contains html/template escaping sentinel ZgotmplZ")
	}

	// Acceptance criterion 3: no external asset loads (no CDN/fonts/images/scripts).
	externalAssetRe := regexp.MustCompile(`(?i)<(link|script|img|iframe|source)\b[^>]*(src|href)\s*=|@import\b|url\(\s*['"]?(https?:|//)`)
	if match := externalAssetRe.FindString(html); match != "" {
		t.Errorf("dashboard HTML loads external asset: %q", match)
	}

	// Semantic heading order: exactly one h1, starts at h1, no skipped levels.
	headingRe := regexp.MustCompile(`(?i)<h([1-6])\b`)
	matches := headingRe.FindAllStringSubmatch(html, -1)
	if len(matches) == 0 {
		t.Fatal("dashboard HTML has no headings")
	}
	h1Count := 0
	prevLevel := 0
	for _, m := range matches {
		level := int(m[1][0] - '0')
		if level == 1 {
			h1Count++
		}
		if prevLevel == 0 && level != 1 {
			t.Errorf("first heading is h%d, want h1", level)
		}
		if prevLevel > 0 && level > prevLevel+1 {
			t.Errorf("heading level jumped from h%d to h%d", prevLevel, level)
		}
		prevLevel = level
	}
	if h1Count != 1 {
		t.Errorf("h1 count = %d, want 1", h1Count)
	}
}

func TestDashboardUsageSectionCardsAndProgressBar(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 8802, "usage-card-user")

	ctx := context.Background()
	srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: "docs-mcp",
		URL:  "https://public.example.com/docs",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if err := f.store.RecordUsage(ctx, u.ID, srv.ID, f.now, 3500, 40, 2, 120000); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()

	_, usageHTML := extractSection(t, html, "usage")
	for _, want := range []string{
		"Free plan",
		"<h3>Today (2026-12-15)</h3>",
		"<h3>This Month (2026-12)</h3>",
		"3,500 / 10,000",
		"35.0%",
		"6,500",
		"Resets 2027-01-01 00:00 UTC",
		`role="progressbar"`,
		`aria-valuenow="3500"`,
		`aria-valuemax="10000"`,
		`class="quota-bar-fill quota-ok"`,
		`width: 35.0%`,
	} {
		if !strings.Contains(usageHTML, want) {
			t.Errorf("usage section missing %q\n%s", want, usageHTML)
		}
	}

	// Per-server usage table and daily trend are wrapped in styled dark cards.
	if !strings.Contains(html, `<div class="card table-card"><div class="table-wrap"><table id="per-server-usage">`) {
		t.Error("per-server usage table should be wrapped in a dark table card")
	}
	if !strings.Contains(html, `<div class="card"><div class="trend-chart"`) {
		t.Error("daily trend chart should be wrapped in a dark card")
	}
}

func TestDashboardTokensAndServersSectionStyling(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	// 1. Empty state: zero servers and zero API keys render styled empty-state prompts + forms.
	_, emptyCookie := f.createSessionCookie(t, 8803, "empty-tokens-user")
	rrEmpty := doReq(f.srv, http.MethodGet, "/dashboard", "", emptyCookie)
	if rrEmpty.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (empty) status = %d, want 200", rrEmpty.Code)
	}
	emptyHTML := rrEmpty.Body.String()

	_, srvEmptyHTML := extractSection(t, emptyHTML, "servers")
	for _, want := range []string{
		`class="empty-state"`,
		"No servers registered yet",
		`onsubmit="createServer(event)"`,
		`name="name"`,
		`name="url"`,
		`name="auth_type"`,
		`name="auth_token"`,
	} {
		if !strings.Contains(srvEmptyHTML, want) {
			t.Errorf("empty servers section missing %q\n%s", want, srvEmptyHTML)
		}
	}

	_, keysEmptyHTML := extractSection(t, emptyHTML, "api-keys")
	for _, want := range []string{
		`id="no-api-keys" class="empty-state"`,
		"No API keys yet",
		`onsubmit="createKey(event)"`,
		`name="name"`,
		"Create API key",
	} {
		if !strings.Contains(keysEmptyHTML, want) {
			t.Errorf("empty api-keys section missing %q\n%s", want, keysEmptyHTML)
		}
	}

	// 2. Populated state: tables in cards, status badges, destructive Revoke and Delete buttons.
	u, popCookie := f.createSessionCookie(t, 8804, "pop-tokens-user")
	ctx := context.Background()
	if _, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: "linear",
		URL:  "https://public.example.com/linear",
	}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	_, key, err := f.store.CreateAPIKey(ctx, u.ID, "cursor-agent")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	rrPop := doReq(f.srv, http.MethodGet, "/dashboard", "", popCookie)
	if rrPop.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (populated) status = %d, want 200", rrPop.Code)
	}
	popHTML := rrPop.Body.String()

	_, srvPopHTML := extractSection(t, popHTML, "servers")
	for _, want := range []string{
		`<div class="card table-card"><div class="table-wrap"><table id="registered-servers">`,
		`class="btn-danger btn-sm"`,
		">Delete</button>",
	} {
		if !strings.Contains(srvPopHTML, want) {
			t.Errorf("populated servers section missing %q\n%s", want, srvPopHTML)
		}
	}

	_, keysPopHTML := extractSection(t, popHTML, "api-keys")
	for _, want := range []string{
		`<div class="card table-card"><div class="table-wrap"><table id="api-keys-table">`,
		key.KeyPrefix,
		`class="status-badge status-active"`,
		`class="btn-danger btn-sm" onclick="revokeKey('` + key.ID + `')"`,
		">Revoke</button>",
	} {
		if !strings.Contains(keysPopHTML, want) {
			t.Errorf("populated api-keys section missing %q\n%s", want, keysPopHTML)
		}
	}
}

func TestDashboardQuickstartPanelAndBillingCards(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)

	// 1. Billing disabled (Free user): code-panel quickstart, current-plan card, 3 plan cards, alerts empty state.
	fNoBill := newTestFixture(t, true)
	fNoBill.now = now
	_, freeCookie := fNoBill.createSessionCookie(t, 8810, "bill-off-user")

	rr := doReq(fNoBill.srv, http.MethodGet, "/dashboard", "", freeCookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (billing disabled) status = %d, want 200", rr.Code)
	}
	html := rr.Body.String()

	_, qsHTML := extractSection(t, html, "quickstart")
	for _, want := range []string{
		`class="code-panel"`,
		`class="code-panel-bar"`,
		`copySnippet('qs-tools-list', this)`,
		`copySnippet('qs-tools-call', this)`,
	} {
		if !strings.Contains(qsHTML, want) {
			t.Errorf("quickstart section missing %q\n%s", want, qsHTML)
		}
	}

	_, plansHTML := extractSection(t, html, "plans")
	if gotCards := strings.Count(plansHTML, `class="card plan-card`); gotCards != 3 {
		t.Errorf("plan card count = %d, want 3\n%s", gotCards, plansHTML)
	}
	for _, want := range []string{
		`class="card current-plan-card"`,
		"plan-featured",
		"Free plan",
		"Billing not yet enabled",
		"Contact / waitlist",
	} {
		if !strings.Contains(plansHTML, want) {
			t.Errorf("billing-disabled plans section missing %q\n%s", want, plansHTML)
		}
	}
	if strings.Contains(plansHTML, "startCheckout(") || strings.Contains(plansHTML, "openBillingPortal(") {
		t.Error("billing-disabled plans section must not render checkout or portal triggers")
	}

	_, alertsHTML := extractSection(t, html, "alerts-section")
	if !strings.Contains(alertsHTML, `class="empty-state"`) {
		t.Errorf("empty alerts section missing styled empty-state\n%s", alertsHTML)
	}

	// 2. Billing enabled: Free user gets Upgrade to Pro CTAs; Pro user with Stripe customer gets Manage subscription.
	store := cloud.NewMemStore(testEncKey)
	srv := NewServer(store, Options{
		PublicBaseURL:         "https://mcpgate-cloud.fly.dev",
		SSRFLookup:            fakeLookup,
		Now:                   func() time.Time { return now },
		PruneInterval:         -1,
		AlertInterval:         -1,
		StripeSecretKey:       "sk_test_fake",
		StripeWebhookSecret:   "whsec_test_fake",
		StripePriceProMonthly: "price_monthly_fake",
		StripePriceProYearly:  "price_yearly_fake",
	})

	uFree, err := store.CreateUser(ctx, 8811, "bill-on-free", "")
	if err != nil {
		t.Fatalf("CreateUser free: %v", err)
	}
	sessFree, err := store.CreateSession(ctx, uFree.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("CreateSession free: %v", err)
	}
	rrFree := doReq(srv, http.MethodGet, "/dashboard", "", &http.Cookie{Name: sessionCookieName, Value: sessFree.ID})
	if rrFree.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (free, billing on) status = %d, want 200", rrFree.Code)
	}
	_, freePlansHTML := extractSection(t, rrFree.Body.String(), "plans")
	for _, want := range []string{
		`class="card current-plan-card"`,
		"Upgrade to Pro ($19/mo)",
		"Upgrade to Pro ($190/yr)",
		"startCheckout('monthly')",
		"startCheckout('yearly')",
	} {
		if !strings.Contains(freePlansHTML, want) {
			t.Errorf("free billing-on plans section missing %q\n%s", want, freePlansHTML)
		}
	}
	if strings.Contains(freePlansHTML, "openBillingPortal(") || strings.Contains(freePlansHTML, "Billing not yet enabled") {
		t.Error("free billing-on plans section should not show portal or disabled notice")
	}

	uPro, err := store.CreateUser(ctx, 8812, "bill-on-pro", "")
	if err != nil {
		t.Fatalf("CreateUser pro: %v", err)
	}
	if err := store.SetUserStripeSubscription(ctx, uPro.ID, "cus_pro_cards", "sub_pro_cards", cloud.PlanPro); err != nil {
		t.Fatalf("SetUserStripeSubscription: %v", err)
	}
	sessPro, err := store.CreateSession(ctx, uPro.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("CreateSession pro: %v", err)
	}
	rrPro := doReq(srv, http.MethodGet, "/dashboard", "", &http.Cookie{Name: sessionCookieName, Value: sessPro.ID})
	if rrPro.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (pro, billing on) status = %d, want 200", rrPro.Code)
	}
	_, proPlansHTML := extractSection(t, rrPro.Body.String(), "plans")
	for _, want := range []string{
		`class="card current-plan-card"`,
		"Pro plan",
		"Manage subscription",
		"openBillingPortal()",
	} {
		if !strings.Contains(proPlansHTML, want) {
			t.Errorf("pro billing-on plans section missing %q\n%s", want, proPlansHTML)
		}
	}
	if strings.Contains(proPlansHTML, "startCheckout(") {
		t.Error("pro plans section must not render startCheckout")
	}
}
