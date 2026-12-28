package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestLoggedOutLandingPage(t *testing.T) {
	f := newTestFixture(t, true)
	ts := httptest.NewServer(f.srv)
	defer ts.Close()

	resp, err := ts.Client().Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / (following redirect) status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	html := string(body)

	// Independent spec literals: hero, 3 feature cards, real curl quickstart,
	// plans.go tiers/prices/quotas/history, Pro highlight, quickstart link,
	// GitHub sign-in CTA, and M1 Beta Notice footer.
	for _, want := range []string{
		"mcpgate Cloud",
		"Auth, policy, and metering for your MCP servers.",
		"The MCP gateway with scoped tokens and per-tool policy. Register remote MCP servers, issue least-privilege API keys, and see exactly what your agents call.",
		"Scoped tokens",
		"Per-tool policy",
		"Usage metering",
		"<pre><code",
		"curl -X POST https://mcpgate-cloud.fly.dev/mcp/&lt;user-id&gt;/&lt;server-name&gt;",
		"X-API-Key: &lt;your-api-key&gt;",
		`"method":"tools/call"`,
		"Free",
		"$0/mo",
		"10,000",
		"Current month",
		"Pro",
		"Recommended",
		"$19/mo",
		"$190/yr",
		"250,000",
		"90 days",
		"Team",
		"$49/mo",
		"2,000,000",
		"1 year",
		`href="https://github.com/sunwen1983/mcpgate#quickstart"`,
		`href="/auth/github/login"`,
		"Sign in with GitHub",
		"Quickstart",
		"M1 Beta Notice:",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("logged-out landing HTML missing %q", want)
		}
	}

	if !strings.Contains(strings.ToLower(html), "coming soon") {
		t.Errorf("logged-out landing HTML missing Team coming soon label")
	}
	if strings.Contains(html, "ZgotmplZ") {
		t.Error("logged-out landing HTML contains html/template escaping sentinel ZgotmplZ")
	}

	// Acceptance criterion 4: no external resources loaded (no CDN/fonts/images/scripts).
	externalAssetRe := regexp.MustCompile(`(?i)<(link|script|img|iframe|source)\b[^>]*(src|href)\s*=|@import\b|url\(\s*['"]?(https?:|//)`)
	if match := externalAssetRe.FindString(html); match != "" {
		t.Errorf("logged-out landing HTML loads external asset: %q", match)
	}

	// Accessibility: semantic heading order (one h1, no skipped levels).
	headingRe := regexp.MustCompile(`(?i)<h([1-6])\b`)
	matches := headingRe.FindAllStringSubmatch(html, -1)
	if len(matches) == 0 {
		t.Fatal("logged-out landing HTML has no headings")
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
