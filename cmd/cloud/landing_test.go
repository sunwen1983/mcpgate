package main

import (
	"io"
	"net/http"
	"net/http/httptest"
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

	// Independent spec literals: positioning copy, plans.go tiers/prices/quotas,
	// quickstart link, GitHub sign-in CTA, and M1 Beta Notice footer.
	for _, want := range []string{
		"The MCP gateway with scoped tokens and per-tool policy. Register remote MCP servers, issue least-privilege API keys, and see exactly what your agents call.",
		"Free",
		"$0/mo",
		"10,000",
		"Pro",
		"$19/mo",
		"250,000",
		"Team",
		"$49/mo",
		"2,000,000",
		`href="https://github.com/sunwen1983/mcpgate#quickstart"`,
		`href="/auth/github/login"`,
		"Sign in with GitHub",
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
}
