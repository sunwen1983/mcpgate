package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

func TestDashboardSecretPolicyEditorEmptyAndPopulated(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 7701, "dash-secret-editor-user")

	// 1. Empty state (no active API keys).
	rrEmpty := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rrEmpty.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (empty) = %d, want 200", rrEmpty.Code)
	}
	emptyHTML := rrEmpty.Body.String()
	if !strings.Contains(emptyHTML, `href="#secrets"`) {
		t.Errorf("dashboard nav missing #secrets link")
	}
	_, secEmpty := extractSection(t, emptyHTML, "secrets")
	if !strings.Contains(secEmpty, `class="empty-state"`) {
		t.Errorf("empty secrets section missing empty-state:\n%s", secEmpty)
	}

	// 2. Populated state: upgrade to Pro (10 max keys) so we can verify all four modes
	// + one revoked key + XSS key name on a single page.
	ctx := context.Background()
	if err := f.store.UpdateUserPlan(ctx, u.ID, cloud.PlanPro); err != nil {
		t.Fatalf("UpdateUserPlan: %v", err)
	}
	modes := []struct {
		name string
		mode cloud.SecretMode
	}{
		{"key-off", cloud.SecretModeOff},
		{"key-warn", cloud.SecretModeWarn},
		{"key-block", cloud.SecretModeBlock},
		{`<script>alert("sec")</script>`, cloud.SecretModeRedact},
	}
	var plains []string
	var hashes []string
	keyIDs := make(map[cloud.SecretMode]string, len(modes))
	for _, tc := range modes {
		plain, k, err := f.store.CreateAPIKey(ctx, u.ID, tc.name)
		if err != nil {
			t.Fatalf("CreateAPIKey %s: %v", tc.name, err)
		}
		plains = append(plains, plain)
		hashes = append(hashes, k.KeyHash)
		keyIDs[tc.mode] = k.ID
		if tc.mode != cloud.SecretModeOff {
			if _, err := f.store.UpdateAPIKeySecretPolicy(ctx, u.ID, k.ID, cloud.SecretPolicy{Mode: tc.mode}); err != nil {
				t.Fatalf("UpdateAPIKeySecretPolicy %s: %v", tc.mode, err)
			}
		}
	}
	_, revokedKey, err := f.store.CreateAPIKey(ctx, u.ID, "revoked-secret-key")
	if err != nil {
		t.Fatalf("CreateAPIKey revoked: %v", err)
	}
	if err := f.store.RevokeAPIKey(ctx, u.ID, revokedKey.ID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}

	rrPop := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rrPop.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (populated) = %d, want 200", rrPop.Code)
	}
	html := rrPop.Body.String()
	if strings.Contains(html, "ZgotmplZ") {
		t.Fatal("dashboard HTML contains ZgotmplZ escaping sentinel")
	}
	for _, secret := range append(plains, hashes...) {
		if strings.Contains(html, secret) {
			t.Fatalf("dashboard HTML leaked API key secret or hash %q", secret)
		}
	}
	if strings.Contains(html, `<script>alert("sec")</script>`) {
		t.Fatal("dashboard HTML rendered unescaped <script> tag from key name")
	}

	_, secHTML := extractSection(t, html, "secrets")
	for _, want := range []string{
		`id="secret-policies-table"`,
		`id="secret-policy-form"`,
		`id="secret-policy-key-select"`,
		`id="secret-policy-mode"`,
		`onsubmit="saveKeySecretPolicy(event)"`,
		`data-secret-policy-key-id="` + keyIDs[cloud.SecretModeOff] + `"`,
		`data-secret-policy-key-id="` + keyIDs[cloud.SecretModeWarn] + `"`,
		`data-secret-policy-key-id="` + keyIDs[cloud.SecretModeBlock] + `"`,
		`data-secret-policy-key-id="` + keyIDs[cloud.SecretModeRedact] + `"`,
		`data-mode="off"`,
		`data-mode="warn"`,
		`data-mode="block"`,
		`data-mode="redact"`,
		`<option value="off"`,
		`<option value="warn"`,
		`<option value="block"`,
		`<option value="redact"`,
		`&lt;script&gt;alert(&#34;sec&#34;)&lt;/script&gt;`,
	} {
		if !strings.Contains(secHTML, want) {
			t.Errorf("secrets section missing %q:\n%s", want, secHTML)
		}
	}
	if strings.Contains(secHTML, revokedKey.ID) {
		t.Errorf("secrets policy editor should exclude revoked key %q", revokedKey.ID)
	}
	if !strings.Contains(html, `/secret-policy`) {
		t.Error("dashboard script missing /secret-policy API endpoint")
	}
	if got := strings.Count(html, "function syncSecretPolicyInputs()"); got != 1 {
		t.Errorf("function syncSecretPolicyInputs() count = %d, want 1", got)
	}
}

func TestDashboardRecentSecretEventsCardAndSecretSafety(t *testing.T) {
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	stripeKey := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
	ghToken := "ghp_" + "1234567890abcdef1234567890abcdef1234"

	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 30, 14, 30, 0, 0, time.UTC)
	uA, cookieA := f.createSessionCookie(t, 7702, "dash-secret-events-alice")
	uB, _ := f.createSessionCookie(t, 7703, "dash-secret-events-bob")

	// 1. Empty state renders the Recent Secret Events card without a table.
	rrEmpty := doReq(f.srv, http.MethodGet, "/dashboard", "", cookieA)
	if rrEmpty.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (empty) = %d, want 200", rrEmpty.Code)
	}
	_, secEmpty := extractSection(t, rrEmpty.Body.String(), "secrets")
	if !strings.Contains(secEmpty, `id="secret-events-card"`) || !strings.Contains(secEmpty, "Recent Secret Events") {
		t.Fatalf("empty secrets section missing Recent Secret Events card:\n%s", secEmpty)
	}
	if strings.Contains(secEmpty, `id="secret-events-table"`) {
		t.Errorf("empty secrets section should not render secret-events-table:\n%s", secEmpty)
	}

	// 2. Populated state: older secret_warn + 26 allow receipts + newer secret_block & secret_redact,
	// plus another tenant's secret event.
	ctx := context.Background()
	plainA, keyA, err := f.store.CreateAPIKey(ctx, uA.ID, "alice-prod")
	if err != nil {
		t.Fatalf("CreateAPIKey A: %v", err)
	}
	_, keyB, err := f.store.CreateAPIKey(ctx, uB.ID, "bob-prod")
	if err != nil {
		t.Fatalf("CreateAPIKey B: %v", err)
	}

	awsFP := cloud.SecretFingerprint(awsKey)
	stripeFP := cloud.SecretFingerprint(stripeKey)
	ghFP := cloud.SecretFingerprint(ghToken)

	rWarn, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: uA.ID, KeyID: keyA.ID, Server: "srv-a", Tool: "older_warn_tool",
		Decision:  cloud.DecisionSecretWarn,
		Rule:      "secret:github_token@arguments.token#" + ghFP,
		Timestamp: f.now,
	})
	if err != nil {
		t.Fatalf("AppendReceipt warn: %v", err)
	}
	// Insert 26 non-secret allow receipts after rWarn so rWarn falls outside the top-25 general receipts.
	for i := 0; i < 26; i++ {
		if _, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
			UserID: uA.ID, KeyID: keyA.ID, Server: "srv-a", Tool: "benign_allow_tool",
			Decision:  cloud.DecisionAllow,
			Rule:      "default:allow",
			Timestamp: f.now.Add(time.Duration(i+1) * time.Second),
		}); err != nil {
			t.Fatalf("AppendReceipt allow %d: %v", i, err)
		}
	}
	rBlock, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: uA.ID, KeyID: keyA.ID, Server: "srv-a", Tool: "deploy_prod",
		Decision:  cloud.DecisionSecretBlock,
		Rule:      "secret:aws_access_key@arguments.text#" + awsFP,
		Timestamp: f.now.Add(30 * time.Second),
	})
	if err != nil {
		t.Fatalf("AppendReceipt block: %v", err)
	}
	rRedact, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: uA.ID, KeyID: keyA.ID, Server: "srv-a", Tool: "fetch_billing",
		Decision:  cloud.DecisionSecretRedact,
		Rule:      "secret:stripe_key@response.content[0].text#" + stripeFP,
		Timestamp: f.now.Add(31 * time.Second),
	})
	if err != nil {
		t.Fatalf("AppendReceipt redact: %v", err)
	}
	if _, err := f.store.AppendReceipt(ctx, &cloud.Receipt{
		UserID: uB.ID, KeyID: keyB.ID, Server: "srv-b", Tool: "bob_secret_tool",
		Decision:  cloud.DecisionSecretBlock,
		Rule:      "secret:jwt@arguments.hdr#deadbeef",
		Timestamp: f.now.Add(32 * time.Second),
	}); err != nil {
		t.Fatalf("AppendReceipt bob: %v", err)
	}

	rrPop := doReq(f.srv, http.MethodGet, "/dashboard", "", cookieA)
	if rrPop.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (populated) = %d, want 200", rrPop.Code)
	}
	html := rrPop.Body.String()
	if strings.Contains(html, "ZgotmplZ") {
		t.Fatal("dashboard HTML contains ZgotmplZ escaping sentinel")
	}
	for _, secret := range []string{awsKey, stripeKey, ghToken, plainA, keyA.KeyHash, "bob_secret_tool"} {
		if strings.Contains(html, secret) {
			t.Fatalf("dashboard HTML leaked forbidden value %q", secret)
		}
	}

	_, secHTML := extractSection(t, html, "secrets")
	evStart := strings.Index(secHTML, `id="secret-events-table"`)
	if evStart == -1 {
		t.Fatalf("secrets section missing secret-events-table:\n%s", secHTML)
	}
	evEnd := strings.Index(secHTML[evStart:], "</table>")
	if evEnd == -1 {
		t.Fatalf("unterminated secret-events-table")
	}
	evTable := secHTML[evStart : evStart+evEnd]
	if strings.Contains(evTable, "benign_allow_tool") {
		t.Errorf("secret-events-table should not contain non-secret allow receipt:\n%s", evTable)
	}
	for _, want := range []string{
		"older_warn_tool",
		"deploy_prod",
		"fetch_billing",
		`class="health-badge health-degraded">secret_warn`,
		`class="health-badge health-down">secret_block`,
		`class="status-badge status-redact">secret_redact`,
		"github_token",
		"aws_access_key",
		"stripe_key",
		"arguments.token",
		"arguments.text",
		"response.content[0].text",
		ghFP,
		awsFP,
		stripeFP,
		rWarn.Hash[:12],
		rBlock.Hash[:12],
		rRedact.Hash[:12],
	} {
		if !strings.Contains(evTable, want) {
			t.Errorf("secret-events-table missing %q:\n%s", want, evTable)
		}
	}

	// Unified receipts table must also render styled badges for secret_block and secret_redact.
	_, recHTML := extractSection(t, html, "receipts")
	for _, want := range []string{
		`class="health-badge health-down">secret_block`,
		`class="status-badge status-redact">secret_redact`,
	} {
		if !strings.Contains(recHTML, want) {
			t.Errorf("receipts section missing secret badge %q:\n%s", want, recHTML)
		}
	}
}
