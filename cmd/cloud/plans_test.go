package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

func TestAPIPlanCapsAndUsageQuota(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()

	freeUser, freeCookie := f.createSessionCookie(t, 9101, "free-api")
	proUser, proCookie := f.createSessionCookie(t, 9102, "pro-api")
	if err := f.store.UpdateUserPlan(ctx, proUser.ID, cloud.PlanPro); err != nil {
		t.Fatalf("UpdateUserPlan(pro): %v", err)
	}

	// Free user: 5 servers OK, 6th rejected with 409.
	for i := 1; i <= 5; i++ {
		rr := doReq(f.srv, http.MethodPost, "/api/v1/servers",
			fmt.Sprintf(`{"name":"fs-%d","url":"https://public.example.com/s%d"}`, i, i), freeCookie)
		if rr.Code != http.StatusCreated {
			t.Fatalf("free server %d status = %d body=%s", i, rr.Code, rr.Body.String())
		}
	}
	rr := doReq(f.srv, http.MethodPost, "/api/v1/servers",
		`{"name":"fs-6","url":"https://public.example.com/s6"}`, freeCookie)
	if rr.Code != http.StatusConflict {
		t.Fatalf("free 6th server status = %d, want 409", rr.Code)
	}

	// Pro user: 6th server succeeds (cap is 20).
	for i := 1; i <= 6; i++ {
		rr := doReq(f.srv, http.MethodPost, "/api/v1/servers",
			fmt.Sprintf(`{"name":"ps-%d","url":"https://public.example.com/p%d"}`, i, i), proCookie)
		if rr.Code != http.StatusCreated {
			t.Fatalf("pro server %d status = %d body=%s", i, rr.Code, rr.Body.String())
		}
	}

	// Free user: 3 keys OK, 4th rejected with 409.
	for i := 1; i <= 3; i++ {
		rr := doReq(f.srv, http.MethodPost, "/api/v1/keys",
			fmt.Sprintf(`{"name":"fk-%d"}`, i), freeCookie)
		if rr.Code != http.StatusCreated {
			t.Fatalf("free key %d status = %d body=%s", i, rr.Code, rr.Body.String())
		}
	}
	rr = doReq(f.srv, http.MethodPost, "/api/v1/keys", `{"name":"fk-4"}`, freeCookie)
	if rr.Code != http.StatusConflict {
		t.Fatalf("free 4th key status = %d, want 409", rr.Code)
	}

	// Pro user: 4th key succeeds (cap is 10).
	for i := 1; i <= 4; i++ {
		rr := doReq(f.srv, http.MethodPost, "/api/v1/keys",
			fmt.Sprintf(`{"name":"pk-%d"}`, i), proCookie)
		if rr.Code != http.StatusCreated {
			t.Fatalf("pro key %d status = %d body=%s", i, rr.Code, rr.Body.String())
		}
	}

	// Record 10,000 calls for both users.
	freeServers, _ := f.store.ServersForUser(ctx, freeUser.ID)
	proServers, _ := f.store.ServersForUser(ctx, proUser.ID)
	if err := f.store.RecordUsage(ctx, freeUser.ID, freeServers[0].ID, f.now, 10_000, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage(free): %v", err)
	}
	if err := f.store.RecordUsage(ctx, proUser.ID, proServers[0].ID, f.now, 10_000, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage(pro): %v", err)
	}

	// GET /api/v1/usage reports plan quota: 250,000 (ok, 4.0%) for Pro, 10,000 (exhausted) for Free.
	rr = doReq(f.srv, http.MethodGet, "/api/v1/usage", "", proCookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("pro /api/v1/usage status = %d", rr.Code)
	}
	var proUsage usageResponseDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &proUsage); err != nil {
		t.Fatalf("unmarshal pro usage: %v", err)
	}
	if proUsage.Month.Quota != 250_000 || proUsage.Month.Status != "ok" || proUsage.Month.Remaining != 240_000 {
		t.Fatalf("pro usage month = %+v, want quota=250000 status=ok remaining=240000", proUsage.Month)
	}

	// Evaluator tick: Free user fires quota_100; Pro user at 10,000 calls fires NO quota alert.
	if err := f.srv.tick(ctx); err != nil {
		t.Fatalf("evaluator tick: %v", err)
	}
	proAlerts, err := f.store.AlertsForUser(ctx, proUser.ID, time.Time{}, "all")
	if err != nil {
		t.Fatalf("AlertsForUser(pro): %v", err)
	}
	for _, a := range proAlerts {
		if a.Rule == string(alerts.RuleQuota80) || a.Rule == string(alerts.RuleQuota100) {
			t.Fatalf("pro user at 10k calls unexpectedly got quota alert: %+v", a)
		}
	}
	freeAlerts, err := f.store.AlertsForUser(ctx, freeUser.ID, time.Time{}, "all")
	if err != nil {
		t.Fatalf("AlertsForUser(free): %v", err)
	}
	hasFreeQuota100 := false
	for _, a := range freeAlerts {
		if a.Rule == string(alerts.RuleQuota100) && a.State == string(alerts.StateFiring) {
			hasFreeQuota100 = true
		}
	}
	if !hasFreeQuota100 {
		t.Fatalf("free user at 10k calls missing firing quota_100 alert: %+v", freeAlerts)
	}

	// Operator summary counts only the Free user in users_quota_100_plus (not Pro at 4%).
	f.srv.operatorKey = "op-secret"
	req, _ := http.NewRequest(http.MethodGet, "/api/v1/operator/summary", nil)
	req.Header.Set("X-API-Key", "op-secret")
	opRR := httptest.NewRecorder()
	f.srv.ServeHTTP(opRR, req)
	if opRR.Code != http.StatusOK {
		t.Fatalf("operator summary status = %d body=%s", opRR.Code, opRR.Body.String())
	}
	var opSummary operatorSummaryDTO
	if err := json.Unmarshal(opRR.Body.Bytes(), &opSummary); err != nil {
		t.Fatalf("unmarshal operator summary: %v", err)
	}
	if opSummary.UsersQuota100Plus != 1 || opSummary.UsersQuota80Plus != 1 {
		t.Fatalf("operator summary quota counts = 80+:%d 100+:%d, want 1/1", opSummary.UsersQuota80Plus, opSummary.UsersQuota100Plus)
	}
}

func TestDashboardPlansAndBillingUI(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)

	// 1. Billing unset: pricing table rendered, "Billing not yet enabled", no checkout buttons.
	fNoBilling := newTestFixture(t, true)
	fNoBilling.now = now
	_, freeCookie := fNoBilling.createSessionCookie(t, 9201, "dash-free-nobill")

	rr := doReq(fNoBilling.srv, http.MethodGet, "/dashboard", "", freeCookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (no billing) status = %d", rr.Code)
	}
	html := rr.Body.String()
	for _, want := range []string{
		"Free plan",
		"10,000",
		"250,000",
		"2,000,000",
		"$19/mo",
		"$190/yr",
		"$49/mo",
		"10 rps/key",
		"50 rps/key",
		"200 rps/key",
		"Current month",
		"90 days",
		"1 year",
		"Billing not yet enabled",
		"Contact / waitlist",
		"Registered Servers (0 / 5)",
		"API Keys (<span id=\"api-keys-count\">0</span> / 3)",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard (no billing) missing %q", want)
		}
	}
	if strings.Contains(html, "startCheckout(") {
		t.Error("dashboard with billing unset must not render startCheckout buttons")
	}
	if strings.Contains(html, "ZgotmplZ") {
		t.Error("dashboard contains html/template escaping sentinel ZgotmplZ")
	}

	// 2. Billing configured: Free user sees Pro monthly/yearly buttons; Team has no checkout.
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
	uFree, _ := store.CreateUser(ctx, 9202, "dash-free-bill", "")
	sessFree, _ := store.CreateSession(ctx, uFree.ID, now.Add(time.Hour))
	cookieFree := &http.Cookie{Name: sessionCookieName, Value: sessFree.ID}

	rr = doReq(srv, http.MethodGet, "/dashboard", "", cookieFree)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (billing on, free) status = %d", rr.Code)
	}
	html = rr.Body.String()
	for _, want := range []string{
		"Free plan",
		"startCheckout('monthly')",
		"startCheckout('yearly')",
		"Upgrade to Pro",
		"Contact / waitlist",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard (billing on, free) missing %q", want)
		}
	}
	if strings.Contains(html, "Billing not yet enabled") {
		t.Error("dashboard with billing enabled should not say Billing not yet enabled")
	}
	if strings.Contains(html, "startCheckout('team')") {
		t.Error("Team plan must never have a checkout button")
	}

	// 3. Pro user sees Pro plan badge, 250,000 quota, 20 servers / 10 keys caps, and Manage subscription button.
	uPro, _ := store.CreateUser(ctx, 9203, "dash-pro-bill", "")
	if err := store.SetUserStripeSubscription(ctx, uPro.ID, "cus_pro_01", "sub_pro_01", cloud.PlanPro); err != nil {
		t.Fatalf("SetUserStripeSubscription: %v", err)
	}
	sessPro, _ := store.CreateSession(ctx, uPro.ID, now.Add(time.Hour))
	cookiePro := &http.Cookie{Name: sessionCookieName, Value: sessPro.ID}

	rr = doReq(srv, http.MethodGet, "/dashboard?billing=success", "", cookiePro)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (pro) status = %d", rr.Code)
	}
	html = rr.Body.String()
	for _, want := range []string{
		"Pro plan",
		"0 / 250,000",
		"Registered Servers (0 / 20)",
		"API Keys (<span id=\"api-keys-count\">0</span> / 10)",
		"openBillingPortal()",
		"Manage subscription",
		"Checkout completed",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard (pro) missing %q", want)
		}
	}
	if strings.Contains(html, "startCheckout('monthly')") || strings.Contains(html, "startCheckout('yearly')") {
		t.Error("Pro user should not see Upgrade to Pro checkout buttons")
	}
}
