package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

func signStripePayload(t *testing.T, payload []byte, secret string, ts time.Time) string {
	t.Helper()
	tStr := fmt.Sprintf("%d", ts.Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tStr))
	mac.Write([]byte("."))
	mac.Write(payload)
	sig := hex.EncodeToString(mac.Sum(nil))
	return fmt.Sprintf("t=%s,v1=%s", tStr, sig)
}

func TestBillingDisabledWhenEnvUnset(t *testing.T) {
	f := newTestFixture(t, true)
	_, cookie := f.createSessionCookie(t, 7001, "nobilling")

	// Checkout returns 503 cleanly (not 500) when Stripe env is unset.
	rr := doReq(f.srv, http.MethodPost, "/api/v1/billing/checkout", `{"interval":"monthly"}`, cookie)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("checkout with unset env status = %d body=%s, want 503", rr.Code, rr.Body.String())
	}

	// Portal returns 503 cleanly when unset.
	rr = doReq(f.srv, http.MethodPost, "/api/v1/billing/portal", `{}`, cookie)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("portal with unset env status = %d body=%s, want 503", rr.Code, rr.Body.String())
	}

	// Webhook returns 503 cleanly when STRIPE_WEBHOOK_SECRET is unset.
	rr = doReq(f.srv, http.MethodPost, "/api/v1/billing/webhook", `{"type":"checkout.session.completed"}`)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("webhook with unset env status = %d body=%s, want 503", rr.Code, rr.Body.String())
	}

	// Unauthenticated checkout still returns 401.
	rr = doReq(f.srv, http.MethodPost, "/api/v1/billing/checkout", `{"interval":"monthly"}`)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated checkout status = %d, want 401", rr.Code)
	}

	// Checkout must stay disabled (503) if secret key and price are set but STRIPE_WEBHOOK_SECRET is unset.
	partialStore := cloud.NewMemStore(testEncKey)
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	partialSrv := NewServer(partialStore, Options{
		SSRFLookup:            fakeLookup,
		Now:                   func() time.Time { return now },
		PruneInterval:         -1,
		AlertInterval:         -1,
		StripeSecretKey:       "sk_test_fake",
		StripePriceProMonthly: "price_monthly_fake",
		StripeAPIBaseURL:      "http://127.0.0.1:1",
	})
	pu, _ := partialStore.CreateUser(context.Background(), 7002, "partial-cfg", "")
	psess, _ := partialStore.CreateSession(context.Background(), pu.ID, now.Add(time.Hour))
	pcookie := &http.Cookie{Name: sessionCookieName, Value: psess.ID}
	rr = doReq(partialSrv, http.MethodPost, "/api/v1/billing/checkout", `{"interval":"monthly"}`, pcookie)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("checkout without STRIPE_WEBHOOK_SECRET status = %d, want 503", rr.Code)
	}
}

func TestBillingCheckoutAndPortalViaFakeStripe(t *testing.T) {
	var (
		mu             sync.Mutex
		customerCalls  int
		checkoutForms  []map[string]string
		portalForms    []map[string]string
		seenAuthHeader string
	)
	fakeStripe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		mu.Lock()
		seenAuthHeader = r.Header.Get("Authorization")
		formCopy := make(map[string]string, len(r.Form))
		for k := range r.Form {
			formCopy[k] = r.FormValue(k)
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/customers":
			mu.Lock()
			customerCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cus_fake_001"})
		case "/v1/checkout/sessions":
			mu.Lock()
			checkoutForms = append(checkoutForms, formCopy)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":  "cs_test_001",
				"url": "https://checkout.stripe.test/pay/cs_test_001",
			})
		case "/v1/billing_portal/sessions":
			mu.Lock()
			portalForms = append(portalForms, formCopy)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":  "bps_test_001",
				"url": "https://billing.stripe.test/session/bps_test_001",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer fakeStripe.Close()

	store := cloud.NewMemStore(testEncKey)
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	srv := NewServer(store, Options{
		PublicBaseURL:         "https://mcpgate-cloud.fly.dev",
		SSRFLookup:            fakeLookup,
		Now:                   func() time.Time { return now },
		PruneInterval:         -1,
		AlertInterval:         -1,
		StripeSecretKey:       "sk_test_fake_secret_value",
		StripeWebhookSecret:   "whsec_fake_secret_value",
		StripePriceProMonthly: "price_pro_monthly_test",
		StripePriceProYearly:  "price_pro_yearly_test",
		StripeAPIBaseURL:      fakeStripe.URL,
	})

	ctx := context.Background()
	u, err := store.CreateUser(ctx, 7101, "buyer", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess, err := store.CreateSession(ctx, u.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: sess.ID}

	// Portal before customer exists returns 400.
	rr := doReq(srv, http.MethodPost, "/api/v1/billing/portal", `{}`, cookie)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("portal without customer status = %d, want 400", rr.Code)
	}

	// Invalid interval rejected with 400.
	rr = doReq(srv, http.MethodPost, "/api/v1/billing/checkout", `{"interval":"weekly"}`, cookie)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("checkout invalid interval status = %d, want 400", rr.Code)
	}

	// Monthly checkout creates customer + session and stores stripe_customer_id.
	rr = doReq(srv, http.MethodPost, "/api/v1/billing/checkout", `{"interval":"monthly"}`, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("monthly checkout status = %d body=%s", rr.Code, rr.Body.String())
	}
	var out struct {
		URL       string `json:"url"`
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode checkout resp: %v", err)
	}
	if out.URL != "https://checkout.stripe.test/pay/cs_test_001" || out.SessionID != "cs_test_001" {
		t.Fatalf("checkout resp = %+v", out)
	}

	// User now has stripe_customer_id saved, still on free until webhook arrives.
	saved, err := store.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("UserByID: %v", err)
	}
	if saved.StripeCustomerID != "cus_fake_001" || saved.Plan != cloud.PlanFree {
		t.Fatalf("user after checkout = %+v, want cus_fake_001 + free", saved)
	}

	// Second checkout (yearly) reuses existing customer (no second /v1/customers call).
	rr = doReq(srv, http.MethodPost, "/api/v1/billing/checkout", `{"interval":"yearly"}`, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("yearly checkout status = %d body=%s", rr.Code, rr.Body.String())
	}

	mu.Lock()
	if seenAuthHeader != "Bearer sk_test_fake_secret_value" {
		t.Fatalf("Stripe auth header = %q", seenAuthHeader)
	}
	if customerCalls != 1 {
		t.Fatalf("customer creation calls = %d, want 1 (reused on 2nd checkout)", customerCalls)
	}
	if len(checkoutForms) != 2 {
		t.Fatalf("checkout session calls = %d, want 2", len(checkoutForms))
	}
	mForm, yForm := checkoutForms[0], checkoutForms[1]
	mu.Unlock()

	if mForm["mode"] != "subscription" ||
		mForm["customer"] != "cus_fake_001" ||
		mForm["client_reference_id"] != u.ID ||
		mForm["line_items[0][price]"] != "price_pro_monthly_test" ||
		mForm["line_items[0][quantity]"] != "1" ||
		mForm["success_url"] != "https://mcpgate-cloud.fly.dev/dashboard?billing=success" ||
		mForm["cancel_url"] != "https://mcpgate-cloud.fly.dev/dashboard?billing=canceled" {
		t.Fatalf("monthly checkout form mismatch: %+v", mForm)
	}
	if yForm["line_items[0][price]"] != "price_pro_yearly_test" {
		t.Fatalf("yearly checkout price = %q, want price_pro_yearly_test", yForm["line_items[0][price]"])
	}

	// Customer portal creates billing portal session returning to /dashboard.
	rr = doReq(srv, http.MethodPost, "/api/v1/billing/portal", `{}`, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("portal status = %d body=%s", rr.Code, rr.Body.String())
	}
	var portalOut struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &portalOut); err != nil {
		t.Fatalf("decode portal resp: %v", err)
	}
	if portalOut.URL != "https://billing.stripe.test/session/bps_test_001" {
		t.Fatalf("portal url = %q", portalOut.URL)
	}
	mu.Lock()
	if len(portalForms) != 1 || portalForms[0]["customer"] != "cus_fake_001" || portalForms[0]["return_url"] != "https://mcpgate-cloud.fly.dev/dashboard" {
		t.Fatalf("portal form = %+v", portalForms)
	}
	mu.Unlock()
}

func TestBillingWebhookSignatureAndPlanLifecycle(t *testing.T) {
	const whSecret = "whsec_test_signing_secret_xyz"
	store := cloud.NewMemStore(testEncKey)
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	srv := NewServer(store, Options{
		SSRFLookup:          fakeLookup,
		Now:                 func() time.Time { return now },
		PruneInterval:       -1,
		AlertInterval:       -1,
		StripeWebhookSecret: whSecret,
	})

	ctx := context.Background()
	u, err := store.CreateUser(ctx, 7201, "subscriber", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	sendWebhook := func(payload string, sigHeader string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/billing/webhook", bytes.NewBufferString(payload))
		req.Header.Set("Content-Type", "application/json")
		if sigHeader != "" {
			req.Header.Set("Stripe-Signature", sigHeader)
		}
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		return rr
	}

	completedPayload := fmt.Sprintf(`{
		"id": "evt_completed_1",
		"type": "checkout.session.completed",
		"data": {
			"object": {
				"id": "cs_test_1",
				"mode": "subscription",
				"payment_status": "paid",
				"customer": "cus_sub_001",
				"subscription": "sub_001",
				"client_reference_id": %q,
				"metadata": {"user_id": %q}
			}
		}
	}`, u.ID, u.ID)

	// 1. Missing signature -> 400.
	if rr := sendWebhook(completedPayload, ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("missing signature status = %d, want 400", rr.Code)
	}
	// 2. Wrong signature -> 400.
	if rr := sendWebhook(completedPayload, signStripePayload(t, []byte(completedPayload), "whsec_wrong", now)); rr.Code != http.StatusBadRequest {
		t.Fatalf("wrong signature status = %d, want 400", rr.Code)
	}
	// 3. Expired timestamp (> 5m old) -> 400.
	if rr := sendWebhook(completedPayload, signStripePayload(t, []byte(completedPayload), whSecret, now.Add(-10*time.Minute))); rr.Code != http.StatusBadRequest {
		t.Fatalf("expired signature status = %d, want 400", rr.Code)
	}
	// Plan must still be free after rejected webhooks.
	got, _ := store.UserByID(ctx, u.ID)
	if got.Plan != cloud.PlanFree {
		t.Fatalf("plan changed after rejected webhook: %q", got.Plan)
	}

	// 4. Valid checkout.session.completed -> plan becomes pro + customer & sub saved.
	validSig := signStripePayload(t, []byte(completedPayload), whSecret, now)
	if rr := sendWebhook(completedPayload, validSig); rr.Code != http.StatusOK {
		t.Fatalf("valid checkout.session.completed status = %d body=%s", rr.Code, rr.Body.String())
	}
	got, _ = store.UserByID(ctx, u.ID)
	if got.Plan != cloud.PlanPro || got.StripeCustomerID != "cus_sub_001" || got.StripeSubscriptionID != "sub_001" {
		t.Fatalf("after checkout.session.completed: %+v", got)
	}

	// 5. Idempotency: replaying the exact same event produces identical state.
	if rr := sendWebhook(completedPayload, validSig); rr.Code != http.StatusOK {
		t.Fatalf("duplicate checkout.session.completed status = %d", rr.Code)
	}
	got, _ = store.UserByID(ctx, u.ID)
	if got.Plan != cloud.PlanPro || got.StripeCustomerID != "cus_sub_001" || got.StripeSubscriptionID != "sub_001" {
		t.Fatalf("after duplicate checkout.session.completed: %+v", got)
	}

	// 6. customer.subscription.updated with past_due -> drops back to free.
	pastDuePayload := `{
		"id": "evt_upd_past_due",
		"type": "customer.subscription.updated",
		"data": {
			"object": {
				"id": "sub_001",
				"customer": "cus_sub_001",
				"status": "past_due"
			}
		}
	}`
	if rr := sendWebhook(pastDuePayload, signStripePayload(t, []byte(pastDuePayload), whSecret, now)); rr.Code != http.StatusOK {
		t.Fatalf("past_due webhook status = %d", rr.Code)
	}
	got, _ = store.UserByID(ctx, u.ID)
	if got.Plan != cloud.PlanFree {
		t.Fatalf("plan after past_due = %q, want free", got.Plan)
	}

	// 7. customer.subscription.updated with active/trialing -> restores pro.
	activePayload := `{
		"id": "evt_upd_active",
		"type": "customer.subscription.updated",
		"data": {
			"object": {
				"id": "sub_001",
				"customer": "cus_sub_001",
				"status": "active"
			}
		}
	}`
	if rr := sendWebhook(activePayload, signStripePayload(t, []byte(activePayload), whSecret, now)); rr.Code != http.StatusOK {
		t.Fatalf("active webhook status = %d", rr.Code)
	}
	got, _ = store.UserByID(ctx, u.ID)
	if got.Plan != cloud.PlanPro {
		t.Fatalf("plan after active = %q, want pro", got.Plan)
	}

	// 8. Stale deletion of an unrelated old subscription ID must NOT downgrade active sub_001.
	staleDelete := `{
		"id": "evt_del_old",
		"type": "customer.subscription.deleted",
		"data": {
			"object": {
				"id": "sub_old_999",
				"customer": "cus_sub_001",
				"status": "canceled"
			}
		}
	}`
	if rr := sendWebhook(staleDelete, signStripePayload(t, []byte(staleDelete), whSecret, now)); rr.Code != http.StatusOK {
		t.Fatalf("stale delete webhook status = %d", rr.Code)
	}
	got, _ = store.UserByID(ctx, u.ID)
	if got.Plan != cloud.PlanPro {
		t.Fatalf("stale delete downgraded active sub: plan=%q", got.Plan)
	}

	// 9. customer.subscription.deleted for sub_001 -> back to free, idempotent on replay.
	deletePayload := `{
		"id": "evt_del_1",
		"type": "customer.subscription.deleted",
		"data": {
			"object": {
				"id": "sub_001",
				"customer": "cus_sub_001",
				"status": "canceled"
			}
		}
	}`
	delSig := signStripePayload(t, []byte(deletePayload), whSecret, now)
	for i := 0; i < 2; i++ {
		if rr := sendWebhook(deletePayload, delSig); rr.Code != http.StatusOK {
			t.Fatalf("delete webhook attempt %d status = %d", i, rr.Code)
		}
		got, _ = store.UserByID(ctx, u.ID)
		if got.Plan != cloud.PlanFree || got.StripeSubscriptionID != "" || got.StripeCustomerID != "cus_sub_001" {
			t.Fatalf("after delete attempt %d: %+v", i, got)
		}
	}

	// 10. Unhandled event type returns 200 without error.
	otherPayload := `{"id":"evt_other","type":"invoice.paid","data":{"object":{}}}`
	if rr := sendWebhook(otherPayload, signStripePayload(t, []byte(otherPayload), whSecret, now)); rr.Code != http.StatusOK {
		t.Fatalf("unhandled event status = %d, want 200", rr.Code)
	}
}
