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

func doRawReq(h http.Handler, method, target, contentType, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	var req *http.Request
	if rdr != nil {
		req = httptest.NewRequest(method, target, rdr)
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.RemoteAddr = "198.51.100.10:54321"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestAlertsAPIListFieldsFilterLimitAndWindow(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 9101, "alerts-user")
	ctx := context.Background()

	// Unauthenticated requests -> 401.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/alerts", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/v1/alerts = %d, want 401", rr.Code)
	}
	if rr := doRawReq(f.srv, http.MethodPost, "/api/v1/alerts/al_12345678/ack", "application/json", `{}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /api/v1/alerts/{id}/ack = %d, want 401", rr.Code)
	}

	// Empty state returns {"alerts":[]}.
	emptyRR := doReq(f.srv, http.MethodGet, "/api/v1/alerts", "", cookie)
	if emptyRR.Code != http.StatusOK {
		t.Fatalf("empty GET /api/v1/alerts = %d, body=%q, want 200", emptyRR.Code, emptyRR.Body.String())
	}
	if !strings.Contains(emptyRR.Body.String(), `"alerts":[]`) {
		t.Fatalf("empty GET /api/v1/alerts body = %q, want empty alerts array", emptyRR.Body.String())
	}

	// Invalid state query param -> 400.
	if rr := doReq(f.srv, http.MethodGet, "/api/v1/alerts?state=bogus", "", cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("GET /api/v1/alerts?state=bogus = %d, want 400", rr.Code)
	}

	// Seed resources so subject_label can resolve human-readable names.
	srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: "github",
		URL:  "https://public.example.com/gh",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	plainKey, keyRow, err := f.store.CreateAPIKey(ctx, u.ID, "claude-desktop")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	tOld := f.now.AddDate(0, 0, -31)
	t1 := f.now.Add(-4 * time.Hour)
	t2 := f.now.Add(-2 * time.Hour)
	t3 := f.now.Add(-1 * time.Hour)
	t4 := f.now.Add(-15 * time.Minute)
	tNotified := t2.Add(5 * time.Minute)
	tResolved := t1.Add(30 * time.Minute)

	// 1. Alert older than 30 days -> must be excluded.
	_, err = f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       u.ID,
		Rule:         string(alerts.RuleBackendDown),
		Subject:      srv.ID,
		PeriodKey:    "ep1",
		State:        string(alerts.StateResolved),
		Value:        2,
		Threshold:    2,
		FirstFiredAt: tOld,
		LastSeenAt:   tOld,
		ResolvedAt:   &tOld,
	})
	if err != nil {
		t.Fatalf("seed old alert: %v", err)
	}

	// 2. Resolved alert (oldest within 30d).
	aResolved, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       u.ID,
		Rule:         string(alerts.RuleServer5xxRate),
		Subject:      srv.ID,
		PeriodKey:    "ep1",
		State:        string(alerts.StateResolved),
		Value:        0.35,
		Threshold:    0.25,
		FirstFiredAt: t1,
		LastSeenAt:   tResolved,
		ResolvedAt:   &tResolved,
	})
	if err != nil {
		t.Fatalf("seed resolved alert: %v", err)
	}

	// 3. Firing quota_80 alert (notified=true).
	aQuota, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:          string(alerts.ScopeTenant),
		UserID:         u.ID,
		Rule:           string(alerts.RuleQuota80),
		Subject:        u.ID,
		PeriodKey:      "2026-12",
		State:          string(alerts.StateFiring),
		Value:          8214,
		Threshold:      8000,
		FirstFiredAt:   t2,
		LastSeenAt:     t2.Add(10 * time.Minute),
		LastNotifiedAt: &tNotified,
	})
	if err != nil {
		t.Fatalf("seed quota alert: %v", err)
	}

	// 4. Firing backend_down alert (notified=false).
	aDown, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       u.ID,
		Rule:         string(alerts.RuleBackendDown),
		Subject:      srv.ID,
		PeriodKey:    "ep2",
		State:        string(alerts.StateFiring),
		Value:        2,
		Threshold:    2,
		FirstFiredAt: t3,
		LastSeenAt:   t3.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("seed backend_down alert: %v", err)
	}

	// 5. Firing key_rate_limited alert (newest).
	aKey, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       u.ID,
		Rule:         string(alerts.RuleKeyRateLimited),
		Subject:      keyRow.ID,
		PeriodKey:    "2026-12-15",
		State:        string(alerts.StateFiring),
		Value:        1250,
		Threshold:    1000,
		FirstFiredAt: t4,
		LastSeenAt:   t4,
	})
	if err != nil {
		t.Fatalf("seed key_rate_limited alert: %v", err)
	}

	// Default (all) returns the 4 alerts within 30 days, newest first.
	rrAll := doReq(f.srv, http.MethodGet, "/api/v1/alerts", "", cookie)
	if rrAll.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/alerts = %d, body=%q", rrAll.Code, rrAll.Body.String())
	}
	if strings.Contains(rrAll.Body.String(), plainKey) || strings.Contains(rrAll.Body.String(), keyRow.KeyHash) {
		t.Fatal("GET /api/v1/alerts leaked API key plaintext or hash")
	}

	// Verify exact field set on every item (spec §2.2 E5).
	var rawResp struct {
		Alerts []map[string]any `json:"alerts"`
	}
	if err := json.Unmarshal(rrAll.Body.Bytes(), &rawResp); err != nil {
		t.Fatalf("decode raw alerts: %v", err)
	}
	wantFields := []string{
		"id", "rule", "subject", "subject_label", "state", "value", "threshold",
		"first_fired_at", "last_fired_at", "resolved_at", "acked_at", "notified",
	}
	if len(rawResp.Alerts) != 4 {
		t.Fatalf("len(alerts) = %d, want 4: %s", len(rawResp.Alerts), rrAll.Body.String())
	}
	for i, obj := range rawResp.Alerts {
		if len(obj) != len(wantFields) {
			t.Fatalf("alerts[%d] field count = %d (%v), want %d", i, len(obj), obj, len(wantFields))
		}
		for _, field := range wantFields {
			if _, ok := obj[field]; !ok {
				t.Fatalf("alerts[%d] missing field %q (got %v)", i, field, obj)
			}
		}
	}

	type alertItem struct {
		ID           string     `json:"id"`
		Rule         string     `json:"rule"`
		Subject      string     `json:"subject"`
		SubjectLabel string     `json:"subject_label"`
		State        string     `json:"state"`
		Value        float64    `json:"value"`
		Threshold    float64    `json:"threshold"`
		FirstFiredAt time.Time  `json:"first_fired_at"`
		LastFiredAt  time.Time  `json:"last_fired_at"`
		ResolvedAt   *time.Time `json:"resolved_at"`
		AckedAt      *time.Time `json:"acked_at"`
		Notified     bool       `json:"notified"`
	}
	var parsed struct {
		Alerts []alertItem `json:"alerts"`
	}
	if err := json.Unmarshal(rrAll.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode alerts: %v", err)
	}
	wantOrder := []string{aKey.ID, aDown.ID, aQuota.ID, aResolved.ID}
	for i, wantID := range wantOrder {
		if parsed.Alerts[i].ID != wantID {
			t.Fatalf("alerts[%d].id = %q, want %q (full order: %+v)", i, parsed.Alerts[i].ID, wantID, parsed.Alerts)
		}
	}
	if parsed.Alerts[0].SubjectLabel != "claude-desktop" || parsed.Alerts[0].Notified {
		t.Fatalf("key alert = %+v, want subject_label=claude-desktop notified=false", parsed.Alerts[0])
	}
	if parsed.Alerts[1].SubjectLabel != "github" || parsed.Alerts[1].Notified {
		t.Fatalf("down alert = %+v, want subject_label=github notified=false", parsed.Alerts[1])
	}
	if parsed.Alerts[2].SubjectLabel != "monthly quota" || !parsed.Alerts[2].Notified || !parsed.Alerts[2].LastFiredAt.Equal(t2.Add(10*time.Minute)) {
		t.Fatalf("quota alert = %+v, want subject_label='monthly quota' notified=true last_fired_at=%v", parsed.Alerts[2], t2.Add(10*time.Minute))
	}
	if parsed.Alerts[3].ResolvedAt == nil || !parsed.Alerts[3].ResolvedAt.Equal(tResolved) {
		t.Fatalf("resolved alert = %+v, want resolved_at=%v", parsed.Alerts[3], tResolved)
	}

	// ?state=firing returns only the 3 firing alerts.
	rrFiring := doReq(f.srv, http.MethodGet, "/api/v1/alerts?state=firing", "", cookie)
	if rrFiring.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/alerts?state=firing = %d, body=%q", rrFiring.Code, rrFiring.Body.String())
	}
	var firingResp struct {
		Alerts []alertItem `json:"alerts"`
	}
	if err := json.Unmarshal(rrFiring.Body.Bytes(), &firingResp); err != nil {
		t.Fatalf("decode firing alerts: %v", err)
	}
	if len(firingResp.Alerts) != 3 {
		t.Fatalf("firing count = %d, want 3", len(firingResp.Alerts))
	}
	for _, a := range firingResp.Alerts {
		if a.State != string(alerts.StateFiring) {
			t.Fatalf("?state=firing returned non-firing alert: %+v", a)
		}
	}

	// Max 100 cap: seed 105 alerts for a second user and verify exactly 100 returned newest-first.
	uCap, cookieCap := f.createSessionCookie(t, 9102, "cap-user")
	base := f.now.Add(-200 * time.Minute)
	var newestID string
	for i := 0; i < 105; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		a, err := f.store.UpsertAlert(ctx, &cloud.Alert{
			Scope:        string(alerts.ScopeTenant),
			UserID:       uCap.ID,
			Rule:         string(alerts.RuleBackendDown),
			Subject:      "srv_cap",
			PeriodKey:    fmt.Sprintf("ep%d", i+1),
			State:        string(alerts.StateResolved),
			Value:        2,
			Threshold:    2,
			FirstFiredAt: ts,
			LastSeenAt:   ts,
		})
		if err != nil {
			t.Fatalf("seed cap alert %d: %v", i, err)
		}
		newestID = a.ID
	}
	rrCap := doReq(f.srv, http.MethodGet, "/api/v1/alerts?state=all", "", cookieCap)
	if rrCap.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/alerts (cap) = %d", rrCap.Code)
	}
	var capResp struct {
		Alerts []alertItem `json:"alerts"`
	}
	if err := json.Unmarshal(rrCap.Body.Bytes(), &capResp); err != nil {
		t.Fatalf("decode cap alerts: %v", err)
	}
	if len(capResp.Alerts) != 100 {
		t.Fatalf("len(cap alerts) = %d, want 100", len(capResp.Alerts))
	}
	if capResp.Alerts[0].ID != newestID {
		t.Fatalf("cap alerts[0].id = %q, want newest %q", capResp.Alerts[0].ID, newestID)
	}
}

func TestAlertsAPIOperatorScopeNeverReturnedAndTenantIsolation(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	uA, cookieA := f.createSessionCookie(t, 9201, "alert-iso-a")
	uB, _ := f.createSessionCookie(t, 9202, "alert-iso-b")
	ctx := context.Background()

	srvA, err := f.store.CreateServer(ctx, uA.ID, &cloud.Server{Name: "github", URL: "https://public.example.com/a"})
	if err != nil {
		t.Fatalf("CreateServer A: %v", err)
	}
	srvB, err := f.store.CreateServer(ctx, uB.ID, &cloud.Server{Name: "github", URL: "https://public.example.com/b"})
	if err != nil {
		t.Fatalf("CreateServer B: %v", err)
	}

	// Tenant A alert.
	aA, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       uA.ID,
		Rule:         string(alerts.RuleBackendDown),
		Subject:      srvA.ID,
		PeriodKey:    "ep1",
		State:        string(alerts.StateFiring),
		Value:        2,
		Threshold:    2,
		FirstFiredAt: f.now,
		LastSeenAt:   f.now,
	})
	if err != nil {
		t.Fatalf("seed tenant A alert: %v", err)
	}
	// Tenant B alert (same server name).
	aB, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       uB.ID,
		Rule:         string(alerts.RuleBackendDown),
		Subject:      srvB.ID,
		PeriodKey:    "ep1",
		State:        string(alerts.StateFiring),
		Value:        2,
		Threshold:    2,
		FirstFiredAt: f.now,
		LastSeenAt:   f.now,
	})
	if err != nil {
		t.Fatalf("seed tenant B alert: %v", err)
	}
	// Operator-scope global alert (UserID == "").
	opGlobal, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeOperator),
		UserID:       "",
		Rule:         string(alerts.RuleGatewayUnreachable),
		Subject:      alerts.SubjectGateway,
		PeriodKey:    "ep1",
		State:        string(alerts.StateFiring),
		Value:        3,
		Threshold:    3,
		FirstFiredAt: f.now,
		LastSeenAt:   f.now,
	})
	if err != nil {
		t.Fatalf("seed operator global alert: %v", err)
	}
	// Operator-scope alert carrying UserID == uA.ID (e.g. key_wrong_tenant per §4.6).
	opKeyWrongTenant, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeOperator),
		UserID:       uA.ID,
		Rule:         string(alerts.RuleKeyWrongTenant),
		Subject:      "k_probe_123",
		PeriodKey:    "2026-12-15",
		State:        string(alerts.StateFiring),
		Value:        15,
		Threshold:    10,
		FirstFiredAt: f.now,
		LastSeenAt:   f.now,
	})
	if err != nil {
		t.Fatalf("seed operator key_wrong_tenant alert: %v", err)
	}

	// Acceptance #3: operator-scope rows (global or user-tagged) and tenant B rows are NEVER returned.
	for _, target := range []string{"/api/v1/alerts", "/api/v1/alerts?state=firing", "/api/v1/alerts?state=all"} {
		rr := doReq(f.srv, http.MethodGet, target, "", cookieA)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, body=%q", target, rr.Code, rr.Body.String())
		}
		body := rr.Body.String()
		for _, forbidden := range []string{aB.ID, srvB.ID, opGlobal.ID, opKeyWrongTenant.ID, "gateway_unreachable", "key_wrong_tenant", "k_probe_123"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("GET %s leaked forbidden string %q: %s", target, forbidden, body)
			}
		}
		var resp struct {
			Alerts []struct {
				ID string `json:"id"`
			} `json:"alerts"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode %s: %v", target, err)
		}
		if len(resp.Alerts) != 1 || resp.Alerts[0].ID != aA.ID {
			t.Fatalf("GET %s returned %+v, want only tenant A alert %q", target, resp.Alerts, aA.ID)
		}
	}

	// Tenant A cannot ack operator-scope alerts (404).
	for _, opID := range []string{opGlobal.ID, opKeyWrongTenant.ID} {
		rr := doRawReq(f.srv, http.MethodPost, "/api/v1/alerts/"+opID+"/ack", "application/json", `{}`, cookieA)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("ack operator alert %q = %d, want 404", opID, rr.Code)
		}
	}

	// Dashboard HTML also never includes operator-scope rows or tenant B's alert.
	dashRR := doReq(f.srv, http.MethodGet, "/dashboard", "", cookieA)
	if dashRR.Code != http.StatusOK {
		t.Fatalf("GET /dashboard = %d", dashRR.Code)
	}
	dashHTML := dashRR.Body.String()
	for _, forbidden := range []string{aB.ID, srvB.ID, opGlobal.ID, opKeyWrongTenant.ID, "gateway_unreachable", "key_wrong_tenant", "k_probe_123"} {
		if strings.Contains(dashHTML, forbidden) {
			t.Fatalf("GET /dashboard leaked forbidden string %q", forbidden)
		}
	}
}

func TestAlertsAckAuthzDoubleAckAndCSRFContentType(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	uA, cookieA := f.createSessionCookie(t, 9301, "ack-user-a")
	uB, cookieB := f.createSessionCookie(t, 9302, "ack-user-b")
	ctx := context.Background()

	alertA, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       uA.ID,
		Rule:         string(alerts.RuleQuota80),
		Subject:      uA.ID,
		PeriodKey:    "2026-12",
		State:        string(alerts.StateFiring),
		Value:        8500,
		Threshold:    8000,
		FirstFiredAt: f.now.Add(-time.Hour),
		LastSeenAt:   f.now,
	})
	if err != nil {
		t.Fatalf("seed alertA: %v", err)
	}
	alertB, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       uB.ID,
		Rule:         string(alerts.RuleQuota80),
		Subject:      uB.ID,
		PeriodKey:    "2026-12",
		State:        string(alerts.StateFiring),
		Value:        8600,
		Threshold:    8000,
		FirstFiredAt: f.now.Add(-time.Hour),
		LastSeenAt:   f.now,
	})
	if err != nil {
		t.Fatalf("seed alertB: %v", err)
	}

	// Acceptance #2: Missing or wrong Content-Type -> 415 Unsupported Media Type.
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=abc"} {
		rr := doRawReq(f.srv, http.MethodPost, "/api/v1/alerts/"+alertA.ID+"/ack", ct, `{}`, cookieA)
		if rr.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("POST ack with Content-Type=%q status = %d, want 415 (body=%q)", ct, rr.Code, rr.Body.String())
		}
	}

	// Acceptance #2: Ack of another user's alert -> 404.
	if rr := doRawReq(f.srv, http.MethodPost, "/api/v1/alerts/"+alertB.ID+"/ack", "application/json", `{}`, cookieA); rr.Code != http.StatusNotFound {
		t.Fatalf("userA ack of userB alert status = %d, want 404 (body=%q)", rr.Code, rr.Body.String())
	}
	// Verify alertB is still unacked.
	storedB, err := f.store.AlertByID(ctx, alertB.ID)
	if err != nil || storedB.AckedAt != nil {
		t.Fatalf("alertB modified by userA: %+v, err=%v", storedB, err)
	}

	// Unknown alert ID -> 404.
	if rr := doRawReq(f.srv, http.MethodPost, "/api/v1/alerts/al_doesnotexist/ack", "application/json", `{}`, cookieA); rr.Code != http.StatusNotFound {
		t.Fatalf("ack of missing alert status = %d, want 404", rr.Code)
	}

	// Valid ack with Content-Type: application/json -> 200.
	ackRR := doRawReq(f.srv, http.MethodPost, "/api/v1/alerts/"+alertA.ID+"/ack", "application/json", `{}`, cookieA)
	if ackRR.Code != http.StatusOK {
		t.Fatalf("POST ack status = %d, body=%q, want 200", ackRR.Code, ackRR.Body.String())
	}
	storedA, err := f.store.AlertByID(ctx, alertA.ID)
	if err != nil || storedA.AckedAt == nil || !storedA.AckedAt.Equal(f.now) {
		t.Fatalf("alertA after ack = %+v, err=%v, want acked_at=%v", storedA, err, f.now)
	}

	// Acceptance #2: Double ack -> 409 Conflict.
	dupRR := doRawReq(f.srv, http.MethodPost, "/api/v1/alerts/"+alertA.ID+"/ack", "application/json", `{}`, cookieA)
	if dupRR.Code != http.StatusConflict {
		t.Fatalf("double ack status = %d, want 409 (body=%q)", dupRR.Code, dupRR.Body.String())
	}

	// Charset parameter on application/json is accepted.
	ackBRR := doRawReq(f.srv, http.MethodPost, "/api/v1/alerts/"+alertB.ID+"/ack", "application/json; charset=utf-8", "", cookieB)
	if ackBRR.Code != http.StatusOK {
		t.Fatalf("ack with charset=utf-8 status = %d, body=%q, want 200", ackBRR.Code, ackBRR.Body.String())
	}

	// Ack does not suppress a future period's firing alert.
	f.now = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	sessNext, err := f.store.CreateSession(ctx, uA.ID, f.now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("CreateSession next period: %v", err)
	}
	cookieANext := &http.Cookie{Name: sessionCookieName, Value: sessNext.ID}
	nextPeriodAlert, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       uA.ID,
		Rule:         string(alerts.RuleQuota80),
		Subject:      uA.ID,
		PeriodKey:    "2027-01",
		State:        string(alerts.StateFiring),
		Value:        8100,
		Threshold:    8000,
		FirstFiredAt: f.now,
		LastSeenAt:   f.now,
	})
	if err != nil {
		t.Fatalf("seed next period alert: %v", err)
	}
	rrNext := doReq(f.srv, http.MethodGet, "/api/v1/alerts?state=firing", "", cookieANext)
	if rrNext.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/alerts next period = %d", rrNext.Code)
	}
	var nextResp struct {
		Alerts []struct {
			ID      string     `json:"id"`
			AckedAt *time.Time `json:"acked_at"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(rrNext.Body.Bytes(), &nextResp); err != nil {
		t.Fatalf("decode next period alerts: %v", err)
	}
	foundUnacked := false
	for _, a := range nextResp.Alerts {
		if a.ID == nextPeriodAlert.ID && a.AckedAt == nil {
			foundUnacked = true
		}
	}
	if !foundUnacked {
		t.Fatalf("new period alert %q not returned as unacked firing: %+v", nextPeriodAlert.ID, nextResp.Alerts)
	}
}

func TestDashboardAlertBannerLifecycleAndAlertsSection(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 9401, "banner-user")
	ctx := context.Background()

	srvGH, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: "github",
		URL:  "https://public.example.com/gh",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// 1. Before any alerts: no banner rendered; Alerts section shows empty state.
	rrEmpty := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rrEmpty.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (no alerts) = %d", rrEmpty.Code)
	}
	htmlEmpty := rrEmpty.Body.String()
	if strings.Contains(htmlEmpty, `id="alert-banners"`) || strings.Contains(htmlEmpty, `class="alert-banner`) {
		t.Fatal("dashboard should not render alert banner when tenant has no firing alerts")
	}
	if !strings.Contains(htmlEmpty, "Alerts (Last 30 Days)") {
		t.Fatal("dashboard missing Alerts section heading")
	}

	// 2. Seed firing unacked quota_80 (notified=true), firing unacked backend_down (notified=false),
	//    and a resolved server_5xx_rate alert.
	tNotified := f.now.Add(-30 * time.Minute)
	tResolved := f.now.Add(-2 * time.Hour)
	aQuota, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:          string(alerts.ScopeTenant),
		UserID:         u.ID,
		Rule:           string(alerts.RuleQuota80),
		Subject:        u.ID,
		PeriodKey:      "2026-12",
		State:          string(alerts.StateFiring),
		Value:          8214,
		Threshold:      8000,
		FirstFiredAt:   f.now.Add(-45 * time.Minute),
		LastSeenAt:     f.now,
		LastNotifiedAt: &tNotified,
	})
	if err != nil {
		t.Fatalf("seed quota_80: %v", err)
	}
	aDown, err := f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       u.ID,
		Rule:         string(alerts.RuleBackendDown),
		Subject:      srvGH.ID,
		PeriodKey:    "ep1",
		State:        string(alerts.StateFiring),
		Value:        2,
		Threshold:    2,
		FirstFiredAt: f.now.Add(-20 * time.Minute),
		LastSeenAt:   f.now,
	})
	if err != nil {
		t.Fatalf("seed backend_down: %v", err)
	}
	_, err = f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       u.ID,
		Rule:         string(alerts.RuleServer5xxRate),
		Subject:      srvGH.ID,
		PeriodKey:    "ep1",
		State:        string(alerts.StateResolved),
		Value:        0.30,
		Threshold:    0.25,
		FirstFiredAt: f.now.Add(-3 * time.Hour),
		LastSeenAt:   tResolved,
		ResolvedAt:   &tResolved,
	})
	if err != nil {
		t.Fatalf("seed resolved alert: %v", err)
	}

	// Acceptance #1: Firing unacked alerts -> banner rendered with Dismiss buttons.
	rrFiring := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rrFiring.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (firing) = %d", rrFiring.Code)
	}
	htmlFiring := rrFiring.Body.String()
	for _, want := range []string{
		`id="alert-banners"`,
		`data-alert-id="` + aQuota.ID + `"`,
		`data-alert-id="` + aDown.ID + `"`,
		"8,214 / 10,000",
		"2027-01-01 00:00 UTC",
		"github",
		"Dismiss",
		`ackAlert('` + aQuota.ID + `')`,
		`ackAlert('` + aDown.ID + `')`,
		`id="alerts-table"`,
	} {
		if !strings.Contains(htmlFiring, want) {
			t.Errorf("firing dashboard HTML missing %q", want)
		}
	}
	if strings.Contains(htmlFiring, "ZgotmplZ") {
		t.Error("dashboard HTML contains html/template escaping sentinel ZgotmplZ")
	}

	// Verify Alerts section table rows (3 tenant alerts, with rule, subject, fired, resolved, delivered y/n).
	tableStart := strings.Index(htmlFiring, `id="alerts-table"`)
	if tableStart == -1 {
		t.Fatalf("missing alerts table")
	}
	tableEnd := strings.Index(htmlFiring[tableStart:], "</table>")
	if tableEnd == -1 {
		t.Fatalf("unterminated alerts table")
	}
	tableHTML := htmlFiring[tableStart : tableStart+tableEnd]
	tbodyStart := strings.Index(tableHTML, "<tbody>")
	tbodyEnd := strings.Index(tableHTML, "</tbody>")
	if tbodyStart == -1 || tbodyEnd == -1 {
		t.Fatalf("alerts table missing tbody")
	}
	tbody := tableHTML[tbodyStart:tbodyEnd]
	if gotRows := strings.Count(tbody, "<tr"); gotRows != 3 {
		t.Fatalf("alerts table row count = %d, want 3\n%s", gotRows, tbody)
	}
	for _, want := range []string{
		"quota_80",
		"monthly quota",
		"backend_down",
		"server_5xx_rate",
		"github",
		"2026-12-15 12:00 UTC", // resolved_at
		">yes<",
		">no<",
	} {
		if !strings.Contains(tbody, want) {
			t.Errorf("alerts table missing %q\n%s", want, tbody)
		}
	}

	// 3. Ack both firing alerts via POST /api/v1/alerts/{id}/ack.
	for _, id := range []string{aQuota.ID, aDown.ID} {
		ackRR := doRawReq(f.srv, http.MethodPost, "/api/v1/alerts/"+id+"/ack", "application/json", `{}`, cookie)
		if ackRR.Code != http.StatusOK {
			t.Fatalf("ack %s = %d, body=%q, want 200", id, ackRR.Code, ackRR.Body.String())
		}
	}

	// Acceptance #1: After ack -> banner is GONE, and alerts are still listed with acked_at.
	rrAfter := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rrAfter.Code != http.StatusOK {
		t.Fatalf("GET /dashboard (after ack) = %d", rrAfter.Code)
	}
	htmlAfter := rrAfter.Body.String()
	if strings.Contains(htmlAfter, `id="alert-banners"`) || strings.Contains(htmlAfter, `class="alert-banner`) {
		t.Fatal("alert banner still rendered after acknowledging all firing alerts")
	}
	if !strings.Contains(htmlAfter, `id="alerts-table"`) {
		t.Fatal("alerts table missing after ack")
	}
	afterTableStart := strings.Index(htmlAfter, `id="alerts-table"`)
	afterTableEnd := strings.Index(htmlAfter[afterTableStart:], "</table>")
	afterTable := htmlAfter[afterTableStart : afterTableStart+afterTableEnd]
	for _, want := range []string{aQuota.ID, aDown.ID, "2026-12-15 14:00 UTC"} {
		if !strings.Contains(afterTable, want) {
			t.Errorf("alerts table after ack missing %q\n%s", want, afterTable)
		}
	}

	// Also verify via GET /api/v1/alerts that both alerts are still listed with acked_at populated.
	apiAfter := doReq(f.srv, http.MethodGet, "/api/v1/alerts", "", cookie)
	if apiAfter.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/alerts after ack = %d", apiAfter.Code)
	}
	var apiResp struct {
		Alerts []struct {
			ID      string     `json:"id"`
			AckedAt *time.Time `json:"acked_at"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(apiAfter.Body.Bytes(), &apiResp); err != nil {
		t.Fatalf("decode alerts after ack: %v", err)
	}
	ackedCount := 0
	for _, a := range apiResp.Alerts {
		if (a.ID == aQuota.ID || a.ID == aDown.ID) && a.AckedAt != nil && a.AckedAt.Equal(f.now) {
			ackedCount++
		}
	}
	if ackedCount != 2 {
		t.Fatalf("expected both acked alerts in /api/v1/alerts with acked_at=%v, got %+v", f.now, apiResp.Alerts)
	}
}

func TestDashboardAlertBannerAndTableEscapeSubjectLabel(t *testing.T) {
	f := newTestFixture(t, true)
	f.now = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	u, cookie := f.createSessionCookie(t, 9501, "xss-alert-user")
	ctx := context.Background()

	malicious := `<script>alert("xss")</script>`
	srv, err := f.store.CreateServer(ctx, u.ID, &cloud.Server{
		Name: malicious,
		URL:  "https://public.example.com/xss",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	_, err = f.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       u.ID,
		Rule:         string(alerts.RuleBackendDown),
		Subject:      srv.ID,
		PeriodKey:    "ep1",
		State:        string(alerts.StateFiring),
		Value:        2,
		Threshold:    2,
		FirstFiredAt: f.now,
		LastSeenAt:   f.now,
	})
	if err != nil {
		t.Fatalf("UpsertAlert: %v", err)
	}

	rr := doReq(f.srv, http.MethodGet, "/dashboard", "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /dashboard = %d", rr.Code)
	}
	html := rr.Body.String()
	if strings.Contains(html, malicious) {
		t.Fatal("unescaped <script> found in dashboard HTML with firing alert")
	}
	escaped := `&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;`
	for _, id := range []string{`id="alert-banners"`, `id="alerts-table"`} {
		idx := strings.Index(html, id)
		if idx == -1 {
			t.Fatalf("missing %s in dashboard HTML", id)
		}
		if !strings.Contains(html[idx:], escaped) {
			t.Fatalf("expected escaped server name %q after %s in dashboard HTML", escaped, id)
		}
	}
}
