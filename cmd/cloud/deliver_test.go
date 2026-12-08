package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

type capturedWebhook struct {
	Path      string
	Headers   http.Header
	Body      []byte
	Timestamp time.Time
}

type fakeWebhookReceiver struct {
	server *httptest.Server

	mu       sync.Mutex
	status   int
	received []capturedWebhook
	clock    func() time.Time
}

func newFakeWebhookReceiver(t *testing.T, clock func() time.Time) *fakeWebhookReceiver {
	t.Helper()
	r := &fakeWebhookReceiver{
		status: http.StatusOK,
		clock:  clock,
	}
	r.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		ts := time.Now().UTC()
		if r.clock != nil {
			ts = r.clock().UTC()
		}
		r.received = append(r.received, capturedWebhook{
			Path:      req.URL.Path,
			Headers:   req.Header.Clone(),
			Body:      body,
			Timestamp: ts,
		})
		st := r.status
		r.mu.Unlock()
		w.WriteHeader(st)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(r.server.Close)
	return r
}

func (r *fakeWebhookReceiver) setStatus(code int) {
	r.mu.Lock()
	r.status = code
	r.mu.Unlock()
}

func (r *fakeWebhookReceiver) snapshot() []capturedWebhook {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]capturedWebhook, len(r.received))
	copy(out, r.received)
	return out
}

func (r *fakeWebhookReceiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.received)
}

// Acceptance 1: Firing quota_80 -> exactly one POST to the fake receiver.
// Further ticks -> no more POSTs in the same month.
func TestDeliverQuota80FiresOnceNoRepeatSameMonth(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)

	u, err := store.CreateUser(ctx, 9401, "quota-octocat", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{
		Name:      "github",
		URL:       "https://backend.secret.internal/mcp",
		AuthType:  "bearer",
		AuthToken: "backend_secret_token_xyz",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	const chSecret = "whsec_quota80secret0123456789012345"
	const chURL = "https://hooks.example.com/tenant/SECRET_HOOK_PATH_9401"
	ch, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		Kind:    "webhook",
		Format:  "json",
		URL:     chURL,
		URLHost: "hooks.example.com",
		Secret:  chSecret,
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	if err := store.RecordUsage(ctx, u.ID, srvRec.ID, now, 8214, 0, 0, 100); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	const reloadSecret = "reload-sec-d14-1"
	gw, _ := newFakeHealthGateway(t, reloadSecret, gatewayHealthSnapshot{AsOf: now.Format(time.RFC3339)})
	recv := newFakeWebhookReceiver(t, func() time.Time { return now })
	var logBuf syncBuffer

	s := NewServer(store, Options{
		Logger:             slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: reloadSecret,
		PublicBaseURL:      "https://cloud.example.com/",
		WebhookTransport:   newWebhookTestTransport(recv.server),
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	if recv.count() != 1 {
		t.Fatalf("received %d POSTs after tick 1, want 1", recv.count())
	}

	// Verify headers, HMAC signature, and payload fields.
	got := recv.snapshot()[0]
	ts := got.Headers.Get("X-Mcpgate-Timestamp")
	sig := got.Headers.Get("X-Mcpgate-Signature")
	wantSig := signWebhookBody(chSecret, ts, got.Body)
	if sig != wantSig {
		t.Fatalf("X-Mcpgate-Signature = %q, want %q", sig, wantSig)
	}
	if got.Headers.Get("X-Mcpgate-Event-Id") == "" {
		t.Fatal("missing X-Mcpgate-Event-Id header")
	}

	var payload webhookPayload
	if err := json.Unmarshal(got.Body, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload.Version != 1 || payload.Event != "firing" || payload.Rule != string(alerts.RuleQuota80) ||
		payload.Scope != string(alerts.ScopeTenant) || payload.UserID != u.ID ||
		payload.Subject != u.ID || payload.SubjectLabel != "monthly quota" ||
		payload.Value != 8214 || payload.Threshold != 8000 || payload.Period != "2026-12" ||
		!payload.FiredAt.Equal(now) || payload.ResolvedAt != nil ||
		payload.DashboardURL != "https://cloud.example.com/dashboard" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
	// Tenant payload must NEVER include github_login or backend secrets.
	rawBody := string(got.Body)
	for _, forbidden := range []string{"github_login", "quota-octocat", "backend.secret.internal", "backend_secret_token_xyz"} {
		if strings.Contains(rawBody, forbidden) {
			t.Fatalf("tenant webhook payload leaked %q: %s", forbidden, rawBody)
		}
	}

	// Alert row has LastNotifiedAt set; delivery row is delivered with HTTP 200; channel LastSuccessAt set.
	allAlerts, err := store.AlertsForUser(ctx, u.ID, time.Time{}, "all")
	if err != nil || len(allAlerts) != 1 {
		t.Fatalf("AlertsForUser = (%+v, %v), want 1", allAlerts, err)
	}
	if allAlerts[0].ID != payload.ID {
		t.Fatalf("payload.ID = %q, want alert ID %q", payload.ID, allAlerts[0].ID)
	}
	if allAlerts[0].LastNotifiedAt == nil || !allAlerts[0].LastNotifiedAt.Equal(now) {
		t.Fatalf("LastNotifiedAt = %v, want %v", allAlerts[0].LastNotifiedAt, now)
	}
	dels, err := store.AlertDeliveriesForAlert(ctx, allAlerts[0].ID)
	if err != nil || len(dels) != 1 {
		t.Fatalf("AlertDeliveriesForAlert = (%+v, %v), want 1", dels, err)
	}
	if dels[0].Status != "delivered" || dels[0].HTTPStatus != 200 || dels[0].Attempt != 1 {
		t.Fatalf("delivery row = %+v, want delivered/200/attempt=1", dels[0])
	}
	chAfter, err := store.AlertChannelByID(ctx, ch.ID)
	if err != nil {
		t.Fatalf("AlertChannelByID: %v", err)
	}
	if chAfter.ConsecutiveFailures != 0 || chAfter.LastSuccessAt == nil || !chAfter.LastSuccessAt.Equal(now) {
		t.Fatalf("channel after success = %+v", chAfter)
	}

	// Further ticks in the same month (including hours later) -> no more POSTs.
	for _, advance := range []time.Duration{time.Minute, time.Hour, 7 * time.Hour, 24 * time.Hour} {
		now = now.Add(advance)
		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick (+%v): %v", advance, err)
		}
	}
	if recv.count() != 1 {
		t.Fatalf("received %d POSTs after further ticks in same month, want 1", recv.count())
	}

	// Logs must never contain tenant webhook URL or signing secret.
	logs := logBuf.String()
	for _, secret := range []string{chURL, "SECRET_HOOK_PATH_9401", chSecret} {
		if strings.Contains(logs, secret) {
			t.Fatalf("logs leaked %q: %s", secret, logs)
		}
	}
}

// Acceptance 2: Receiver 500 x4 -> attempts at t, t+1m, t+6m, t+36m (fake clock),
// then failed. No 5th attempt.
func TestDeliverRetryBackoff500x4ThenFailed(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)

	u, err := store.CreateUser(ctx, 9402, "retry-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "api", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	const chURL = "https://hooks.example.com/retry/SECRET_RETRY_TOKEN"
	const chSecret = "whsec_retrysecret012345678901234567"
	if _, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		Kind:    "webhook",
		Format:  "json",
		URL:     chURL,
		URLHost: "hooks.example.com",
		Secret:  chSecret,
		Enabled: true,
	}); err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}

	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	now := t0
	if err := store.RecordUsage(ctx, u.ID, srvRec.ID, now, 8100, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	const reloadSecret = "reload-sec-d14-2"
	gw, _ := newFakeHealthGateway(t, reloadSecret, gatewayHealthSnapshot{AsOf: now.Format(time.RFC3339)})
	recv := newFakeWebhookReceiver(t, func() time.Time { return now })
	recv.setStatus(http.StatusInternalServerError)
	var logBuf syncBuffer

	s := NewServer(store, Options{
		Logger:             slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: reloadSecret,
		WebhookTransport:   newWebhookTestTransport(recv.server),
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	// Drive fake clock minute-by-minute from t0 to t0+90m (plus a sub-minute tick at t0+30s).
	ticks := []time.Duration{
		0,
		30 * time.Second,
		1 * time.Minute,
		2 * time.Minute,
		5 * time.Minute,
		6 * time.Minute,
		10 * time.Minute,
		35 * time.Minute,
		36 * time.Minute,
		37 * time.Minute,
		66 * time.Minute,
		120 * time.Minute,
	}
	for _, off := range ticks {
		now = t0.Add(off)
		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick at +%v: %v", off, err)
		}
	}

	got := recv.snapshot()
	if len(got) != 4 {
		t.Fatalf("attempts = %d, want exactly 4", len(got))
	}
	wantTimes := []time.Time{
		t0,
		t0.Add(1 * time.Minute),
		t0.Add(6 * time.Minute),
		t0.Add(36 * time.Minute),
	}
	for i, want := range wantTimes {
		if !got[i].Timestamp.Equal(want) {
			t.Fatalf("attempt %d timestamp = %v, want %v", i+1, got[i].Timestamp, want)
		}
	}

	// Verify final delivery row status is failed, attempt=4, http_status=500, error_class=http_5xx.
	allAlerts, err := store.AlertsForUser(ctx, u.ID, time.Time{}, "all")
	if err != nil || len(allAlerts) != 1 {
		t.Fatalf("AlertsForUser = (%+v, %v), want 1", allAlerts, err)
	}
	if allAlerts[0].LastNotifiedAt != nil {
		t.Fatalf("LastNotifiedAt = %v, want nil after failed delivery", allAlerts[0].LastNotifiedAt)
	}
	dels, err := store.AlertDeliveriesForAlert(ctx, allAlerts[0].ID)
	if err != nil || len(dels) != 1 {
		t.Fatalf("AlertDeliveriesForAlert = (%+v, %v), want 1", dels, err)
	}
	if dels[0].Status != "failed" || dels[0].Attempt != 4 || dels[0].HTTPStatus != 500 || dels[0].ErrorClass != "http_5xx" {
		t.Fatalf("final delivery = %+v, want status=failed attempt=4 http_status=500 error_class=http_5xx", dels[0])
	}

	// DashboardURL must be empty when PublicBaseURL is unset.
	var payload webhookPayload
	if err := json.Unmarshal(got[0].Body, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload.DashboardURL != "" {
		t.Fatalf("dashboard_url = %q, want empty when PublicBaseURL unset", payload.DashboardURL)
	}

	// Secrets must not leak in failure logs.
	logs := logBuf.String()
	for _, secret := range []string{chURL, "SECRET_RETRY_TOKEN", chSecret} {
		if strings.Contains(logs, secret) {
			t.Fatalf("failure logs leaked %q: %s", secret, logs)
		}
	}
}

// Acceptance 3: 10 consecutive failures -> channel enabled=0, channel_failing firing.
// A later success after re-enable resets the counter.
func TestDeliverTenConsecutiveFailuresAutoDisableAndRecovery(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)

	u, err := store.CreateUser(ctx, 9403, "flaky-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	ch, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		Kind:    "webhook",
		Format:  "json",
		URL:     "https://hooks.example.com/flaky",
		URLHost: "hooks.example.com",
		Secret:  "whsec_flakysecret012345678901234567",
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	const reloadSecret = "reload-sec-d14-3"
	gw, _ := newFakeHealthGateway(t, reloadSecret, gatewayHealthSnapshot{AsOf: now.Format(time.RFC3339)})
	recv := newFakeWebhookReceiver(t, func() time.Time { return now })
	recv.setStatus(http.StatusInternalServerError)

	s := NewServer(store, Options{
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: reloadSecret,
		WebhookTransport:   newWebhookTestTransport(recv.server),
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	// Seed 11 pending tenant deliveries (11th should be suppressed once 10th auto-disables the channel).
	for i := 1; i <= 11; i++ {
		al, err := store.UpsertAlert(ctx, &cloud.Alert{
			Scope:        string(alerts.ScopeTenant),
			UserID:       u.ID,
			Rule:         string(alerts.RuleBackendDown),
			Subject:      fmt.Sprintf("s_srv%02d", i),
			PeriodKey:    "ep1",
			State:        string(alerts.StateFiring),
			Value:        2,
			Threshold:    2,
			FirstFiredAt: now,
			LastSeenAt:   now,
		})
		if err != nil {
			t.Fatalf("UpsertAlert %d: %v", i, err)
		}
		if _, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
			AlertID:       al.ID,
			Channel:       ch.ID,
			Event:         "firing",
			Status:        "pending",
			Attempt:       0,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatalf("CreateAlertDelivery %d: %v", i, err)
		}
	}

	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 1 (10 failures): %v", err)
	}
	if recv.count() != 10 {
		t.Fatalf("received %d POSTs, want 10 (11th suppressed after auto-disable)", recv.count())
	}

	chDisabled, err := store.AlertChannelByID(ctx, ch.ID)
	if err != nil {
		t.Fatalf("AlertChannelByID: %v", err)
	}
	if chDisabled.Enabled {
		t.Fatal("channel should be disabled after 10 consecutive failures")
	}
	if chDisabled.ConsecutiveFailures != 10 {
		t.Fatalf("ConsecutiveFailures = %d, want 10", chDisabled.ConsecutiveFailures)
	}
	if chDisabled.LastFailureAt == nil || !chDisabled.LastFailureAt.Equal(now) {
		t.Fatalf("LastFailureAt = %v, want %v", chDisabled.LastFailureAt, now)
	}

	// Verify channel_failing alert is firing for this tenant and channel.
	findChannelFailing := func() *cloud.Alert {
		rows, err := store.AlertsForUser(ctx, u.ID, time.Time{}, "all")
		if err != nil {
			t.Fatalf("AlertsForUser: %v", err)
		}
		for _, a := range rows {
			if a.Rule == string(alerts.RuleChannelFailing) && a.Subject == ch.ID {
				return a
			}
		}
		return nil
	}
	cf := findChannelFailing()
	if cf == nil || cf.State != string(alerts.StateFiring) || cf.Scope != string(alerts.ScopeTenant) {
		t.Fatalf("expected firing tenant channel_failing alert for %s, got %+v", ch.ID, cf)
	}

	// Another tick while still disabled must keep channel_failing firing (not falsely resolve).
	now = now.Add(time.Minute)
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 2 (still disabled): %v", err)
	}
	cf2 := findChannelFailing()
	if cf2 == nil || cf2.State != string(alerts.StateFiring) {
		t.Fatalf("channel_failing should stay firing while disabled, got %+v", cf2)
	}

	// Re-enable channel (keeping ConsecutiveFailures=10 to explicitly test that a delivery success resets it),
	// switch receiver to 200 OK, and enqueue a fresh delivery.
	now = now.Add(time.Minute)
	chDisabled.Enabled = true
	chDisabled.UpdatedAt = now
	if _, err := store.UpsertAlertChannel(ctx, chDisabled); err != nil {
		t.Fatalf("re-enable channel: %v", err)
	}
	recv.setStatus(http.StatusOK)

	alOK, err := store.UpsertAlert(ctx, &cloud.Alert{
		Scope:        string(alerts.ScopeTenant),
		UserID:       u.ID,
		Rule:         string(alerts.RuleQuota80),
		Subject:      u.ID,
		PeriodKey:    "2026-12",
		State:        string(alerts.StateFiring),
		Value:        8500,
		Threshold:    8000,
		FirstFiredAt: now,
		LastSeenAt:   now,
	})
	if err != nil {
		t.Fatalf("UpsertAlert recovery: %v", err)
	}
	if _, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
		AlertID:       alOK.ID,
		Channel:       ch.ID,
		Event:         "firing",
		Status:        "pending",
		Attempt:       0,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("CreateAlertDelivery recovery: %v", err)
	}

	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 3 (after re-enable): %v", err)
	}

	chRecovered, err := store.AlertChannelByID(ctx, ch.ID)
	if err != nil {
		t.Fatalf("AlertChannelByID recovered: %v", err)
	}
	if chRecovered.ConsecutiveFailures != 0 {
		t.Fatalf("ConsecutiveFailures after success = %d, want 0", chRecovered.ConsecutiveFailures)
	}
	if chRecovered.LastSuccessAt == nil || !chRecovered.LastSuccessAt.Equal(now) {
		t.Fatalf("LastSuccessAt = %v, want %v", chRecovered.LastSuccessAt, now)
	}
	cf3 := findChannelFailing()
	if cf3 == nil || cf3.State != string(alerts.StateResolved) {
		t.Fatalf("channel_failing should resolve after re-enable, got %+v", cf3)
	}
}

// Acceptance 4: backend_down firing for 7h -> exactly 2 notifications (0h, 6h).
// Resolve -> one resolved notification.
func TestDeliverBackendDownRenotify6hAndResolve(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)

	u, err := store.CreateUser(ctx, 9404, "renotify-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if _, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		Kind:    "webhook",
		Format:  "json",
		URL:     "https://hooks.example.com/backend-down",
		URLHost: "hooks.example.com",
		Secret:  "whsec_backenddown012345678901234567",
		Enabled: true,
	}); err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}

	tStart := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	now := tStart
	const reloadSecret = "reload-sec-d14-4"
	makeSnap := func(breaker string) gatewayHealthSnapshot {
		return gatewayHealthSnapshot{
			AsOf:           now.Format(time.RFC3339),
			TenantBackends: 1,
			Servers: []gatewayServerHealth{
				{UserID: u.ID, ServerID: srvRec.ID, Server: "github", Breaker: breaker, Requests5m: 10},
			},
		}
	}
	gw, setSnap := newFakeHealthGateway(t, reloadSecret, makeSnap(alerts.BreakerOpen))
	recv := newFakeWebhookReceiver(t, func() time.Time { return now })

	s := NewServer(store, Options{
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: reloadSecret,
		WebhookTransport:   newWebhookTestTransport(recv.server),
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	// Tick 1: pre-fire (no notification).
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	if recv.count() != 0 {
		t.Fatalf("after tick 1 got %d notifications, want 0", recv.count())
	}

	// Tick 2 at fireTime (0h): backend_down fires -> notification #1.
	fireTime := tStart.Add(time.Minute)
	now = fireTime
	setSnap(makeSnap(alerts.BreakerOpen))
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 2 (0h): %v", err)
	}
	if recv.count() != 1 {
		t.Fatalf("at 0h got %d notifications, want 1", recv.count())
	}

	// Simulate 7 hours of still-firing ticks (every 30m plus 5h59m, 6h00m, 6h01m, 7h00m).
	for _, off := range []time.Duration{
		30 * time.Minute,
		1 * time.Hour,
		2 * time.Hour,
		3 * time.Hour,
		4 * time.Hour,
		5 * time.Hour,
		5*time.Hour + 59*time.Minute,
		6 * time.Hour,
		6*time.Hour + time.Minute,
		6*time.Hour + 30*time.Minute,
		7 * time.Hour,
	} {
		now = fireTime.Add(off)
		setSnap(makeSnap(alerts.BreakerOpen))
		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick at +%v: %v", off, err)
		}
	}

	got := recv.snapshot()
	if len(got) != 2 {
		t.Fatalf("after 7h firing got %d notifications, want exactly 2 (0h and 6h)", len(got))
	}
	if !got[0].Timestamp.Equal(fireTime) || !got[1].Timestamp.Equal(fireTime.Add(6*time.Hour)) {
		t.Fatalf("firing notification times = (%v, %v), want (%v, %v)",
			got[0].Timestamp, got[1].Timestamp, fireTime, fireTime.Add(6*time.Hour))
	}

	// Now resolve: 2 consecutive closed ticks.
	now = fireTime.Add(7*time.Hour + time.Minute)
	setSnap(makeSnap(alerts.BreakerClosed))
	if err := s.tick(ctx); err != nil {
		t.Fatalf("resolve tick 1: %v", err)
	}
	if recv.count() != 2 {
		t.Fatalf("after 1st closed tick got %d notifications, want 2 (hysteresis)", recv.count())
	}

	resolveTime := fireTime.Add(7*time.Hour + 2*time.Minute)
	now = resolveTime
	setSnap(makeSnap(alerts.BreakerClosed))
	if err := s.tick(ctx); err != nil {
		t.Fatalf("resolve tick 2: %v", err)
	}
	got = recv.snapshot()
	if len(got) != 3 {
		t.Fatalf("after resolve got %d notifications, want 3 (2 firing + 1 resolved)", len(got))
	}
	var resolvedPayload webhookPayload
	if err := json.Unmarshal(got[2].Body, &resolvedPayload); err != nil {
		t.Fatalf("unmarshal resolved payload: %v", err)
	}
	if resolvedPayload.Event != "resolved" || resolvedPayload.Rule != string(alerts.RuleBackendDown) ||
		resolvedPayload.Subject != srvRec.ID || resolvedPayload.SubjectLabel != "github" ||
		resolvedPayload.ResolvedAt == nil || !resolvedPayload.ResolvedAt.Equal(resolveTime) {
		t.Fatalf("unexpected resolved payload: %+v", resolvedPayload)
	}
}

// Resolved notification must be suppressed if no firing notification was ever delivered.
func TestDeliverResolvedSuppressedIfFiringNeverDelivered(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)

	u, err := store.CreateUser(ctx, 9405, "no-fire-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if _, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		Kind:    "webhook",
		Format:  "json",
		URL:     "https://hooks.example.com/no-fire",
		URLHost: "hooks.example.com",
		Secret:  "whsec_nofiresecret01234567890123456",
		Enabled: true,
	}); err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	const reloadSecret = "reload-sec-d14-5"
	makeSnap := func(breaker string) gatewayHealthSnapshot {
		return gatewayHealthSnapshot{
			AsOf:           now.Format(time.RFC3339),
			TenantBackends: 1,
			Servers: []gatewayServerHealth{
				{UserID: u.ID, ServerID: srvRec.ID, Server: "github", Breaker: breaker, Requests5m: 10},
			},
		}
	}
	gw, setSnap := newFakeHealthGateway(t, reloadSecret, makeSnap(alerts.BreakerOpen))
	recv := newFakeWebhookReceiver(t, func() time.Time { return now })
	recv.setStatus(http.StatusInternalServerError)

	s := NewServer(store, Options{
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: reloadSecret,
		WebhookTransport:   newWebhookTestTransport(recv.server),
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	// Fire on tick 2 (attempt 1 fails with 500).
	_ = s.tick(ctx)
	now = now.Add(time.Minute)
	setSnap(makeSnap(alerts.BreakerOpen))
	_ = s.tick(ctx)
	if recv.count() != 1 {
		t.Fatalf("attempt 1 count = %d, want 1", recv.count())
	}

	// Exhaust remaining 3 attempts (500) so firing fails terminally.
	for _, off := range []time.Duration{1 * time.Minute, 5 * time.Minute, 30 * time.Minute} {
		now = now.Add(off)
		setSnap(makeSnap(alerts.BreakerOpen))
		_ = s.tick(ctx)
	}
	if recv.count() != 4 {
		t.Fatalf("total failed firing attempts = %d, want 4", recv.count())
	}

	// Receiver recovers to 200, backend closes for 2 ticks -> resolved must be SUPPRESSED, not sent!
	recv.setStatus(http.StatusOK)
	now = now.Add(time.Minute)
	setSnap(makeSnap(alerts.BreakerClosed))
	_ = s.tick(ctx)
	now = now.Add(time.Minute)
	setSnap(makeSnap(alerts.BreakerClosed))
	_ = s.tick(ctx)

	if recv.count() != 4 {
		t.Fatalf("receiver got %d requests, want 4 (resolved must be suppressed when firing never delivered)", recv.count())
	}

	allAlerts, _ := store.AlertsForUser(ctx, u.ID, time.Time{}, "all")
	if len(allAlerts) != 1 {
		t.Fatalf("alerts len = %d, want 1", len(allAlerts))
	}
	dels, _ := store.AlertDeliveriesForAlert(ctx, allAlerts[0].ID)
	if len(dels) != 2 {
		t.Fatalf("deliveries len = %d, want 2 (failed firing + suppressed resolved)", len(dels))
	}
	if dels[0].Status != "failed" || dels[1].Event != "resolved" || dels[1].Status != "suppressed" {
		t.Fatalf("deliveries = %+v, want [failed, suppressed resolved]", dels)
	}
}

// Acceptance 5: Operator env unset -> operator alerts produce the WARN log line and no HTTP call.
// Set -> POST to the env URL. The URL never appears in logs.
func TestDeliverOperatorChannelUnsetAndSet(t *testing.T) {
	ctx := context.Background()

	// Part A: OperatorWebhookURL unset -> WARN log line, no HTTP call, delivery marked suppressed.
	t.Run("unset logs WARN and suppresses", func(t *testing.T) {
		store := cloud.NewMemStore(testEncKey)
		closedGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := closedGW.URL + "/admin/tenants/health"
		closedGW.Close()

		var httpHits atomic.Int32
		unusedRecv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(unusedRecv.Close)

		var logBuf syncBuffer
		now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

		s := NewServer(store, Options{
			Logger:           slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
			Now:              func() time.Time { return now },
			GatewayHealthURL: deadURL,
			WebhookTransport: newWebhookTestTransport(unusedRecv),
			PruneInterval:    -1,
			AlertInterval:    -1,
		})

		for i := 0; i < 3; i++ {
			if err := s.tick(ctx); err != nil {
				t.Fatalf("tick %d: %v", i+1, err)
			}
			now = now.Add(time.Minute)
		}

		if got := httpHits.Load(); got != 0 {
			t.Fatalf("unexpected %d HTTP calls when operator webhook URL is unset", got)
		}

		opAlerts, err := store.AlertsAll(ctx, string(alerts.ScopeOperator), string(alerts.StateFiring), time.Time{}, 0)
		if err != nil || len(opAlerts) != 1 {
			t.Fatalf("operator firing alerts = (%+v, %v), want 1", opAlerts, err)
		}
		dels, err := store.AlertDeliveriesForAlert(ctx, opAlerts[0].ID)
		if err != nil || len(dels) != 1 {
			t.Fatalf("deliveries = (%+v, %v), want 1", dels, err)
		}
		if dels[0].Channel != operatorEnvChannel || dels[0].Status != "suppressed" {
			t.Fatalf("delivery = %+v, want operator_env suppressed", dels[0])
		}

		logs := logBuf.String()
		if !strings.Contains(logs, `"level":"WARN"`) ||
			!strings.Contains(logs, `"msg":"operator alert"`) ||
			!strings.Contains(logs, `"rule":"gateway_unreachable"`) ||
			!strings.Contains(logs, `"scope":"operator"`) ||
			!strings.Contains(logs, `"subject":"gateway"`) {
			t.Fatalf("expected structured WARN operator alert log, got: %s", logs)
		}
	})

	// Part B: OperatorWebhookURL set -> POST to env URL, no signature header, includes github_login, URL never logged.
	t.Run("set POSTs without signature and never logs URL", func(t *testing.T) {
		store := cloud.NewMemStore(testEncKey)
		u, err := store.CreateUser(ctx, 9406, "prober-octocat", "")
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		_, key, err := store.CreateAPIKey(ctx, u.ID, "suspicious-key")
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
		if err := store.RecordKeyUsage(ctx, key.ID, u.ID, now, cloud.KeyUsageDelta{
			WrongTenant: alerts.KeyWrongTenantThreshold,
		}); err != nil {
			t.Fatalf("RecordKeyUsage: %v", err)
		}

		const reloadSecret = "reload-sec-d14-op"
		gw, _ := newFakeHealthGateway(t, reloadSecret, gatewayHealthSnapshot{AsOf: now.Format(time.RFC3339)})
		opRecv := newFakeWebhookReceiver(t, func() time.Time { return now })

		const opSecretURL = "https://ops.example.com/hooks/ULTRA_SECRET_OP_TOKEN_999"
		var logBuf syncBuffer

		s := NewServer(store, Options{
			Logger:                slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
			Now:                   func() time.Time { return now },
			GatewayHealthURL:      gw.URL + "/admin/tenants/health",
			TenantReloadSecret:    reloadSecret,
			PublicBaseURL:         "https://cloud.example.com",
			OperatorWebhookURL:    opSecretURL,
			OperatorWebhookFormat: "json",
			WebhookTransport:      newWebhookTestTransport(opRecv.server),
			PruneInterval:         -1,
			AlertInterval:         -1,
		})

		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick (operator ok): %v", err)
		}
		if opRecv.count() != 1 {
			t.Fatalf("operator webhook received %d POSTs, want 1", opRecv.count())
		}
		got := opRecv.snapshot()[0]
		if got.Path != "/hooks/ULTRA_SECRET_OP_TOKEN_999" {
			t.Fatalf("request path = %q, want operator URL path", got.Path)
		}
		if sig := got.Headers.Get("X-Mcpgate-Signature"); sig != "" {
			t.Fatalf("operator webhook must not send X-Mcpgate-Signature, got %q", sig)
		}

		var payload webhookPayload
		if err := json.Unmarshal(got.Body, &payload); err != nil {
			t.Fatalf("unmarshal operator payload: %v", err)
		}
		if payload.Rule != string(alerts.RuleKeyWrongTenant) || payload.Scope != string(alerts.ScopeOperator) ||
			payload.UserID != u.ID || payload.GitHubLogin != "prober-octocat" ||
			payload.Subject != key.ID || payload.SubjectLabel != "suspicious-key" ||
			payload.DashboardURL != "https://cloud.example.com/dashboard" {
			t.Fatalf("unexpected operator payload: %+v", payload)
		}
		// Must never contain key prefix/hash.
		if strings.Contains(string(got.Body), key.KeyPrefix) {
			t.Fatalf("operator payload leaked key prefix %q: %s", key.KeyPrefix, string(got.Body))
		}

		// Also trigger a failed operator delivery and confirm URL still never appears in logs.
		opRecv.setStatus(http.StatusInternalServerError)
		now = now.Add(time.Minute)
		alFail, err := store.UpsertAlert(ctx, &cloud.Alert{
			Scope:        string(alerts.ScopeOperator),
			UserID:       "",
			Rule:         string(alerts.RuleGatewayUnreachable),
			Subject:      alerts.SubjectGateway,
			PeriodKey:    "ep1",
			State:        string(alerts.StateFiring),
			Value:        3,
			Threshold:    3,
			FirstFiredAt: now,
			LastSeenAt:   now,
		})
		if err != nil {
			t.Fatalf("UpsertAlert op fail: %v", err)
		}
		if _, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
			AlertID:       alFail.ID,
			Channel:       operatorEnvChannel,
			Event:         "firing",
			Status:        "pending",
			Attempt:       0,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatalf("CreateAlertDelivery op fail: %v", err)
		}
		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick (operator fail): %v", err)
		}

		logs := logBuf.String()
		for _, forbidden := range []string{opSecretURL, "ULTRA_SECRET_OP_TOKEN_999", "ops.example.com"} {
			if strings.Contains(logs, forbidden) {
				t.Fatalf("logs leaked operator webhook URL fragment %q: %s", forbidden, logs)
			}
		}
	})
}

// Acceptance 6: key_wrong_tenant -> never sent to the tenant channel.
// Also verifies send-time routing guard blocks forged/corrupted queued rows
// (key_wrong_tenant, operator-scope alerts, and backend_degraded).
func TestDeliverRoutingGuardBlocksKeyWrongTenantAndBackendDegraded(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)

	u, err := store.CreateUser(ctx, 9407, "guard-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	_, key, err := store.CreateAPIKey(ctx, u.ID, "probing-key")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	ch, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		Kind:    "webhook",
		Format:  "json",
		URL:     "https://hooks.example.com/tenant-only",
		URLHost: "hooks.example.com",
		Secret:  "whsec_guardsecret012345678901234567",
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}

	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	if err := store.RecordKeyUsage(ctx, key.ID, u.ID, now, cloud.KeyUsageDelta{
		WrongTenant: alerts.KeyWrongTenantThreshold,
	}); err != nil {
		t.Fatalf("RecordKeyUsage: %v", err)
	}

	const reloadSecret = "reload-sec-d14-6"
	gw, _ := newFakeHealthGateway(t, reloadSecret, gatewayHealthSnapshot{
		AsOf:           now.Format(time.RFC3339),
		TenantBackends: 1,
		Servers: []gatewayServerHealth{
			{UserID: u.ID, ServerID: srvRec.ID, Server: "srv", Breaker: alerts.BreakerHalfOpen, Requests5m: 10},
		},
	})
	recv := newFakeWebhookReceiver(t, func() time.Time { return now })
	var logBuf syncBuffer

	s := NewServer(store, Options{
		Logger:             slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: reloadSecret,
		WebhookTransport:   newWebhookTestTransport(recv.server),
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	// Normal tick: key_wrong_tenant fires (operator) and backend_degraded fires (dashboard-only).
	// Neither must be sent to the tenant webhook!
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	if recv.count() != 0 {
		t.Fatalf("tenant receiver got %d POSTs for key_wrong_tenant/backend_degraded, want 0", recv.count())
	}

	// Send-time routing guard: manually enqueue forbidden deliveries directly in the outbox.
	allAlerts, err := store.AlertsAll(ctx, "", "", time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll: %v", err)
	}
	var wtAlert, degAlert *cloud.Alert
	for _, a := range allAlerts {
		switch alerts.RuleID(a.Rule) {
		case alerts.RuleKeyWrongTenant:
			wtAlert = a
		case alerts.RuleBackendDegraded:
			degAlert = a
		}
	}
	if wtAlert == nil || degAlert == nil {
		t.Fatalf("expected both key_wrong_tenant and backend_degraded alerts, got %+v", allAlerts)
	}

	forgedWT, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
		AlertID:       wtAlert.ID,
		Channel:       ch.ID,
		Event:         "firing",
		Status:        "pending",
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	})
	if err != nil {
		t.Fatalf("CreateAlertDelivery forged key_wrong_tenant: %v", err)
	}
	forgedDegTenant, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
		AlertID:       degAlert.ID,
		Channel:       ch.ID,
		Event:         "firing",
		Status:        "pending",
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	})
	if err != nil {
		t.Fatalf("CreateAlertDelivery forged backend_degraded tenant: %v", err)
	}
	forgedDegOp, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
		AlertID:       degAlert.ID,
		Channel:       operatorEnvChannel,
		Event:         "firing",
		Status:        "pending",
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	})
	if err != nil {
		t.Fatalf("CreateAlertDelivery forged backend_degraded op: %v", err)
	}

	now = now.Add(time.Minute)
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 2 (routing guard): %v", err)
	}
	if recv.count() != 0 {
		t.Fatalf("routing guard failed: receiver got %d POSTs, want 0", recv.count())
	}

	// All 3 forged rows must be marked suppressed.
	checkSuppressed := func(alertID, delID string) {
		t.Helper()
		rows, err := store.AlertDeliveriesForAlert(ctx, alertID)
		if err != nil {
			t.Fatalf("AlertDeliveriesForAlert(%s): %v", alertID, err)
		}
		for _, r := range rows {
			if r.ID == delID {
				if r.Status != "suppressed" {
					t.Fatalf("forged delivery %s status = %q, want suppressed", delID, r.Status)
				}
				return
			}
		}
		t.Fatalf("forged delivery %s not found", delID)
	}
	checkSuppressed(wtAlert.ID, forgedWT.ID)
	checkSuppressed(degAlert.ID, forgedDegTenant.ID)
	checkSuppressed(degAlert.ID, forgedDegOp.ID)

	if !strings.Contains(logBuf.String(), `"level":"WARN"`) {
		t.Fatalf("expected WARN log for routing guard suppression, got: %s", logBuf.String())
	}
}

// Per-tenant daily cap (max 20/UTC day) and per-tick cap (max 50/tick).
func TestDeliverDailyCapAndPerTickCap(t *testing.T) {
	ctx := context.Background()

	t.Run("per-tenant daily cap 20 suppresses excess and resets next UTC day", func(t *testing.T) {
		store := cloud.NewMemStore(testEncKey)
		u, err := store.CreateUser(ctx, 9408, "cap-user", "")
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		ch, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
			UserID:  u.ID,
			Kind:    "webhook",
			Format:  "json",
			URL:     "https://hooks.example.com/cap",
			URLHost: "hooks.example.com",
			Secret:  "whsec_capsecret01234567890123456789",
			Enabled: true,
		})
		if err != nil {
			t.Fatalf("UpsertAlertChannel: %v", err)
		}

		now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
		const reloadSecret = "reload-sec-d14-cap"
		gw, _ := newFakeHealthGateway(t, reloadSecret, gatewayHealthSnapshot{AsOf: now.Format(time.RFC3339)})
		recv := newFakeWebhookReceiver(t, func() time.Time { return now })

		s := NewServer(store, Options{
			Now:                func() time.Time { return now },
			GatewayHealthURL:   gw.URL + "/admin/tenants/health",
			TenantReloadSecret: reloadSecret,
			OperatorWebhookURL: "https://ops.example.com/hook",
			WebhookTransport:   newWebhookTestTransport(recv.server),
			PruneInterval:      -1,
			AlertInterval:      -1,
		})

		// Enqueue 25 tenant deliveries + 1 operator delivery for quota_100 of the same user.
		var delIDs []string
		var alertIDs []string
		for i := 1; i <= 25; i++ {
			al, err := store.UpsertAlert(ctx, &cloud.Alert{
				Scope:        string(alerts.ScopeTenant),
				UserID:       u.ID,
				Rule:         string(alerts.RuleBackendDown),
				Subject:      fmt.Sprintf("s_cap%02d", i),
				PeriodKey:    "ep1",
				State:        string(alerts.StateFiring),
				Value:        2,
				Threshold:    2,
				FirstFiredAt: now,
				LastSeenAt:   now,
			})
			if err != nil {
				t.Fatalf("UpsertAlert %d: %v", i, err)
			}
			d, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
				AlertID:       al.ID,
				Channel:       ch.ID,
				Event:         "firing",
				Status:        "pending",
				NextAttemptAt: now.Add(time.Duration(i) * time.Millisecond),
				CreatedAt:     now,
				UpdatedAt:     now,
			})
			if err != nil {
				t.Fatalf("CreateAlertDelivery %d: %v", i, err)
			}
			alertIDs = append(alertIDs, al.ID)
			delIDs = append(delIDs, d.ID)
		}
		// Operator delivery for same user must NOT be capped by tenant daily cap.
		alQ100, err := store.UpsertAlert(ctx, &cloud.Alert{
			Scope:        string(alerts.ScopeTenant),
			UserID:       u.ID,
			Rule:         string(alerts.RuleQuota100),
			Subject:      u.ID,
			PeriodKey:    "2026-12",
			State:        string(alerts.StateFiring),
			Value:        10000,
			Threshold:    10000,
			FirstFiredAt: now,
			LastSeenAt:   now,
		})
		if err != nil {
			t.Fatalf("UpsertAlert quota_100: %v", err)
		}
		if _, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
			AlertID:       alQ100.ID,
			Channel:       operatorEnvChannel,
			Event:         "firing",
			Status:        "pending",
			NextAttemptAt: now.Add(time.Second),
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatalf("CreateAlertDelivery op: %v", err)
		}

		now = now.Add(2 * time.Second)
		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick cap: %v", err)
		}

		// Expect 20 tenant + 1 operator = 21 HTTP POSTs.
		if recv.count() != 21 {
			t.Fatalf("received %d POSTs, want 21 (20 tenant + 1 operator)", recv.count())
		}

		delivered, suppressed := 0, 0
		for i, aid := range alertIDs {
			rows, _ := store.AlertDeliveriesForAlert(ctx, aid)
			for _, r := range rows {
				if r.ID == delIDs[i] {
					switch r.Status {
					case "delivered":
						delivered++
					case "suppressed":
						suppressed++
					default:
						t.Fatalf("unexpected status %q for delivery %d", r.Status, i+1)
					}
				}
			}
		}
		if delivered != 20 || suppressed != 5 {
			t.Fatalf("delivered=%d suppressed=%d, want 20 and 5", delivered, suppressed)
		}

		// Next UTC day: cap resets -> a new tenant delivery succeeds.
		now = time.Date(2026, 12, 16, 0, 1, 0, 0, time.UTC)
		alNext, err := store.UpsertAlert(ctx, &cloud.Alert{
			Scope:        string(alerts.ScopeTenant),
			UserID:       u.ID,
			Rule:         string(alerts.RuleBackendDown),
			Subject:      "s_nextday",
			PeriodKey:    "ep1",
			State:        string(alerts.StateFiring),
			Value:        2,
			Threshold:    2,
			FirstFiredAt: now,
			LastSeenAt:   now,
		})
		if err != nil {
			t.Fatalf("UpsertAlert next day: %v", err)
		}
		if _, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
			AlertID:       alNext.ID,
			Channel:       ch.ID,
			Event:         "firing",
			Status:        "pending",
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatalf("CreateAlertDelivery next day: %v", err)
		}
		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick next day: %v", err)
		}
		if recv.count() != 22 {
			t.Fatalf("next day received %d POSTs, want 22", recv.count())
		}
	})

	t.Run("per-tick cap 50 carries leftovers to next tick", func(t *testing.T) {
		store := cloud.NewMemStore(testEncKey)
		now := time.Date(2026, 12, 15, 15, 0, 0, 0, time.UTC)
		const reloadSecret = "reload-sec-d14-tickcap"
		gw, _ := newFakeHealthGateway(t, reloadSecret, gatewayHealthSnapshot{AsOf: now.Format(time.RFC3339)})
		recv := newFakeWebhookReceiver(t, func() time.Time { return now })

		// Create 5 tenants with 13 deliveries each = 65 due deliveries (each < 20 daily cap).
		for uIdx := 0; uIdx < 5; uIdx++ {
			u, err := store.CreateUser(ctx, int64(9500+uIdx), fmt.Sprintf("tick-u%d", uIdx), "")
			if err != nil {
				t.Fatalf("CreateUser %d: %v", uIdx, err)
			}
			ch, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
				UserID:  u.ID,
				Kind:    "webhook",
				Format:  "json",
				URL:     fmt.Sprintf("https://hooks.example.com/u%d", uIdx),
				URLHost: "hooks.example.com",
				Secret:  "whsec_tickcap0123456789012345678901",
				Enabled: true,
			})
			if err != nil {
				t.Fatalf("UpsertAlertChannel %d: %v", uIdx, err)
			}
			for j := 0; j < 13; j++ {
				al, err := store.UpsertAlert(ctx, &cloud.Alert{
					Scope:        string(alerts.ScopeTenant),
					UserID:       u.ID,
					Rule:         string(alerts.RuleBackendDown),
					Subject:      fmt.Sprintf("s_%d_%d", uIdx, j),
					PeriodKey:    "ep1",
					State:        string(alerts.StateFiring),
					Value:        2,
					Threshold:    2,
					FirstFiredAt: now,
					LastSeenAt:   now,
				})
				if err != nil {
					t.Fatalf("UpsertAlert: %v", err)
				}
				if _, err := store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
					AlertID:       al.ID,
					Channel:       ch.ID,
					Event:         "firing",
					Status:        "pending",
					NextAttemptAt: now,
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					t.Fatalf("CreateAlertDelivery: %v", err)
				}
			}
		}

		s := NewServer(store, Options{
			Now:                func() time.Time { return now },
			GatewayHealthURL:   gw.URL + "/admin/tenants/health",
			TenantReloadSecret: reloadSecret,
			WebhookTransport:   newWebhookTestTransport(recv.server),
			PruneInterval:      -1,
			AlertInterval:      -1,
		})

		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick 1: %v", err)
		}
		if recv.count() != 50 {
			t.Fatalf("after tick 1 delivered %d, want exactly 50 (per-tick cap)", recv.count())
		}

		now = now.Add(time.Minute)
		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick 2: %v", err)
		}
		if recv.count() != 65 {
			t.Fatalf("after tick 2 delivered %d, want 65 (remaining 15 carried over)", recv.count())
		}
	})
}

type failingDeliveryStore struct {
	cloud.Store
}

func (f *failingDeliveryStore) DueAlertDeliveries(context.Context, time.Time, int) ([]*cloud.AlertDelivery, error) {
	return nil, errors.New("simulated outbox read failure")
}

// End-to-end check against SQLiteStore covering quota_80 persistence across restart,
// operator slack format, and delivery error resilience (never fails tick).
func TestDeliverSQLiteEndToEndAndResilience(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "deliver.db")
	store, err := cloud.Open(dbPath, testEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	defer store.Close()

	u, err := store.CreateUser(ctx, 9490, "sqlite-deliver-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if _, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		Kind:    "webhook",
		Format:  "json",
		URL:     "https://hooks.example.com/sqlite",
		URLHost: "hooks.example.com",
		Secret:  "whsec_sqlitesecret01234567890123456",
		Enabled: true,
	}); err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}

	now := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
	if err := store.RecordUsage(ctx, u.ID, srvRec.ID, now, 10000, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	const reloadSecret = "reload-sec-d14-sqlite"
	gw, _ := newFakeHealthGateway(t, reloadSecret, gatewayHealthSnapshot{AsOf: now.Format(time.RFC3339)})
	recv := newFakeWebhookReceiver(t, func() time.Time { return now })

	newSrv := func() *Server {
		return NewServer(store, Options{
			Now:                   func() time.Time { return now },
			GatewayHealthURL:      gw.URL + "/admin/tenants/health",
			TenantReloadSecret:    reloadSecret,
			PublicBaseURL:         "https://cloud.example.com",
			OperatorWebhookURL:    "https://ops.example.com/slack-hook",
			OperatorWebhookFormat: "slack",
			WebhookTransport:      newWebhookTestTransport(recv.server),
			PruneInterval:         -1,
			AlertInterval:         -1,
		})
	}

	// quota_100 fires -> 1 tenant JSON webhook + 1 operator Slack webhook.
	// quota_80 is suppressed -> 0 deliveries.
	s1 := newSrv()
	if err := s1.tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	got := recv.snapshot()
	if len(got) != 2 {
		t.Fatalf("received %d webhooks, want 2 (1 tenant + 1 operator slack)", len(got))
	}
	var sawSlack bool
	for _, g := range got {
		if g.Path == "/slack-hook" {
			sawSlack = true
			var slackMsg struct {
				Text string `json:"text"`
			}
			if err := json.Unmarshal(g.Body, &slackMsg); err != nil || !strings.Contains(slackMsg.Text, "quota_100") {
				t.Fatalf("unexpected operator slack body: %s (%v)", string(g.Body), err)
			}
		}
	}
	if !sawSlack {
		t.Fatal("expected operator slack webhook delivery")
	}

	// Simulate restart with same SQLite store: no re-send on subsequent tick.
	now = now.Add(time.Hour)
	s2 := newSrv()
	if err := s2.tick(ctx); err != nil {
		t.Fatalf("tick 2 after restart: %v", err)
	}
	if recv.count() != 2 {
		t.Fatalf("after restart received %d webhooks, want 2", recv.count())
	}

	// Delivery outbox error must be logged and never fail tick().
	var logBuf syncBuffer
	sErr := NewServer(&failingDeliveryStore{Store: store}, Options{
		Logger:             slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: reloadSecret,
		PruneInterval:      -1,
		AlertInterval:      -1,
	})
	if err := sErr.tick(ctx); err != nil {
		t.Fatalf("tick must not fail on delivery outbox error, got: %v", err)
	}
	if !strings.Contains(logBuf.String(), "simulated outbox read failure") {
		t.Fatalf("expected delivery error in logs, got: %s", logBuf.String())
	}
}
