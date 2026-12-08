package main

import (
	"context"
	"encoding/json"
	"errors"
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

type evalCountingStore struct {
	cloud.Store

	mu                   sync.Mutex
	monthUsageCalls      int
	pruneUsageCalls      int
	pruneKeyUsageCalls   int
	pruneAlertsCalls     int
	pruneDeliveriesCalls int
	upsertJobRunCalls    int
	monthUsageErrs       []error
	upsertAlertErrs      []error
	onMonthUsage         func(callNum int)
	onPruneUsage         func(callNum int)
}

func (s *evalCountingStore) MonthUsageAllUsers(ctx context.Context, month time.Time) (map[string]int64, error) {
	s.mu.Lock()
	s.monthUsageCalls++
	callNum := s.monthUsageCalls
	var injected error
	if len(s.monthUsageErrs) > 0 {
		injected = s.monthUsageErrs[0]
		s.monthUsageErrs = s.monthUsageErrs[1:]
	}
	cb := s.onMonthUsage
	s.mu.Unlock()

	if injected != nil {
		if cb != nil {
			cb(callNum)
		}
		return nil, injected
	}
	res, err := s.Store.MonthUsageAllUsers(ctx, month)
	if cb != nil {
		cb(callNum)
	}
	return res, err
}

func (s *evalCountingStore) UpsertAlert(ctx context.Context, a *cloud.Alert) (*cloud.Alert, error) {
	s.mu.Lock()
	var injected error
	if len(s.upsertAlertErrs) > 0 {
		injected = s.upsertAlertErrs[0]
		s.upsertAlertErrs = s.upsertAlertErrs[1:]
	}
	s.mu.Unlock()
	if injected != nil {
		return nil, injected
	}
	return s.Store.UpsertAlert(ctx, a)
}

func (s *evalCountingStore) PruneUsage(ctx context.Context, olderThan time.Time) (int64, error) {
	s.mu.Lock()
	s.pruneUsageCalls++
	callNum := s.pruneUsageCalls
	cb := s.onPruneUsage
	s.mu.Unlock()
	n, err := s.Store.PruneUsage(ctx, olderThan)
	if cb != nil {
		cb(callNum)
	}
	return n, err
}

func (s *evalCountingStore) PruneKeyUsage(ctx context.Context, olderThan time.Time) (int64, error) {
	s.mu.Lock()
	s.pruneKeyUsageCalls++
	s.mu.Unlock()
	return s.Store.PruneKeyUsage(ctx, olderThan)
}

func (s *evalCountingStore) PruneAlerts(ctx context.Context, olderThan time.Time) (int64, error) {
	s.mu.Lock()
	s.pruneAlertsCalls++
	s.mu.Unlock()
	return s.Store.PruneAlerts(ctx, olderThan)
}

func (s *evalCountingStore) PruneAlertDeliveries(ctx context.Context, olderThan time.Time) (int64, error) {
	s.mu.Lock()
	s.pruneDeliveriesCalls++
	s.mu.Unlock()
	return s.Store.PruneAlertDeliveries(ctx, olderThan)
}

func (s *evalCountingStore) UpsertJobRun(ctx context.Context, r *cloud.JobRun) error {
	s.mu.Lock()
	s.upsertJobRunCalls++
	s.mu.Unlock()
	return s.Store.UpsertJobRun(ctx, r)
}

func (s *evalCountingStore) counts() (monthUsage, pruneUsage, pruneKey, pruneAlerts, pruneDeliveries, jobRuns int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.monthUsageCalls, s.pruneUsageCalls, s.pruneKeyUsageCalls, s.pruneAlertsCalls, s.pruneDeliveriesCalls, s.upsertJobRunCalls
}

func newFakeHealthGateway(t *testing.T, secret string, initial gatewayHealthSnapshot) (*httptest.Server, func(gatewayHealthSnapshot)) {
	t.Helper()
	var mu sync.Mutex
	snap := initial
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/admin/tenants/health" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Tenant-Reload-Secret") != secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		cur := snap
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cur)
	}))
	t.Cleanup(srv.Close)
	update := func(next gatewayHealthSnapshot) {
		mu.Lock()
		snap = next
		mu.Unlock()
	}
	return srv, update
}

// Acceptance 1: MemStore with a user at 8,000 -> after tick, one firing quota_80 row.
// A second tick adds no new row and does not change first_fired_at.
func TestEvaluatorQuota80FiresOnceAndPreservesFirstFiredAt(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)
	u, err := store.CreateUser(ctx, 8101, "quota-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	if err := store.RecordUsage(ctx, u.ID, srvRec.ID, now, 8000, 0, 0, 100); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	const secret = "eval-secret-quota"
	gw, _ := newFakeHealthGateway(t, secret, gatewayHealthSnapshot{AsOf: now.Format(time.RFC3339)})

	s := NewServer(store, Options{
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: secret,
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	if err := s.tick(ctx); err != nil {
		t.Fatalf("first tick: %v", err)
	}

	all, err := store.AlertsAll(ctx, "", "", time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("after first tick alerts len = %d, want 1 (%+v)", len(all), all)
	}
	first := all[0]
	if first.Rule != string(alerts.RuleQuota80) || first.State != string(alerts.StateFiring) ||
		first.Scope != string(alerts.ScopeTenant) || first.UserID != u.ID ||
		first.Subject != u.ID || first.PeriodKey != "2026-12" ||
		first.Value != 8000 || first.Threshold != 8000 {
		t.Fatalf("unexpected alert row: %+v", first)
	}
	if !first.FirstFiredAt.Equal(now) || !first.LastSeenAt.Equal(now) {
		t.Fatalf("timestamps = (%v, %v), want both %v", first.FirstFiredAt, first.LastSeenAt, now)
	}

	// Second tick 1 minute later with slightly higher usage: no new row, first_fired_at unchanged.
	t1 := now
	now = now.Add(time.Minute)
	if err := store.RecordUsage(ctx, u.ID, srvRec.ID, now, 250, 0, 0, 10); err != nil {
		t.Fatalf("RecordUsage second: %v", err)
	}
	if err := s.tick(ctx); err != nil {
		t.Fatalf("second tick: %v", err)
	}

	all, err = store.AlertsAll(ctx, "", "", time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll after second tick: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("after second tick alerts len = %d, want 1", len(all))
	}
	second := all[0]
	if second.ID != first.ID {
		t.Fatalf("alert ID changed from %q to %q", first.ID, second.ID)
	}
	if !second.FirstFiredAt.Equal(t1) {
		t.Fatalf("first_fired_at changed from %v to %v", t1, second.FirstFiredAt)
	}
	if !second.LastSeenAt.Equal(now) {
		t.Fatalf("last_seen_at = %v, want %v", second.LastSeenAt, now)
	}
	if second.Value != 8250 {
		t.Fatalf("value = %v, want 8250", second.Value)
	}
}

// Acceptance 2: Restart simulation (new evaluator, same store) -> tick creates no duplicate.
func TestEvaluatorRestartCreatesNoDuplicate(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)
	u, err := store.CreateUser(ctx, 8102, "restart-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	// Configure an enabled tenant webhook channel to verify no duplicate delivery is queued on restart.
	ch, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		URL:     "https://hooks.example.com/alert",
		Secret:  "whsec_restart_test_secret",
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	if err := store.RecordUsage(ctx, u.ID, srvRec.ID, now, 8500, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	const secret = "eval-secret-restart"
	gw, _ := newFakeHealthGateway(t, secret, gatewayHealthSnapshot{
		AsOf: now.Format(time.RFC3339),
		Servers: []gatewayServerHealth{
			{UserID: u.ID, ServerID: srvRec.ID, Server: "github", Breaker: alerts.BreakerOpen},
		},
	})

	recv := newFakeWebhookReceiver(t, func() time.Time { return now })
	opts := func() Options {
		return Options{
			Now:                func() time.Time { return now },
			GatewayHealthURL:   gw.URL + "/admin/tenants/health",
			TenantReloadSecret: secret,
			WebhookTransport:   newWebhookTestTransport(recv.server),
			PruneInterval:      -1,
			AlertInterval:      -1,
		}
	}

	// Evaluator 1 fires quota_80 on tick 1 and backend_down on tick 2.
	s1 := NewServer(store, opts())
	if err := s1.tick(ctx); err != nil {
		t.Fatalf("s1 tick 1: %v", err)
	}
	t1 := now
	now = now.Add(time.Minute)
	if err := s1.tick(ctx); err != nil {
		t.Fatalf("s1 tick 2: %v", err)
	}

	before, err := store.AlertsAll(ctx, "", "", time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll before restart: %v", err)
	}
	if len(before) != 2 {
		t.Fatalf("before restart alerts len = %d, want 2 (quota_80 + backend_down)", len(before))
	}

	// Simulate restart: brand-new Server/evaluator pointing at the same store.
	now = now.Add(time.Minute)
	s2 := NewServer(store, opts())
	if err := s2.tick(ctx); err != nil {
		t.Fatalf("s2 tick after restart: %v", err)
	}

	after, err := store.AlertsAll(ctx, "", "", time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll after restart: %v", err)
	}
	if len(after) != 2 {
		t.Fatalf("after restart alerts len = %d, want 2 (no duplicates)", len(after))
	}

	for _, a := range after {
		deliveries, err := store.AlertDeliveriesForAlert(ctx, a.ID)
		if err != nil {
			t.Fatalf("AlertDeliveriesForAlert(%s): %v", a.ID, err)
		}
		if len(deliveries) != 1 {
			t.Fatalf("alert %s (%s) deliveries = %d, want 1 (no duplicate on restart)", a.ID, a.Rule, len(deliveries))
		}
		if deliveries[0].Status != "delivered" || deliveries[0].Event != "firing" || deliveries[0].Channel != ch.ID {
			t.Fatalf("unexpected delivery row: %+v", deliveries[0])
		}
		if a.Rule == string(alerts.RuleQuota80) && !a.FirstFiredAt.Equal(t1) {
			t.Fatalf("quota_80 first_fired_at changed across restart: got %v, want %v", a.FirstFiredAt, t1)
		}
	}
}

// Acceptance 3: Fake gateway open->open->closed->closed across 4 ticks ->
// firing after tick 2, resolved after tick 4.
func TestEvaluatorBackendDownOpenOpenClosedClosed(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)
	u, err := store.CreateUser(ctx, 8103, "health-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	ch, err := store.UpsertAlertChannel(ctx, &cloud.AlertChannel{
		UserID:  u.ID,
		URL:     "https://hooks.example.com/backend",
		Secret:  "whsec_backend_test_secret",
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}

	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	const secret = "eval-secret-breaker"
	makeSnap := func(breaker string) gatewayHealthSnapshot {
		return gatewayHealthSnapshot{
			AsOf:           now.Format(time.RFC3339),
			TenantBackends: 1,
			Servers: []gatewayServerHealth{
				{
					UserID:      u.ID,
					ServerID:    srvRec.ID,
					Server:      "github",
					Breaker:     breaker,
					Requests5m:  10,
					Errors5xx5m: 0,
				},
			},
		}
	}
	gw, setSnap := newFakeHealthGateway(t, secret, makeSnap(alerts.BreakerOpen))
	recv := newFakeWebhookReceiver(t, func() time.Time { return now })

	s := NewServer(store, Options{
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: secret,
		WebhookTransport:   newWebhookTestTransport(recv.server),
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	// Tick 1: open (pre-fire candidate in evaluator memory only -> 0 rows in alert_state).
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	all, err := store.AlertsAll(ctx, "", "", time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll tick 1: %v", err)
	}
	if len(all) != 0 {
		t.Fatalf("after tick 1 alerts len = %d, want 0 (pre-fire stays in memory)", len(all))
	}

	// Tick 2: open -> firing!
	now = now.Add(time.Minute)
	t2 := now
	setSnap(makeSnap(alerts.BreakerOpen))
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	all, err = store.AlertsAll(ctx, "", "", time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll tick 2: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("after tick 2 alerts len = %d, want 1", len(all))
	}
	if all[0].Rule != string(alerts.RuleBackendDown) || all[0].State != string(alerts.StateFiring) ||
		all[0].PeriodKey != "ep1" || all[0].Subject != srvRec.ID || all[0].ConsecutiveOK != 0 {
		t.Fatalf("tick 2 alert = %+v, want firing backend_down ep1", all[0])
	}
	alertID := all[0].ID

	// Tick 3: closed -> hysteresis 1 of 2, still firing with consecutive_ok=1.
	now = now.Add(time.Minute)
	setSnap(makeSnap(alerts.BreakerClosed))
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 3: %v", err)
	}
	a3, err := store.AlertByID(ctx, alertID)
	if err != nil {
		t.Fatalf("AlertByID tick 3: %v", err)
	}
	if a3.State != string(alerts.StateFiring) || a3.ConsecutiveOK != 1 || a3.ResolvedAt != nil {
		t.Fatalf("tick 3 alert = %+v, want still firing with consecutive_ok=1", a3)
	}

	// Tick 4: closed -> hysteresis 2 of 2 -> resolved!
	now = now.Add(time.Minute)
	t4 := now
	setSnap(makeSnap(alerts.BreakerClosed))
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 4: %v", err)
	}
	a4, err := store.AlertByID(ctx, alertID)
	if err != nil {
		t.Fatalf("AlertByID tick 4: %v", err)
	}
	if a4.State != string(alerts.StateResolved) {
		t.Fatalf("tick 4 state = %q, want resolved", a4.State)
	}
	if a4.ResolvedAt == nil || !a4.ResolvedAt.Equal(t4) {
		t.Fatalf("tick 4 resolved_at = %v, want %v", a4.ResolvedAt, t4)
	}
	if !a4.FirstFiredAt.Equal(t2) {
		t.Fatalf("tick 4 first_fired_at = %v, want %v", a4.FirstFiredAt, t2)
	}

	// Deliveries queued and delivered on transitions (firing + resolved).
	deliveries, err := store.AlertDeliveriesForAlert(ctx, alertID)
	if err != nil {
		t.Fatalf("AlertDeliveriesForAlert: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("deliveries len = %d, want 2 (firing + resolved)", len(deliveries))
	}
	if deliveries[0].Event != "firing" || deliveries[0].Status != "delivered" || deliveries[0].Channel != ch.ID {
		t.Fatalf("delivery[0] = %+v, want delivered firing for %s", deliveries[0], ch.ID)
	}
	if deliveries[1].Event != "resolved" || deliveries[1].Status != "delivered" || deliveries[1].Channel != ch.ID {
		t.Fatalf("delivery[1] = %+v, want delivered resolved for %s", deliveries[1], ch.ID)
	}
}

// Acceptance 4: Gateway unreachable for 3 ticks -> gateway_unreachable firing (operator scope).
func TestEvaluatorGatewayUnreachableFor3Ticks(t *testing.T) {
	ctx := context.Background()
	store := cloud.NewMemStore(testEncKey)

	// Closed test server guarantees immediate connection refused.
	closedGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := closedGW.URL + "/admin/tenants/health"
	closedGW.Close()

	const secret = "super-secret-reload-token-never-log"
	var logBuf syncBuffer
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	s := NewServer(store, Options{
		Logger:             slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:                func() time.Time { return now },
		GatewayHealthURL:   deadURL,
		TenantReloadSecret: secret,
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	// Ticks 1 and 2: not yet firing (needs 3 consecutive ticks).
	for i := 1; i <= 2; i++ {
		if err := s.tick(ctx); err != nil {
			t.Fatalf("tick %d: %v", i, err)
		}
		all, err := store.AlertsAll(ctx, "", "", time.Time{}, 0)
		if err != nil {
			t.Fatalf("AlertsAll tick %d: %v", i, err)
		}
		if len(all) != 0 {
			t.Fatalf("after tick %d alerts len = %d, want 0", i, len(all))
		}
		now = now.Add(time.Minute)
	}

	// Tick 3: gateway_unreachable fires with operator scope.
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 3: %v", err)
	}
	all, err := store.AlertsAll(ctx, string(alerts.ScopeOperator), string(alerts.StateFiring), time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll tick 3: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("after tick 3 operator firing alerts len = %d, want 1", len(all))
	}
	a := all[0]
	if a.Rule != string(alerts.RuleGatewayUnreachable) || a.Scope != string(alerts.ScopeOperator) ||
		a.UserID != "" || a.Subject != alerts.SubjectGateway || a.PeriodKey != "ep1" ||
		a.State != string(alerts.StateFiring) {
		t.Fatalf("unexpected gateway_unreachable alert: %+v", a)
	}

	// Operator immediate alert with unset env URL logs WARN and marks delivery suppressed (§4.4).
	deliveries, err := store.AlertDeliveriesForAlert(ctx, a.ID)
	if err != nil {
		t.Fatalf("AlertDeliveriesForAlert: %v", err)
	}
	if len(deliveries) != 1 || deliveries[0].Channel != "operator_env" || deliveries[0].Event != "firing" || deliveries[0].Status != "suppressed" {
		t.Fatalf("gateway_unreachable deliveries = %+v, want 1 suppressed operator_env firing", deliveries)
	}
	if !strings.Contains(logBuf.String(), `"msg":"operator alert"`) {
		t.Fatalf("expected operator alert WARN log, got: %s", logBuf.String())
	}

	// Secret must never appear in logs.
	if strings.Contains(logBuf.String(), secret) {
		t.Fatalf("logs leaked TenantReloadSecret: %s", logBuf.String())
	}
}

// Acceptance 5: D0 verification: starting the control-plane server starts BOTH
// the evaluator and the D0 pruner; driving the D0 pruner deletes day -91 rows
// and keeps day -89 rows; and evaluator ticks alone delete no usage rows
// (assert with a counting store wrapper: PruneUsage is called only by the pruner,
// never by the evaluator).
func TestEvaluatorDoesNotPruneAndServerStartsBothLoops(t *testing.T) {
	ctx := context.Background()
	mem := cloud.NewMemStore(testEncKey)
	counting := &evalCountingStore{Store: mem}

	u, err := mem.CreateUser(ctx, 8105, "prune-verify-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvRec, err := mem.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv-a", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	dayMinus91 := now.AddDate(0, 0, -91)
	dayMinus89 := now.AddDate(0, 0, -89)

	if err := mem.RecordUsage(ctx, u.ID, srvRec.ID, dayMinus91, 50, 0, 0, 100); err != nil {
		t.Fatalf("RecordUsage -91: %v", err)
	}
	if err := mem.RecordUsage(ctx, u.ID, srvRec.ID, dayMinus89, 75, 0, 0, 150); err != nil {
		t.Fatalf("RecordUsage -89: %v", err)
	}

	const secret = "eval-secret-prune-verify"
	gw, _ := newFakeHealthGateway(t, secret, gatewayHealthSnapshot{AsOf: now.Format(time.RFC3339)})

	s := NewServer(counting, Options{
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: secret,
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	// Run evaluator ticks across multiple days: must NEVER call PruneUsage or any prune/job_runs method.
	for i := 0; i < 3; i++ {
		if err := s.tick(ctx); err != nil {
			t.Fatalf("evaluator tick %d: %v", i+1, err)
		}
	}
	monthCalls, pruneUsage, pruneKey, pruneAlerts, pruneDeliv, jobRuns := counting.counts()
	if monthCalls != 3 {
		t.Fatalf("MonthUsageAllUsers calls = %d, want 3", monthCalls)
	}
	if pruneUsage != 0 || pruneKey != 0 || pruneAlerts != 0 || pruneDeliv != 0 || jobRuns != 0 {
		t.Fatalf("evaluator unexpectedly called prune/job methods: pruneUsage=%d pruneKey=%d pruneAlerts=%d pruneDeliv=%d jobRuns=%d",
			pruneUsage, pruneKey, pruneAlerts, pruneDeliv, jobRuns)
	}
	// Day -91 row must still exist after evaluator ticks alone.
	if calls, _, _, _, err := mem.UsageDay(ctx, u.ID, srvRec.ID, dayMinus91); err != nil || calls != 50 {
		t.Fatalf("day -91 after evaluator ticks = (%d, %v), want (50, nil)", calls, err)
	}

	// Now drive D0 pruner: deletes day -91 and keeps day -89.
	deleted, err := s.pruneOnce(ctx, now)
	if err != nil {
		t.Fatalf("pruneOnce: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("pruneOnce deleted = %d, want 1", deleted)
	}
	_, pruneUsage, _, _, _, _ = counting.counts()
	if pruneUsage != 1 {
		t.Fatalf("PruneUsage calls after pruneOnce = %d, want 1", pruneUsage)
	}
	if calls, _, _, _, err := mem.UsageDay(ctx, u.ID, srvRec.ID, dayMinus91); err != nil || calls != 0 {
		t.Fatalf("day -91 after D0 pruner = (%d, %v), want (0, nil)", calls, err)
	}
	if calls, _, _, _, err := mem.UsageDay(ctx, u.ID, srvRec.ID, dayMinus89); err != nil || calls != 75 {
		t.Fatalf("day -89 after D0 pruner = (%d, %v), want (75, nil)", calls, err)
	}

	// Verify starting the control-plane server's background loops starts BOTH the evaluator and the D0 pruner.
	bgEvalDone := make(chan struct{})
	bgPruneDone := make(chan struct{})
	var evalOnce, pruneOnce sync.Once
	bgCounting := &evalCountingStore{
		Store: cloud.NewMemStore(testEncKey),
		onMonthUsage: func(int) {
			evalOnce.Do(func() { close(bgEvalDone) })
		},
		onPruneUsage: func(int) {
			pruneOnce.Do(func() { close(bgPruneDone) })
		},
	}

	bgSrv := NewServer(bgCounting, Options{
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: secret,
		PruneInterval:      10 * time.Millisecond,
		AlertInterval:      10 * time.Millisecond,
	})
	stopBg := bgSrv.StartBackground(ctx)
	defer stopBg()

	select {
	case <-bgEvalDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for background evaluator to run via StartBackground")
	}
	select {
	case <-bgPruneDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for background D0 pruner to run via StartBackground")
	}
	stopBg()
	// Calling stopBg a second time must be safe (idempotent).
	stopBg()
}

// Acceptance 6: AlertInterval < 0 -> no goroutine started (test via a hook/counter).
func TestEvaluatorNegativeIntervalStartsNoGoroutine(t *testing.T) {
	ctx := context.Background()
	counting := &evalCountingStore{Store: cloud.NewMemStore(testEncKey)}

	sDisabled := NewServer(counting, Options{
		AlertInterval: -1,
		PruneInterval: -1,
	})
	var hookCalls atomic.Int32
	sDisabled.evaluator.onStart = func() {
		hookCalls.Add(1)
	}

	stop := sDisabled.StartEvaluator(ctx)
	time.Sleep(25 * time.Millisecond)
	stop()

	if got := hookCalls.Load(); got != 0 {
		t.Fatalf("AlertInterval < 0 invoked onStart %d times, want 0", got)
	}
	if got := sDisabled.evaluator.startedCount(); got != 0 {
		t.Fatalf("AlertInterval < 0 startedCount = %d, want 0", got)
	}
	monthCalls, _, _, _, _, _ := counting.counts()
	if monthCalls != 0 {
		t.Fatalf("AlertInterval < 0 ran %d evaluation ticks, want 0", monthCalls)
	}

	// Contrast: AlertInterval == 0 uses default 60s and starts exactly 1 goroutine.
	sDefault := NewServer(counting, Options{
		AlertInterval: 0,
		PruneInterval: -1,
	})
	if sDefault.evaluator.interval != defaultAlertInterval {
		t.Fatalf("default AlertInterval = %v, want %v", sDefault.evaluator.interval, defaultAlertInterval)
	}
	var defaultHook atomic.Int32
	sDefault.evaluator.onStart = func() {
		defaultHook.Add(1)
	}
	stopDefault := sDefault.StartEvaluator(ctx)
	stopDefault()
	if got := defaultHook.Load(); got != 1 {
		t.Fatalf("AlertInterval == 0 invoked onStart %d times, want 1", got)
	}
	if got := sDefault.evaluator.startedCount(); got != 1 {
		t.Fatalf("AlertInterval == 0 startedCount = %d, want 1", got)
	}
}

// Verify evaluation errors are logged without secrets, never crash the control
// plane, and retry on the next tick.
func TestEvaluatorErrorLoggedAndTickerSurvives(t *testing.T) {
	ctx := context.Background()
	var logBuf syncBuffer
	retried := make(chan struct{})
	var once sync.Once

	counting := &evalCountingStore{
		Store:          cloud.NewMemStore(testEncKey),
		monthUsageErrs: []error{errors.New("sqlite database is busy")},
		onMonthUsage: func(callNum int) {
			if callNum >= 2 {
				once.Do(func() { close(retried) })
			}
		},
	}

	const secret = "eval-error-secret-must-not-leak"
	gw, _ := newFakeHealthGateway(t, secret, gatewayHealthSnapshot{})
	now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)

	s := NewServer(counting, Options{
		Logger:             slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: secret,
		PruneInterval:      -1,
		AlertInterval:      5 * time.Millisecond,
	})

	stop := s.StartEvaluator(ctx)
	defer stop()

	select {
	case <-retried:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for evaluator ticker to retry after DB error")
	}
	stop()

	rr := doReq(s, http.MethodGet, "/healthz", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rr.Code)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "sqlite database is busy") {
		t.Fatalf("expected DB error in logs, got: %s", logs)
	}
	if strings.Contains(logs, secret) {
		t.Fatalf("logs leaked secret: %s", logs)
	}
}

// End-to-end check against SQLiteStore covering quota, key abuse, and usage_flush_stale.
func TestEvaluatorSQLiteEndToEnd(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "eval.db")
	store, err := cloud.Open(dbPath, testEncKey)
	if err != nil {
		t.Fatalf("cloud.Open: %v", err)
	}
	defer store.Close()

	u, err := store.CreateUser(ctx, 8110, "sqlite-eval-user", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	_, key, err := store.CreateAPIKey(ctx, u.ID, "prod-key")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	srvRec, err := store.CreateServer(ctx, u.ID, &cloud.Server{Name: "github", URL: "https://public.example.com"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	if err := store.RecordUsage(ctx, u.ID, srvRec.ID, now, 10000, 0, 0, 500); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if err := store.RecordKeyUsage(ctx, key.ID, u.ID, now, cloud.KeyUsageDelta{
		RateLimited: alerts.KeyRateLimitedThreshold,
		WrongTenant: alerts.KeyWrongTenantThreshold,
	}); err != nil {
		t.Fatalf("RecordKeyUsage: %v", err)
	}

	const secret = "sqlite-eval-secret"
	gw, _ := newFakeHealthGateway(t, secret, gatewayHealthSnapshot{
		AsOf:           now.Format(time.RFC3339),
		TenantBackends: 1,
		Servers: []gatewayServerHealth{
			{UserID: u.ID, ServerID: srvRec.ID, Server: "github", Breaker: alerts.BreakerClosed, Requests5m: 25},
		},
	})

	s := NewServer(store, Options{
		Now:                func() time.Time { return now },
		GatewayHealthURL:   gw.URL + "/admin/tenants/health",
		TenantReloadSecret: secret,
		PruneInterval:      -1,
		AlertInterval:      -1,
	})

	// Tick 1: quota_100 firing, quota_80 suppressed, key_rate_limited firing, key_wrong_tenant firing (operator).
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}

	all, err := store.AlertsAll(ctx, "", "", time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll: %v", err)
	}
	byRule := map[string]*cloud.Alert{}
	for _, a := range all {
		byRule[a.Rule] = a
	}
	if byRule[string(alerts.RuleQuota100)] == nil || byRule[string(alerts.RuleQuota100)].State != string(alerts.StateFiring) {
		t.Fatalf("expected firing quota_100, got %+v", byRule[string(alerts.RuleQuota100)])
	}
	if byRule[string(alerts.RuleQuota80)] == nil || byRule[string(alerts.RuleQuota80)].State != string(alerts.StateSuppressed) {
		t.Fatalf("expected suppressed quota_80, got %+v", byRule[string(alerts.RuleQuota80)])
	}
	if byRule[string(alerts.RuleKeyRateLimited)] == nil || byRule[string(alerts.RuleKeyRateLimited)].Scope != string(alerts.ScopeTenant) {
		t.Fatalf("expected tenant key_rate_limited, got %+v", byRule[string(alerts.RuleKeyRateLimited)])
	}
	if byRule[string(alerts.RuleKeyWrongTenant)] == nil || byRule[string(alerts.RuleKeyWrongTenant)].Scope != string(alerts.ScopeOperator) {
		t.Fatalf("expected operator key_wrong_tenant, got %+v", byRule[string(alerts.RuleKeyWrongTenant)])
	}

	// Advance 16 minutes with traffic (requests_5m=25) and no new usage_daily writes -> usage_flush_stale fires!
	now = now.Add(16 * time.Minute)
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 2 (stale): %v", err)
	}
	all, err = store.AlertsAll(ctx, string(alerts.ScopeOperator), string(alerts.StateFiring), time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll stale: %v", err)
	}
	foundStale := false
	for _, a := range all {
		if a.Rule == string(alerts.RuleUsageFlushStale) && a.Subject == alerts.SubjectGateway {
			foundStale = true
		}
	}
	if !foundStale {
		t.Fatalf("expected usage_flush_stale firing after 16m without writes, got %+v", all)
	}

	// Record a usage write -> next tick resolves usage_flush_stale.
	now = now.Add(time.Minute)
	if err := store.RecordUsage(ctx, u.ID, srvRec.ID, now, 1, 0, 0, 5); err != nil {
		t.Fatalf("RecordUsage recovery: %v", err)
	}
	if err := s.tick(ctx); err != nil {
		t.Fatalf("tick 3 (recover): %v", err)
	}
	staleAlerts, err := store.AlertsAll(ctx, string(alerts.ScopeOperator), string(alerts.StateResolved), time.Time{}, 0)
	if err != nil {
		t.Fatalf("AlertsAll resolved: %v", err)
	}
	foundResolved := false
	for _, a := range staleAlerts {
		if a.Rule == string(alerts.RuleUsageFlushStale) && a.ResolvedAt != nil {
			foundResolved = true
		}
	}
	if !foundResolved {
		t.Fatalf("expected usage_flush_stale resolved after usage write, got %+v", staleAlerts)
	}
}
