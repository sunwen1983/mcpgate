package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

const (
	defaultAlertInterval = alerts.DefaultEvalInterval
	alertHealthTimeout   = 2 * time.Second
	operatorEnvChannel   = "operator_env"
)

type alertNaturalKey struct {
	rule, userID, subject, periodKey string
}

// alertEvaluator runs the control-plane alert evaluation loop (spec §4.2
// steps 1-5, §5.2). It gathers a read-only snapshot, calls the pure rule engine
// alerts.Evaluate, reconciles results into alert_state, queues pending rows in
// alert_deliveries on transitions and re-notify cooldowns, and drains due
// deliveries sequentially via alertDeliverer. Retention pruning is owned solely
// by the D0 usagePruner per OQ-18.
type alertEvaluator struct {
	store       cloud.Store
	logger      *slog.Logger
	now         func() time.Time
	interval    time.Duration
	fetchHealth func(context.Context) *gatewayHealthSnapshot
	deliverer   *alertDeliverer

	mu     sync.Mutex
	seeded bool
	state  alerts.State

	started atomic.Int64
	onStart func() // optional test hook invoked when start launches a goroutine
}

func newAlertEvaluator(
	store cloud.Store,
	logger *slog.Logger,
	now func() time.Time,
	interval time.Duration,
	fetchHealth func(context.Context) *gatewayHealthSnapshot,
	deliverer *alertDeliverer,
) *alertEvaluator {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if now == nil {
		now = time.Now
	}
	if interval == 0 {
		interval = defaultAlertInterval
	}
	if fetchHealth == nil {
		fetchHealth = func(context.Context) *gatewayHealthSnapshot { return nil }
	}
	return &alertEvaluator{
		store:       store,
		logger:      logger,
		now:         now,
		interval:    interval,
		fetchHealth: fetchHealth,
		deliverer:   deliverer,
	}
}

func (e *alertEvaluator) startedCount() int64 {
	return e.started.Load()
}

// tick executes one evaluation cycle (§4.2 steps 1-4): gather read-only inputs,
// run the pure alerts.Evaluate engine, and reconcile desired alerts against
// alert_state (queueing pending alert_deliveries rows on transitions).
func (e *alertEvaluator) tick(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now().UTC()
	monthKey := now.Format("2006-01")

	// Step 1: Gather (read-only).
	existingAlerts, err := e.store.AlertsAll(ctx, "", "", time.Time{}, 0)
	if err != nil {
		e.logger.Warn("alert evaluation gather failed", "source", "alert_state", "error", err)
		return err
	}

	if !e.seeded {
		e.state = alerts.SeedState(toExistingAlerts(existingAlerts))
		e.seeded = true
	}

	usageByUser, err := e.store.MonthUsageAllUsers(ctx, now)
	if err != nil {
		e.logger.Warn("alert evaluation gather failed", "source", "usage_daily", "error", err)
		return err
	}

	allUsers, err := e.store.AllUsers(ctx)
	if err != nil {
		e.logger.Warn("alert evaluation gather failed", "source", "users", "error", err)
		return err
	}
	quotaByUser := make(map[string]int64, len(allUsers))
	for _, u := range allUsers {
		quotaByUser[u.ID] = cloud.PlanFor(u.Plan).MonthlyCallQuota
	}

	abuseRows, err := e.store.KeyAbuseCandidates(ctx, now, alerts.KeyRateLimitedThreshold, alerts.KeyWrongTenantThreshold)
	if err != nil {
		e.logger.Warn("alert evaluation gather failed", "source", "key_usage_daily", "error", err)
		return err
	}

	healthSnap := e.fetchHealth(ctx)

	quota80Notified := make(map[string]bool)
	for _, a := range existingAlerts {
		if a.Rule == string(alerts.RuleQuota80) && a.PeriodKey == monthKey && a.LastNotifiedAt != nil {
			quota80Notified[a.UserID] = true
		}
	}

	snap := alerts.Snapshot{
		Quotas:             make([]alerts.UserQuota, 0, len(usageByUser)),
		GatewayUnreachable: healthSnap == nil,
		Keys:               make([]alerts.KeyUsage, 0, len(abuseRows)),
	}
	for uid, used := range usageByUser {
		snap.TotalUsageCalls += used
		snap.Quotas = append(snap.Quotas, alerts.UserQuota{
			UserID:          uid,
			Used:            used,
			Quota:           quotaByUser[uid],
			Quota80Notified: quota80Notified[uid],
		})
	}
	if healthSnap != nil {
		snap.Servers = make([]alerts.ServerHealth, 0, len(healthSnap.Servers))
		for _, srv := range healthSnap.Servers {
			snap.Servers = append(snap.Servers, alerts.ServerHealth{
				UserID:      srv.UserID,
				ServerID:    srv.ServerID,
				Server:      srv.Server,
				Breaker:     srv.Breaker,
				Requests5m:  srv.Requests5m,
				Errors5xx5m: srv.Errors5xx5m,
			})
		}
	}
	for _, r := range abuseRows {
		snap.Keys = append(snap.Keys, alerts.KeyUsage{
			KeyID:       r.KeyID,
			UserID:      r.UserID,
			RateLimited: r.RateLimited,
			WrongTenant: r.WrongTenant,
		})
	}

	seenChannels := make(map[string]struct{})
	for _, a := range existingAlerts {
		if a.Rule != string(alerts.RuleChannelFailing) || a.State != string(alerts.StateFiring) || a.Subject == "" {
			continue
		}
		if _, done := seenChannels[a.Subject]; done {
			continue
		}
		seenChannels[a.Subject] = struct{}{}
		ch, err := e.store.AlertChannelByID(ctx, a.Subject)
		if err != nil {
			if errors.Is(err, cloud.ErrNotFound) {
				continue
			}
			e.logger.Warn("alert evaluation gather failed", "source", "alert_channels", "error", err)
			return err
		}
		snap.Channels = append(snap.Channels, alerts.ChannelHealth{
			ChannelID:           ch.ID,
			UserID:              ch.UserID,
			URLHost:             ch.URLHost,
			Enabled:             ch.Enabled,
			ConsecutiveFailures: ch.ConsecutiveFailures,
		})
	}

	// Step 2: Evaluate (pure rule engine).
	desired, nextState := alerts.Evaluate(snap, e.state, now)

	// Step 3: Reconcile against alert_state and queue pending deliveries on transitions.
	existingByKey := make(map[alertNaturalKey]*cloud.Alert, len(existingAlerts))
	for _, a := range existingAlerts {
		nk := alertNaturalKey{
			rule:      a.Rule,
			userID:    a.UserID,
			subject:   a.Subject,
			periodKey: a.PeriodKey,
		}
		existingByKey[nk] = a
	}

	desiredByKey := make(map[alertNaturalKey]struct{}, len(desired))
	for _, d := range desired {
		nk := alertNaturalKey{
			rule:      string(d.Rule),
			userID:    d.UserID,
			subject:   d.Subject,
			periodKey: d.PeriodKey,
		}
		desiredByKey[nk] = struct{}{}

		ex, exists := existingByKey[nk]
		wasFiring := exists && ex.State == string(alerts.StateFiring)

		firstFired := now
		if exists && !ex.FirstFiredAt.IsZero() {
			firstFired = ex.FirstFiredAt
		}
		saved, err := e.store.UpsertAlert(ctx, &cloud.Alert{
			Scope:           string(d.Scope),
			UserID:          d.UserID,
			Rule:            string(d.Rule),
			Subject:         d.Subject,
			PeriodKey:       d.PeriodKey,
			State:           string(d.State),
			Value:           d.Value,
			Threshold:       d.Threshold,
			ConsecutiveHits: d.ConsecutiveHits,
			ConsecutiveOK:   d.ConsecutiveOK,
			FirstFiredAt:    firstFired,
			LastSeenAt:      now,
		})
		if err != nil {
			e.seeded = false
			e.logger.Warn("alert reconcile upsert failed", "rule", string(d.Rule), "error", err)
			return err
		}

		if d.State == alerts.StateFiring && !wasFiring {
			e.queueDeliveries(ctx, saved, "firing", now)
		} else if d.State == alerts.StateFiring && wasFiring {
			e.maybeQueueRenotify(ctx, saved, now)
		}
	}

	seenServers := make(map[string]struct{}, len(snap.Servers))
	for _, srv := range snap.Servers {
		if srv.ServerID != "" {
			seenServers[srv.ServerID] = struct{}{}
		}
	}

	for _, ex := range existingAlerts {
		if ex.State != string(alerts.StateFiring) {
			continue
		}
		nk := alertNaturalKey{
			rule:      ex.Rule,
			userID:    ex.UserID,
			subject:   ex.Subject,
			periodKey: ex.PeriodKey,
		}
		if _, ok := desiredByKey[nk]; ok {
			continue
		}

		resolvedAt := now
		consecOK := ex.ConsecutiveOK + 1
		spec, hasSpec := alerts.Spec(alerts.RuleID(ex.Rule))
		if hasSpec && spec.ResolveTicks > consecOK {
			consecOK = spec.ResolveTicks
		}

		resolved, err := e.store.UpsertAlert(ctx, &cloud.Alert{
			Scope:           ex.Scope,
			UserID:          ex.UserID,
			Rule:            ex.Rule,
			Subject:         ex.Subject,
			PeriodKey:       ex.PeriodKey,
			State:           string(alerts.StateResolved),
			Value:           ex.Value,
			Threshold:       ex.Threshold,
			ConsecutiveHits: ex.ConsecutiveHits,
			ConsecutiveOK:   consecOK,
			FirstFiredAt:    ex.FirstFiredAt,
			LastSeenAt:      now,
			ResolvedAt:      &resolvedAt,
		})
		if err != nil {
			e.seeded = false
			e.logger.Warn("alert reconcile resolve failed", "rule", ex.Rule, "error", err)
			return err
		}

		// Queue resolved notification for genuine episode recoveries only
		// (period rollovers and deleted-server resolutions do not notify per §4.1, §5.7).
		if hasSpec && spec.PeriodKind == alerts.PeriodEpisode && !isDeletedServerResolution(alerts.RuleID(ex.Rule), ex.Subject, snap.GatewayUnreachable, seenServers) {
			e.queueDeliveries(ctx, resolved, "resolved", now)
		}
	}

	e.state = nextState

	// Step 5: Deliver due queued notifications (bounded per tick; errors logged, never fail tick).
	if e.deliverer != nil {
		e.deliverer.deliverDue(ctx, now, &e.state)
	}
	return nil
}

func (e *alertEvaluator) maybeQueueRenotify(ctx context.Context, alert *cloud.Alert, now time.Time) {
	spec, ok := alerts.Spec(alerts.RuleID(alert.Rule))
	if !ok || spec.RenotifyInterval <= 0 || alert.LastNotifiedAt == nil {
		return
	}
	if alert.LastNotifiedAt.Add(spec.RenotifyInterval).After(now) {
		return
	}
	deliveries, err := e.store.AlertDeliveriesForAlert(ctx, alert.ID)
	if err != nil {
		e.logger.Warn("alert renotify delivery lookup failed", "alert_id", alert.ID, "rule", alert.Rule, "error", err)
		return
	}
	for _, d := range deliveries {
		if d.Event != "firing" {
			continue
		}
		if d.Status == "pending" {
			return
		}
		if d.CreatedAt.Add(spec.RenotifyInterval).After(now) {
			return
		}
	}
	e.queueDeliveries(ctx, alert, "firing", now)
}

func toExistingAlerts(rows []*cloud.Alert) []alerts.ExistingAlert {
	out := make([]alerts.ExistingAlert, 0, len(rows))
	for _, a := range rows {
		out = append(out, alerts.ExistingAlert{
			Rule:            alerts.RuleID(a.Rule),
			UserID:          a.UserID,
			Subject:         a.Subject,
			PeriodKey:       a.PeriodKey,
			State:           alerts.AlertState(a.State),
			Value:           a.Value,
			Threshold:       a.Threshold,
			ConsecutiveHits: a.ConsecutiveHits,
			ConsecutiveOK:   a.ConsecutiveOK,
			Notified:        a.LastNotifiedAt != nil,
		})
	}
	return out
}

func isDeletedServerResolution(rule alerts.RuleID, subject string, gatewayUnreachable bool, seenServers map[string]struct{}) bool {
	if gatewayUnreachable {
		return false
	}
	switch rule {
	case alerts.RuleBackendDown, alerts.RuleBackendDegraded, alerts.RuleServer5xxRate:
		_, ok := seenServers[subject]
		return !ok
	default:
		return false
	}
}

func (e *alertEvaluator) queueDeliveries(ctx context.Context, alert *cloud.Alert, event string, now time.Time) {
	spec, ok := alerts.Spec(alerts.RuleID(alert.Rule))
	if !ok {
		return
	}

	if spec.TenantWebhook && alert.UserID != "" {
		ch, err := e.store.AlertChannelForUser(ctx, alert.UserID)
		if err != nil {
			if !errors.Is(err, cloud.ErrNotFound) {
				e.logger.Warn("alert delivery channel lookup failed", "alert_id", alert.ID, "rule", alert.Rule, "error", err)
			}
		} else if ch != nil && ch.Enabled {
			if _, err := e.store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
				AlertID:       alert.ID,
				Channel:       ch.ID,
				Event:         event,
				Status:        "pending",
				Attempt:       0,
				NextAttemptAt: now,
				CreatedAt:     now,
				UpdatedAt:     now,
			}); err != nil {
				e.logger.Warn("alert delivery enqueue failed", "alert_id", alert.ID, "channel", ch.ID, "event", event, "error", err)
			}
		}
	}

	if spec.OperatorWebhook == alerts.OperatorWebhookImmediate {
		if _, err := e.store.CreateAlertDelivery(ctx, &cloud.AlertDelivery{
			AlertID:       alert.ID,
			Channel:       operatorEnvChannel,
			Event:         event,
			Status:        "pending",
			Attempt:       0,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			e.logger.Warn("operator alert delivery enqueue failed", "alert_id", alert.ID, "event", event, "error", err)
		}
	}
}

// start launches the background alert evaluation ticker until ctx or the
// returned stop function is invoked. When interval < 0, no goroutine is
// started. The returned stop function is safe to call multiple times.
func (e *alertEvaluator) start(ctx context.Context) func() {
	if e.interval < 0 {
		return func() {}
	}
	e.started.Add(1)
	if e.onStart != nil {
		e.onStart()
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if runCtx.Err() != nil {
			return
		}
		_ = e.tick(runCtx)

		ticker := time.NewTicker(e.interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_ = e.tick(runCtx)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

// tick runs a single alert evaluation cycle using s.now(). Exposed for tests
// using a fake clock without waiting on the ticker.
func (s *Server) tick(ctx context.Context) error {
	return s.evaluator.tick(ctx)
}

// StartEvaluator starts the background alert evaluator loop. The returned
// function stops the loop and waits for it to exit; it is safe to call
// multiple times.
func (s *Server) StartEvaluator(ctx context.Context) func() {
	return s.evaluator.start(ctx)
}

// StartBackground starts the control plane's background loops (the D0 daily
// usage pruner and the D11 alert evaluator). The returned function stops both
// loops and waits for their goroutines to exit; it is safe to call multiple
// times.
func (s *Server) StartBackground(ctx context.Context) func() {
	stopPruner := s.StartPruner(ctx)
	stopEval := s.StartEvaluator(ctx)
	var once sync.Once
	return func() {
		once.Do(func() {
			stopEval()
			stopPruner()
		})
	}
}
