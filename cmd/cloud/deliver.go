package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

const (
	deliveryPerTickCap     = 50
	tenantDailyDeliveryCap = 20
	maxDeliveryAttempts    = 4
)

// deliveryBackoffs defines retry delays after failed attempts 1, 2, and 3
// (spec §4.5). Failure on attempt 4 marks the delivery terminally failed.
var deliveryBackoffs = [...]time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	30 * time.Minute,
}

// alertDeliverer implements evaluator step 5 (spec §4.2, §4.4, §4.5, §4.6):
// draining due alert_deliveries sequentially with retry/backoff, routing
// enforcement, per-tenant daily cap, channel health tracking + auto-disable,
// and operator env webhook / structured WARN fallback.
type alertDeliverer struct {
	store                 cloud.Store
	sender                *webhookSender
	logger                *slog.Logger
	publicBaseURL         string
	operatorWebhookURL    string
	operatorWebhookFormat string
}

func newAlertDeliverer(
	store cloud.Store,
	sender *webhookSender,
	logger *slog.Logger,
	publicBaseURL string,
	operatorWebhookURL string,
	operatorWebhookFormat string,
) *alertDeliverer {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	opFmt := strings.ToLower(strings.TrimSpace(operatorWebhookFormat))
	if opFmt == "" {
		opFmt = "json"
	}
	return &alertDeliverer{
		store:                 store,
		sender:                sender,
		logger:                logger,
		publicBaseURL:         strings.TrimRight(strings.TrimSpace(publicBaseURL), "/"),
		operatorWebhookURL:    strings.TrimSpace(operatorWebhookURL),
		operatorWebhookFormat: opFmt,
	}
}

// deliverDue drains at most deliveryPerTickCap due outbox rows sequentially.
// Errors are logged and never propagated to fail or crash the evaluator loop.
func (d *alertDeliverer) deliverDue(ctx context.Context, now time.Time, evalState *alerts.State) {
	if d == nil || d.store == nil || d.sender == nil {
		return
	}
	now = now.UTC()
	due, err := d.store.DueAlertDeliveries(ctx, now, deliveryPerTickCap)
	if err != nil {
		d.logger.Warn("alert delivery outbox fetch failed", "error", err)
		return
	}
	if len(due) == 0 {
		return
	}

	todayKey := now.Format("2006-01-02")
	tenantDailyCount := make(map[string]int)

	for _, row := range due {
		if ctx.Err() != nil {
			return
		}
		d.processDelivery(ctx, row, now, todayKey, tenantDailyCount, evalState)
	}
}

func (d *alertDeliverer) suppressDelivery(ctx context.Context, row *cloud.AlertDelivery, now time.Time) {
	row.Status = "suppressed"
	row.UpdatedAt = now
	if err := d.store.UpdateAlertDelivery(ctx, row); err != nil {
		d.logger.Warn("alert delivery suppress update failed", "delivery_id", row.ID, "alert_id", row.AlertID, "error", err)
	}
}

func (d *alertDeliverer) processDelivery(
	ctx context.Context,
	row *cloud.AlertDelivery,
	now time.Time,
	todayKey string,
	tenantDailyCount map[string]int,
	evalState *alerts.State,
) {
	alert, err := d.store.AlertByID(ctx, row.AlertID)
	if err != nil {
		if errors.Is(err, cloud.ErrNotFound) {
			d.logger.Warn("alert delivery suppressed: alert not found", "delivery_id", row.ID, "alert_id", row.AlertID)
			d.suppressDelivery(ctx, row, now)
			return
		}
		d.logger.Warn("alert delivery alert lookup failed", "delivery_id", row.ID, "alert_id", row.AlertID, "error", err)
		return
	}

	spec, ok := alerts.Spec(alerts.RuleID(alert.Rule))
	if !ok {
		d.logger.Warn("alert delivery suppressed: unknown rule", "delivery_id", row.ID, "alert_id", alert.ID, "rule", alert.Rule)
		d.suppressDelivery(ctx, row, now)
		return
	}

	isOperator := row.Channel == operatorEnvChannel

	// Send-time routing guard (§4.6): never trust the queue alone.
	if isOperator {
		if spec.OperatorWebhook != alerts.OperatorWebhookImmediate {
			d.logger.Warn("alert delivery suppressed by routing guard",
				"delivery_id", row.ID,
				"alert_id", alert.ID,
				"rule", alert.Rule,
				"scope", alert.Scope,
				"channel", operatorEnvChannel,
			)
			d.suppressDelivery(ctx, row, now)
			return
		}
	} else {
		if alert.Scope != string(alerts.ScopeTenant) ||
			spec.Scope != alerts.ScopeTenant ||
			!spec.TenantWebhook ||
			alert.UserID == "" {
			d.logger.Warn("alert delivery suppressed by routing guard",
				"delivery_id", row.ID,
				"alert_id", alert.ID,
				"rule", alert.Rule,
				"scope", alert.Scope,
				"channel", row.Channel,
			)
			d.suppressDelivery(ctx, row, now)
			return
		}
	}

	// Resolved notifications are sent only if a firing notification was actually delivered (§4.5).
	if row.Event == "resolved" {
		allowed, err := d.canSendResolved(ctx, alert, row.Channel)
		if err != nil {
			d.logger.Warn("alert delivery prior firing lookup failed", "delivery_id", row.ID, "alert_id", alert.ID, "error", err)
			return
		}
		if !allowed {
			d.suppressDelivery(ctx, row, now)
			return
		}
	}

	var targetCh *cloud.AlertChannel
	var tenantCh *cloud.AlertChannel
	needsCapSlot := false

	if isOperator {
		if d.operatorWebhookURL == "" {
			// Operator webhook unset: emit structured WARN log line (§4.4) and suppress.
			d.logger.Warn("operator alert",
				"rule", alert.Rule,
				"scope", alert.Scope,
				"subject", alert.Subject,
				"event", row.Event,
				"alert_id", alert.ID,
				"value", alert.Value,
				"threshold", alert.Threshold,
				"period", alert.PeriodKey,
			)
			d.suppressDelivery(ctx, row, now)
			return
		}
		targetCh = &cloud.AlertChannel{
			ID:      operatorEnvChannel,
			Kind:    "webhook",
			Format:  d.operatorWebhookFormat,
			URL:     d.operatorWebhookURL,
			Secret:  "",
			Enabled: true,
		}
	} else {
		ch, err := d.store.AlertChannelByID(ctx, row.Channel)
		if err != nil {
			if errors.Is(err, cloud.ErrNotFound) {
				d.logger.Warn("alert delivery suppressed: channel not found", "delivery_id", row.ID, "alert_id", alert.ID, "channel_id", row.Channel)
				d.suppressDelivery(ctx, row, now)
				return
			}
			d.logger.Warn("alert delivery channel lookup failed", "delivery_id", row.ID, "alert_id", alert.ID, "channel_id", row.Channel, "error", err)
			return
		}
		if ch.UserID != alert.UserID {
			d.logger.Warn("alert delivery suppressed by routing guard: channel user mismatch",
				"delivery_id", row.ID,
				"alert_id", alert.ID,
				"channel_id", ch.ID,
			)
			d.suppressDelivery(ctx, row, now)
			return
		}
		if !ch.Enabled {
			d.suppressDelivery(ctx, row, now)
			return
		}

		// Per-tenant daily cap (§4.5): max 20 webhook notifications per UTC day.
		// Retries of a delivery already attempted today were already counted on attempt 1.
		needsCapSlot = row.Attempt == 0 || row.UpdatedAt.UTC().Format("2006-01-02") != todayKey
		if needsCapSlot {
			used, cached := tenantDailyCount[alert.UserID]
			if !cached {
				used, err = d.store.CountTenantDeliveriesDay(ctx, alert.UserID, now)
				if err != nil {
					d.logger.Warn("alert delivery daily cap count failed", "delivery_id", row.ID, "user_id", alert.UserID, "error", err)
					return
				}
				tenantDailyCount[alert.UserID] = used
			}
			if used >= tenantDailyDeliveryCap {
				d.logger.Warn("alert delivery suppressed: tenant daily cap reached",
					"delivery_id", row.ID,
					"alert_id", alert.ID,
					"user_id", alert.UserID,
					"rule", alert.Rule,
				)
				d.suppressDelivery(ctx, row, now)
				return
			}
		}

		tenantCh = ch
		targetCh = ch
	}

	payload := d.buildPayload(ctx, alert, row.Event, isOperator)
	res := d.sender.Send(ctx, targetCh, row.ID, payload)

	if !isOperator && needsCapSlot {
		tenantDailyCount[alert.UserID]++
	}

	row.Attempt++
	row.HTTPStatus = res.HTTPStatus
	row.UpdatedAt = now

	if res.Delivered {
		row.Status = "delivered"
		row.ErrorClass = ""
		if err := d.store.UpdateAlertDelivery(ctx, row); err != nil {
			d.logger.Warn("alert delivery update failed", "delivery_id", row.ID, "alert_id", alert.ID, "error", err)
		}

		if row.Event == "firing" {
			notifiedAt := now
			updated := *alert
			updated.LastNotifiedAt = &notifiedAt
			if _, err := d.store.UpsertAlert(ctx, &updated); err != nil {
				d.logger.Warn("alert last_notified_at update failed", "alert_id", alert.ID, "rule", alert.Rule, "error", err)
			}
		}

		if tenantCh != nil {
			lastSuccess := now
			tenantCh.ConsecutiveFailures = 0
			tenantCh.LastSuccessAt = &lastSuccess
			tenantCh.UpdatedAt = now
			if _, err := d.store.UpsertAlertChannel(ctx, tenantCh); err != nil {
				d.logger.Warn("alert channel health reset failed", "channel_id", tenantCh.ID, "user_id", tenantCh.UserID, "error", err)
			}
		}
		return
	}

	// Delivery failed: schedule retry with 1m/5m/30m backoff, or mark failed after 4th attempt.
	row.ErrorClass = res.ErrorClass
	if row.Attempt >= maxDeliveryAttempts {
		row.Status = "failed"
	} else {
		row.Status = "pending"
		row.NextAttemptAt = now.Add(deliveryBackoffs[row.Attempt-1])
	}
	if err := d.store.UpdateAlertDelivery(ctx, row); err != nil {
		d.logger.Warn("alert delivery failure update failed", "delivery_id", row.ID, "alert_id", alert.ID, "error", err)
	}

	// Never log webhook URLs or signing secrets.
	if isOperator {
		d.logger.Warn("operator alert delivery failed",
			"delivery_id", row.ID,
			"alert_id", alert.ID,
			"rule", alert.Rule,
			"event", row.Event,
			"attempt", row.Attempt,
			"status", row.Status,
			"http_status", row.HTTPStatus,
			"error_class", row.ErrorClass,
		)
	} else {
		d.logger.Warn("alert delivery failed",
			"delivery_id", row.ID,
			"alert_id", alert.ID,
			"user_id", alert.UserID,
			"channel_id", tenantCh.ID,
			"url_host", tenantCh.URLHost,
			"rule", alert.Rule,
			"event", row.Event,
			"attempt", row.Attempt,
			"status", row.Status,
			"http_status", row.HTTPStatus,
			"error_class", row.ErrorClass,
		)
	}

	if tenantCh != nil {
		lastFailure := now
		tenantCh.ConsecutiveFailures++
		tenantCh.LastFailureAt = &lastFailure
		tenantCh.UpdatedAt = now
		shouldFireChannelFailing := false
		if tenantCh.ConsecutiveFailures >= alerts.ChannelFailingThreshold {
			tenantCh.Enabled = false
			shouldFireChannelFailing = true
		}
		if _, err := d.store.UpsertAlertChannel(ctx, tenantCh); err != nil {
			d.logger.Warn("alert channel failure update failed", "channel_id", tenantCh.ID, "user_id", tenantCh.UserID, "error", err)
		}
		if shouldFireChannelFailing {
			d.recordChannelFailing(ctx, tenantCh, now, evalState)
		}
	}
}

func (d *alertDeliverer) canSendResolved(ctx context.Context, alert *cloud.Alert, channel string) (bool, error) {
	deliveries, err := d.store.AlertDeliveriesForAlert(ctx, alert.ID)
	if err != nil {
		return false, err
	}
	sawFiring := false
	for _, prev := range deliveries {
		if prev.Channel != channel || prev.Event != "firing" {
			continue
		}
		sawFiring = true
		if prev.Status == "delivered" || prev.Status == "sent" {
			return true, nil
		}
	}
	if !sawFiring && alert.LastNotifiedAt != nil {
		return true, nil
	}
	return false, nil
}

func (d *alertDeliverer) buildPayload(ctx context.Context, alert *cloud.Alert, event string, isOperator bool) webhookPayload {
	var dashboardURL string
	if d.publicBaseURL != "" {
		dashboardURL = d.publicBaseURL + "/dashboard"
	}
	var resolvedAt *time.Time
	if event == "resolved" && alert.ResolvedAt != nil {
		t := alert.ResolvedAt.UTC()
		resolvedAt = &t
	}

	var githubLogin string
	if isOperator && alert.UserID != "" {
		if u, err := d.store.UserByID(ctx, alert.UserID); err == nil && u != nil {
			githubLogin = u.GitHubLogin
		}
	}

	return webhookPayload{
		Version:      webhookPayloadVersion,
		ID:           alert.ID,
		Event:        event,
		Rule:         alert.Rule,
		Scope:        alert.Scope,
		UserID:       alert.UserID,
		GitHubLogin:  githubLogin,
		Subject:      alert.Subject,
		SubjectLabel: d.resolvePayloadSubjectLabel(ctx, alert),
		Value:        alert.Value,
		Threshold:    alert.Threshold,
		Period:       alert.PeriodKey,
		FiredAt:      alert.FirstFiredAt.UTC(),
		ResolvedAt:   resolvedAt,
		DashboardURL: dashboardURL,
	}
}

// resolvePayloadSubjectLabel produces a safe human-readable label for webhook
// payloads (spec §4.4): never backend URLs, credentials, or key prefixes/hashes.
func (d *alertDeliverer) resolvePayloadSubjectLabel(ctx context.Context, alert *cloud.Alert) string {
	switch alerts.RuleID(alert.Rule) {
	case alerts.RuleQuota80, alerts.RuleQuota100:
		return "monthly quota"
	case alerts.RuleBackendDown, alerts.RuleBackendDegraded, alerts.RuleServer5xxRate:
		if alert.UserID != "" {
			if servers, err := d.store.ServersForUser(ctx, alert.UserID); err == nil {
				for _, srv := range servers {
					if srv.ID == alert.Subject && srv.Name != "" {
						return srv.Name
					}
				}
			}
		}
		return alert.Subject
	case alerts.RuleKeyRateLimited, alerts.RuleKeyWrongTenant:
		if alert.UserID != "" {
			if keys, err := d.store.KeysForUser(ctx, alert.UserID); err == nil {
				for _, k := range keys {
					if k.ID == alert.Subject && k.Name != "" {
						return k.Name
					}
				}
			}
		}
		return alert.Subject
	case alerts.RuleUsageFlushStale:
		return "usage flush"
	case alerts.RuleChannelFailing:
		return "webhook channel"
	default:
		return alert.Subject
	}
}

// recordChannelFailing upserts a firing channel_failing tenant alert when a
// channel is auto-disabled after 10 consecutive failures and updates the
// evaluator's in-memory state so subsequent ticks preserve or resolve it cleanly
// via alerts.Evaluate.
func (d *alertDeliverer) recordChannelFailing(ctx context.Context, ch *cloud.AlertChannel, now time.Time, evalState *alerts.State) {
	existing, err := d.store.AlertsForUser(ctx, ch.UserID, time.Time{}, "all")
	if err != nil {
		d.logger.Warn("channel_failing lookup failed", "user_id", ch.UserID, "channel_id", ch.ID, "error", err)
		return
	}
	maxEp := 0
	var activePeriod string
	var firstFired time.Time
	for _, a := range existing {
		if a.Rule != string(alerts.RuleChannelFailing) || a.Subject != ch.ID {
			continue
		}
		if ep, ok := alerts.ParseEpisode(a.PeriodKey); ok && ep > maxEp {
			maxEp = ep
		}
		if a.State == string(alerts.StateFiring) {
			activePeriod = a.PeriodKey
			firstFired = a.FirstFiredAt
		}
	}

	ep := maxEp
	periodKey := activePeriod
	if periodKey == "" {
		ep = maxEp + 1
		periodKey = alerts.FormatEpisode(ep)
		firstFired = now
	}
	if firstFired.IsZero() {
		firstFired = now
	}

	if _, err := d.store.UpsertAlert(ctx, &cloud.Alert{
		Scope:           string(alerts.ScopeTenant),
		UserID:          ch.UserID,
		Rule:            string(alerts.RuleChannelFailing),
		Subject:         ch.ID,
		PeriodKey:       periodKey,
		State:           string(alerts.StateFiring),
		Value:           float64(ch.ConsecutiveFailures),
		Threshold:       float64(alerts.ChannelFailingThreshold),
		ConsecutiveHits: 1,
		ConsecutiveOK:   0,
		FirstFiredAt:    firstFired,
		LastSeenAt:      now,
	}); err != nil {
		d.logger.Warn("channel_failing upsert failed", "user_id", ch.UserID, "channel_id", ch.ID, "error", err)
		return
	}

	if evalState != nil {
		if evalState.Instances == nil {
			evalState.Instances = make(map[alerts.AlertKey]alerts.InstanceState)
		}
		label := ch.URLHost
		if label == "" {
			label = "webhook channel"
		}
		evalState.Instances[alerts.AlertKey{
			Rule:    alerts.RuleChannelFailing,
			UserID:  ch.UserID,
			Subject: ch.ID,
		}] = alerts.InstanceState{
			Episode:         ep,
			Active:          true,
			ActiveState:     alerts.StateFiring,
			ActivePeriodKey: periodKey,
			ConsecutiveHits: 1,
			ConsecutiveOK:   0,
			LastValue:       float64(ch.ConsecutiveFailures),
			LastThreshold:   float64(alerts.ChannelFailingThreshold),
			SubjectLabel:    label,
		}
	}
}
