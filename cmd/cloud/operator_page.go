package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"sort"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

const (
	operatorPruneJobName    = "prune_daily"
	operatorTop5xxServerCap = 10
)

var operatorTmpl = template.Must(template.New("operator").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Operator Dashboard — mcpgate Cloud</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; max-width: 1120px; margin: 2rem auto; padding: 0 1rem; color: #111; line-height: 1.5; }
  header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.75rem; border-bottom: 1px solid #ddd; padding-bottom: 1rem; margin-bottom: 1.5rem; }
  header nav { display: flex; gap: 1rem; align-items: center; }
  section { margin-bottom: 2.25rem; }
  h1 { font-size: 1.4rem; margin: 0; }
  h2 { font-size: 1.2rem; margin: 0 0 0.75rem; border-bottom: 1px solid #eee; padding-bottom: 0.35rem; }
  h3 { font-size: 1rem; margin: 1.1rem 0 0.4rem; }
  table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; }
  th, td { text-align: left; padding: 0.45rem 0.5rem; border-bottom: 1px solid #eee; font-size: 0.88rem; vertical-align: top; }
  th { background: #fafafa; font-weight: 600; }
  code { background: #f4f4f6; padding: 0.12rem 0.32rem; border-radius: 4px; font-size: 0.84rem; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0.85rem; }
  .card { border: 1px solid #ddd; border-radius: 6px; padding: 0.85rem 1rem; }
  .card-title { font-weight: 600; margin-bottom: 0.35rem; }
  .muted { color: #555; font-size: 0.84rem; }
  .badge { display: inline-block; padding: 0.1rem 0.45rem; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }
  .badge-ok, .badge-healthy, .badge-resolved, .badge-sent { background: #dcfce7; color: #166534; }
  .badge-warning, .badge-degraded, .badge-pending, .badge-suppressed { background: #fef3c7; color: #92400e; }
  .badge-exhausted, .badge-down, .badge-firing, .badge-failed { background: #fee2e2; color: #991b1b; }
  .badge-unknown, .badge-neutral { background: #e5e7eb; color: #374151; }
  .stat-row { display: flex; flex-wrap: wrap; gap: 1rem; margin-bottom: 0.5rem; font-size: 0.9rem; }
  a { color: #111; }
</style>
</head>
<body>
<header>
  <div>
    <h1>mcpgate Cloud — Operator</h1>
    <div class="muted">As of {{.Summary.AsOf}} &middot; Month {{.Summary.Month}} &middot; Day {{.Summary.Day}}</div>
  </div>
  <nav>
    <a href="/dashboard">Tenant dashboard</a>
    <a href="/auth/logout">Sign out</a>
  </nav>
</header>

<section id="summary">
  <h2>Summary</h2>
  <div class="cards">
    <div class="card">
      <div class="card-title">Users</div>
      <div>Total: <strong>{{.Summary.TotalUsersText}}</strong></div>
      <div>Active today: <strong>{{.Summary.ActiveUsersTodayText}}</strong></div>
      <div>Active month: <strong>{{.Summary.ActiveUsersMonthText}}</strong></div>
    </div>
    <div class="card">
      <div class="card-title">Tool Calls (<code>tools/call</code>)</div>
      <div>Today: <strong>{{.Summary.TotalCallsTodayText}}</strong></div>
      <div>Month: <strong>{{.Summary.TotalCallsMonthText}}</strong></div>
    </div>
    <div class="card">
      <div class="card-title">Quota Thresholds</div>
      <div>Users &ge; 80%: <strong>{{.Summary.UsersQuota80PlusText}}</strong></div>
      <div>Users &ge; 100%: <strong>{{.Summary.UsersQuota100PlusText}}</strong></div>
    </div>
    <div class="card">
      <div class="card-title">Gateway</div>
      <div>State: <span class="badge badge-{{.Summary.GatewayState}}">{{.Summary.GatewayState}}</span></div>
      <div>Tenant backends loaded: <strong>{{.Summary.TenantBackendsText}}</strong></div>
      <div>Breakers open now: <strong>{{.Summary.BreakersOpenText}}</strong></div>
      <div>Snapshot age: <strong>{{.Summary.SnapshotAgeText}}</strong></div>
    </div>
  </div>
</section>

<section id="tenants">
  <h2>Tenants table</h2>
  <div class="muted">Showing {{.Tenants.ShowingCount}} of {{.Tenants.TotalText}} tenants (page {{.Tenants.Page}} of {{.Tenants.TotalPages}}, sorted by month used desc).</div>
  {{if .Tenants.Rows}}
  <table>
    <thead>
      <tr>
        <th>User ID</th>
        <th>GitHub Login</th>
        <th>Created</th>
        <th>Plan</th>
        <th>Servers</th>
        <th>Active Keys</th>
        <th>Month Used</th>
        <th>% Quota</th>
        <th>Status</th>
        <th>Last Activity</th>
        <th>Firing Alerts</th>
      </tr>
    </thead>
    <tbody>
    {{range .Tenants.Rows}}
      <tr>
        <td><code>{{.UserID}}</code></td>
        <td>{{.GitHubLogin}}</td>
        <td>{{.CreatedText}}</td>
        <td>{{.Plan}}</td>
        <td>{{.ServersCount}}</td>
        <td>{{.ActiveKeysCount}}</td>
        <td>{{.MonthUsedText}}</td>
        <td>{{.PercentText}}</td>
        <td><span class="badge badge-{{.Status}}">{{.Status}}</span></td>
        <td>{{.LastActivityText}}</td>
        <td>{{.FiringAlertsCount}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No tenants registered yet.</p>
  {{end}}
</section>

<section id="quota-exhaustion">
  <h2>Quota exhaustion</h2>
  {{if .QuotaExhaustion}}
  <table>
    <thead>
      <tr>
        <th>User ID</th>
        <th>GitHub Login</th>
        <th>Month Used</th>
        <th>Quota</th>
        <th>% Quota</th>
        <th>Status</th>
        <th>Projected Exhaustion</th>
      </tr>
    </thead>
    <tbody>
    {{range .QuotaExhaustion}}
      <tr>
        <td><code>{{.UserID}}</code></td>
        <td>{{.GitHubLogin}}</td>
        <td>{{.MonthUsedText}}</td>
        <td>{{.QuotaText}}</td>
        <td>{{.PercentText}}</td>
        <td><span class="badge badge-{{.Status}}">{{.Status}}</span></td>
        <td>{{.ProjectedDateText}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No users at &ge; 80% monthly quota.</p>
  {{end}}
</section>

<section id="backend-health">
  <h2>Backend health</h2>
  <div class="stat-row">
    <span>Gateway: <span class="badge badge-{{.Health.State}}">{{.Health.State}}</span></span>
    <span>Healthy: <strong>{{.Health.HealthyCount}}</strong></span>
    <span>Degraded: <strong>{{.Health.DegradedCount}}</strong></span>
    <span>Down: <strong>{{.Health.DownCount}}</strong></span>
    <span>Unknown: <strong>{{.Health.UnknownCount}}</strong></span>
  </div>
  {{if .Health.GatewayUnknown}}
  <p class="muted">Gateway unreachable — backend health state is unknown.</p>
  {{else if .Health.Rows}}
  <table>
    <thead>
      <tr>
        <th>User ID</th>
        <th>Server</th>
        <th>Upstream Host</th>
        <th>State</th>
        <th>Breaker</th>
        <th>5xx (5m)</th>
        <th>Requests (5m)</th>
        <th>Last Success</th>
      </tr>
    </thead>
    <tbody>
    {{range .Health.Rows}}
      <tr>
        <td><code>{{.UserID}}</code></td>
        <td><code>{{.Server}}</code>{{if .IsDemo}} <span class="badge badge-neutral">demo</span>{{end}}</td>
        <td><code>{{.UpstreamHost}}</code></td>
        <td><span class="badge badge-{{.State}}">{{.State}}</span></td>
        <td>{{.Breaker}}</td>
        <td>{{.Errors5xx5mText}}</td>
        <td>{{.Requests5mText}}</td>
        <td>{{.LastSuccessText}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>All tenant backends are healthy.</p>
  {{end}}
</section>

<section id="error-rates">
  <h2>Error rates</h2>
  <div class="cards">
    <div class="card">
      <div class="card-title">Global 5xx Ratio (Last 5m)</div>
      <div><strong>{{.ErrorRates.Global5mText}}</strong></div>
    </div>
    <div class="card">
      <div class="card-title">Global 5xx Ratio (Last 1h)</div>
      <div class="muted">unavailable (gateway snapshot carries 5m window only)</div>
    </div>
  </div>

  <h3>Top 10 servers by 5xx (last 5m)</h3>
  {{if .ErrorRates.GatewayUnknown}}
  <p class="muted">Gateway unreachable — 5m server error data is unavailable.</p>
  {{else if .ErrorRates.TopServers}}
  <table>
    <thead>
      <tr>
        <th>User ID</th>
        <th>Server</th>
        <th>Upstream Host</th>
        <th>5xx (5m)</th>
        <th>Requests (5m)</th>
        <th>5xx % (5m)</th>
      </tr>
    </thead>
    <tbody>
    {{range .ErrorRates.TopServers}}
      <tr>
        <td><code>{{.UserID}}</code></td>
        <td><code>{{.Server}}</code></td>
        <td><code>{{.UpstreamHost}}</code></td>
        <td>{{.Errors5xx5mText}}</td>
        <td>{{.Requests5mText}}</td>
        <td>{{.RateText}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No server 5xx errors in the last 5 minutes.</p>
  {{end}}

  <h3>Month error % per tenant</h3>
  {{if .ErrorRates.TenantErrors}}
  <table>
    <thead>
      <tr>
        <th>User ID</th>
        <th>GitHub Login</th>
        <th>Month Calls</th>
        <th>Month Errors</th>
        <th>Month 5xx</th>
        <th>Error %</th>
      </tr>
    </thead>
    <tbody>
    {{range .ErrorRates.TenantErrors}}
      <tr>
        <td><code>{{.UserID}}</code></td>
        <td>{{.GitHubLogin}}</td>
        <td>{{.CallsText}}</td>
        <td>{{.ErrorsText}}</td>
        <td>{{.Http5xxText}}</td>
        <td>{{.ErrorRateText}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No tenant usage recorded this month.</p>
  {{end}}
</section>

<section id="key-abuse">
  <h2>Key abuse</h2>
  <div class="muted">Day: {{.Abuse.Day}} &middot; Thresholds: rate-limited &ge; {{.Abuse.RateLimitedThresholdText}} or wrong-tenant 403s &ge; {{.Abuse.WrongTenantThresholdText}}</div>
  {{if .Abuse.Rows}}
  <table>
    <thead>
      <tr>
        <th>User ID</th>
        <th>GitHub Login</th>
        <th>Key ID</th>
        <th>Key Name</th>
        <th>Rate Limited (Today)</th>
        <th>Wrong Tenant 403s (Today)</th>
      </tr>
    </thead>
    <tbody>
    {{range .Abuse.Rows}}
      <tr>
        <td><code>{{.UserID}}</code></td>
        <td>{{.GitHubLogin}}</td>
        <td><code>{{.KeyID}}</code></td>
        <td>{{.KeyName}}</td>
        <td>{{.RateLimitedText}}</td>
        <td>{{.WrongTenantText}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No key abuse candidates today.</p>
  {{end}}
</section>

<section id="alerts">
  <h2>Alerts</h2>
  <div class="stat-row">
    <span>Last 30 days: <strong>{{.Alerts.TotalCount}}</strong></span>
    <span>Firing: <strong>{{.Alerts.FiringCount}}</strong></span>
    <span>Channel failures (failed deliveries): <strong>{{.Alerts.FailedDeliveriesCount}}</strong></span>
  </div>
  {{if .Alerts.Rows}}
  <table>
    <thead>
      <tr>
        <th>Scope</th>
        <th>User ID</th>
        <th>Rule</th>
        <th>Subject</th>
        <th>State</th>
        <th>Value / Threshold</th>
        <th>First Fired</th>
        <th>Last Seen</th>
        <th>Resolved</th>
        <th>Delivery Status</th>
      </tr>
    </thead>
    <tbody>
    {{range .Alerts.Rows}}
      <tr>
        <td>{{.Scope}}</td>
        <td>{{if .UserID}}<code>{{.UserID}}</code>{{else}}—{{end}}</td>
        <td><code>{{.Rule}}</code></td>
        <td><code>{{.Subject}}</code></td>
        <td><span class="badge badge-{{.State}}">{{.State}}</span></td>
        <td>{{.ValueThresholdText}}</td>
        <td>{{.FirstFiredText}}</td>
        <td>{{.LastSeenText}}</td>
        <td>{{.ResolvedText}}</td>
        <td>{{if .DeliveryStatus}}<span class="badge badge-{{.DeliveryStatus}}">{{.DeliveryStatus}}</span>{{else}}—{{end}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No alerts in the last 30 days.</p>
  {{end}}
</section>

<section id="retention">
  <h2>Retention</h2>
  <table>
    <thead>
      <tr>
        <th>Metric</th>
        <th>Value</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><code>usage_daily</code> oldest day</td>
        <td>{{.Retention.OldestUsageDayText}}</td>
      </tr>
      <tr>
        <td><code>key_usage_daily</code> oldest day</td>
        <td>{{.Retention.OldestKeyUsageDayText}}</td>
      </tr>
      <tr>
        <td>Last prune run (<code>prune_daily</code>)</td>
        <td>{{.Retention.LastPruneRunText}}</td>
      </tr>
      <tr>
        <td>Last prune result</td>
        <td>{{.Retention.LastPruneResultText}}</td>
      </tr>
      <tr>
        <td>Rows pruned / detail</td>
        <td>{{.Retention.LastPruneDetailText}}</td>
      </tr>
    </tbody>
  </table>
</section>
</body>
</html>
`))

type operatorSummaryView struct {
	AsOf                  string
	Month                 string
	Day                   string
	TotalUsersText        string
	ActiveUsersTodayText  string
	ActiveUsersMonthText  string
	TotalCallsTodayText   string
	TotalCallsMonthText   string
	UsersQuota80PlusText  string
	UsersQuota100PlusText string
	TenantBackendsText    string
	BreakersOpenText      string
	GatewayState          string
	SnapshotAgeText       string
}

type operatorTenantRowView struct {
	UserID            string
	GitHubLogin       string
	CreatedText       string
	Plan              string
	ServersCount      int
	ActiveKeysCount   int
	MonthUsedText     string
	PercentText       string
	Status            string
	LastActivityText  string
	FiringAlertsCount int
}

type operatorTenantsSectionView struct {
	ShowingCount int
	TotalText    string
	Page         int
	TotalPages   int
	Rows         []operatorTenantRowView
}

type operatorQuotaExhaustionRowView struct {
	UserID            string
	GitHubLogin       string
	MonthUsedText     string
	QuotaText         string
	PercentText       string
	Status            string
	ProjectedDateText string
}

type operatorHealthRowView struct {
	UserID          string
	Server          string
	UpstreamHost    string
	State           string
	Breaker         string
	Requests5mText  string
	Errors5xx5mText string
	LastSuccessText string
	IsDemo          bool
}

type operatorHealthSectionView struct {
	State          string
	GatewayUnknown bool
	HealthyCount   int
	DegradedCount  int
	DownCount      int
	UnknownCount   int
	Rows           []operatorHealthRowView
}

type operatorTop5xxServerView struct {
	UserID          string
	Server          string
	UpstreamHost    string
	Errors5xx5mText string
	Requests5mText  string
	RateText        string
}

type operatorTenantErrorRowView struct {
	UserID        string
	GitHubLogin   string
	Calls         int
	Errors        int
	Http5xx       int
	ErrorRate     float64
	CallsText     string
	ErrorsText    string
	Http5xxText   string
	ErrorRateText string
}

type operatorErrorRatesSectionView struct {
	GatewayUnknown bool
	Global5mText   string
	TopServers     []operatorTop5xxServerView
	TenantErrors   []operatorTenantErrorRowView
}

type operatorAbuseRowView struct {
	UserID          string
	GitHubLogin     string
	KeyID           string
	KeyName         string
	RateLimitedText string
	WrongTenantText string
}

type operatorAbuseSectionView struct {
	Day                      string
	RateLimitedThresholdText string
	WrongTenantThresholdText string
	Rows                     []operatorAbuseRowView
}

type operatorAlertRowView struct {
	Scope              string
	UserID             string
	Rule               string
	Subject            string
	State              string
	ValueThresholdText string
	FirstFiredText     string
	LastSeenText       string
	ResolvedText       string
	DeliveryStatus     string
}

type operatorAlertsSectionView struct {
	TotalCount            int
	FiringCount           int
	FailedDeliveriesCount int
	Rows                  []operatorAlertRowView
}

type operatorRetentionSectionView struct {
	OldestUsageDayText    string
	OldestKeyUsageDayText string
	LastPruneRunText      string
	LastPruneResultText   string
	LastPruneDetailText   string
}

type operatorPageView struct {
	Summary         operatorSummaryView
	Tenants         operatorTenantsSectionView
	QuotaExhaustion []operatorQuotaExhaustionRowView
	Health          operatorHealthSectionView
	ErrorRates      operatorErrorRatesSectionView
	Abuse           operatorAbuseSectionView
	Alerts          operatorAlertsSectionView
	Retention       operatorRetentionSectionView
}

func formatSnapshotAge(age *int64) string {
	if age == nil {
		return healthStateUnknown
	}
	return fmt.Sprintf("%ds", *age)
}

func formatOperatorTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func formatOperatorTimePtr(t *time.Time) string {
	if t == nil {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func formatProjectedExhaustion(used, quota int64, nowUTC time.Time) string {
	if quota <= 0 {
		return "—"
	}
	if used >= quota {
		return "exhausted"
	}
	daysElapsed := nowUTC.Day() - 1
	if used <= 0 || daysElapsed <= 0 {
		return "—"
	}
	dailyRate := float64(used) / float64(daysElapsed)
	if dailyRate <= 0 {
		return "—"
	}
	remaining := float64(quota - used)
	daysToExhaust := int(math.Ceil(remaining / dailyRate))
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	projected := today.AddDate(0, 0, daysToExhaust)
	return projected.Format("2006-01-02") + " UTC"
}

func buildOperatorSummaryView(dto *operatorSummaryDTO) operatorSummaryView {
	return operatorSummaryView{
		AsOf:                  dto.AsOf,
		Month:                 dto.Month,
		Day:                   dto.Day,
		TotalUsersText:        formatInt(int64(dto.TotalUsers)),
		ActiveUsersTodayText:  formatInt(int64(dto.ActiveUsersToday)),
		ActiveUsersMonthText:  formatInt(int64(dto.ActiveUsersMonth)),
		TotalCallsTodayText:   formatInt(dto.TotalCallsToday),
		TotalCallsMonthText:   formatInt(dto.TotalCallsMonth),
		UsersQuota80PlusText:  formatInt(int64(dto.UsersQuota80Plus)),
		UsersQuota100PlusText: formatInt(int64(dto.UsersQuota100Plus)),
		TenantBackendsText:    formatInt(int64(dto.TenantBackendsLoaded)),
		BreakersOpenText:      formatInt(int64(dto.BreakersOpen)),
		GatewayState:          dto.GatewayState,
		SnapshotAgeText:       formatSnapshotAge(dto.GatewaySnapshotAgeSeconds),
	}
}

func buildOperatorTenantsView(dto *operatorTenantsResponseDTO) operatorTenantsSectionView {
	rows := make([]operatorTenantRowView, 0, len(dto.Tenants))
	for _, t := range dto.Tenants {
		rows = append(rows, operatorTenantRowView{
			UserID:            t.UserID,
			GitHubLogin:       t.GitHubLogin,
			CreatedText:       formatOperatorTime(t.CreatedAt),
			Plan:              t.Plan,
			ServersCount:      t.ServersCount,
			ActiveKeysCount:   t.ActiveKeysCount,
			MonthUsedText:     formatInt(t.MonthUsed),
			PercentText:       fmt.Sprintf("%.1f%%", t.PercentUsed),
			Status:            t.Status,
			LastActivityText:  formatOperatorTimePtr(t.LastActivity),
			FiringAlertsCount: t.FiringAlertsCount,
		})
	}
	totalPages := dto.TotalPages
	if totalPages == 0 {
		totalPages = 1
	}
	return operatorTenantsSectionView{
		ShowingCount: len(rows),
		TotalText:    formatInt(int64(dto.Total)),
		Page:         dto.Page,
		TotalPages:   totalPages,
		Rows:         rows,
	}
}

func buildOperatorQuotaExhaustionRows(tenants []operatorTenantDTO, nowUTC time.Time) []operatorQuotaExhaustionRowView {
	var rows []operatorQuotaExhaustionRowView
	for _, t := range tenants {
		if t.Status != "warning" && t.Status != "exhausted" {
			continue
		}
		rows = append(rows, operatorQuotaExhaustionRowView{
			UserID:            t.UserID,
			GitHubLogin:       t.GitHubLogin,
			MonthUsedText:     formatInt(t.MonthUsed),
			QuotaText:         formatInt(t.Quota),
			PercentText:       fmt.Sprintf("%.1f%%", t.PercentUsed),
			Status:            t.Status,
			ProjectedDateText: formatProjectedExhaustion(t.MonthUsed, t.Quota, nowUTC),
		})
	}
	return rows
}

func buildOperatorHealthView(dto *operatorHealthResponseDTO) operatorHealthSectionView {
	gwUnknown := dto.State == healthStateUnknown
	var rows []operatorHealthRowView
	if !gwUnknown {
		for _, srv := range dto.Servers {
			// Pin demo-echo at top, plus all down / degraded tenant servers (preserving D16 ordering).
			if !srv.IsDemo && srv.State != healthStateDown && srv.State != healthStateDegraded {
				continue
			}
			host := srv.UpstreamHost
			if host == "" {
				host = "—"
			}
			rows = append(rows, operatorHealthRowView{
				UserID:          srv.UserID,
				Server:          srv.Server,
				UpstreamHost:    host,
				State:           srv.State,
				Breaker:         srv.Breaker,
				Requests5mText:  formatInt(int64(srv.Requests5m)),
				Errors5xx5mText: formatInt(int64(srv.Errors5xx5m)),
				LastSuccessText: formatHealthTimestamp(srv.LastSuccessAt),
				IsDemo:          srv.IsDemo,
			})
		}
	}
	return operatorHealthSectionView{
		State:          dto.State,
		GatewayUnknown: gwUnknown,
		HealthyCount:   dto.CountsByState[healthStateHealthy],
		DegradedCount:  dto.CountsByState[healthStateDegraded],
		DownCount:      dto.CountsByState[healthStateDown],
		UnknownCount:   dto.CountsByState[healthStateUnknown],
		Rows:           rows,
	}
}

func buildOperatorErrorRatesView(health *operatorHealthResponseDTO, tenantErrors []operatorTenantErrorRowView) operatorErrorRatesSectionView {
	gwUnknown := health.State == healthStateUnknown
	global5m := "unknown (gateway unreachable)"
	if !gwUnknown {
		if health.GatewayRequests5m == 0 {
			global5m = "0.0% (0 / 0 requests)"
		} else {
			ratio := float64(health.GatewayErrors5xx5m) * 100 / float64(health.GatewayRequests5m)
			global5m = fmt.Sprintf("%.1f%% (%s / %s requests)",
				ratio,
				formatInt(int64(health.GatewayErrors5xx5m)),
				formatInt(int64(health.GatewayRequests5m)),
			)
		}
	}

	var top []operatorHealthServerDTO
	if !gwUnknown {
		for _, srv := range health.Servers {
			if srv.Errors5xx5m > 0 {
				top = append(top, srv)
			}
		}
		sort.Slice(top, func(i, j int) bool {
			if top[i].Errors5xx5m != top[j].Errors5xx5m {
				return top[i].Errors5xx5m > top[j].Errors5xx5m
			}
			if top[i].Requests5m != top[j].Requests5m {
				return top[i].Requests5m > top[j].Requests5m
			}
			if top[i].UserID != top[j].UserID {
				return top[i].UserID < top[j].UserID
			}
			if top[i].Server != top[j].Server {
				return top[i].Server < top[j].Server
			}
			return top[i].ServerID < top[j].ServerID
		})
		if len(top) > operatorTop5xxServerCap {
			top = top[:operatorTop5xxServerCap]
		}
	}

	topViews := make([]operatorTop5xxServerView, 0, len(top))
	for _, srv := range top {
		rateText := "—"
		if srv.Requests5m > 0 {
			rateText = fmt.Sprintf("%.1f%%", float64(srv.Errors5xx5m)*100/float64(srv.Requests5m))
		}
		host := srv.UpstreamHost
		if host == "" {
			host = "—"
		}
		topViews = append(topViews, operatorTop5xxServerView{
			UserID:          srv.UserID,
			Server:          srv.Server,
			UpstreamHost:    host,
			Errors5xx5mText: formatInt(int64(srv.Errors5xx5m)),
			Requests5mText:  formatInt(int64(srv.Requests5m)),
			RateText:        rateText,
		})
	}

	sort.Slice(tenantErrors, func(i, j int) bool {
		if tenantErrors[i].ErrorRate != tenantErrors[j].ErrorRate {
			return tenantErrors[i].ErrorRate > tenantErrors[j].ErrorRate
		}
		if tenantErrors[i].Errors != tenantErrors[j].Errors {
			return tenantErrors[i].Errors > tenantErrors[j].Errors
		}
		if tenantErrors[i].Calls != tenantErrors[j].Calls {
			return tenantErrors[i].Calls > tenantErrors[j].Calls
		}
		return tenantErrors[i].UserID < tenantErrors[j].UserID
	})

	return operatorErrorRatesSectionView{
		GatewayUnknown: gwUnknown,
		Global5mText:   global5m,
		TopServers:     topViews,
		TenantErrors:   tenantErrors,
	}
}

func buildOperatorAbuseView(dto *operatorAbuseResponseDTO) operatorAbuseSectionView {
	rows := make([]operatorAbuseRowView, 0, len(dto.Candidates))
	for _, c := range dto.Candidates {
		rows = append(rows, operatorAbuseRowView{
			UserID:          c.UserID,
			GitHubLogin:     c.GitHubLogin,
			KeyID:           c.KeyID,
			KeyName:         c.KeyName,
			RateLimitedText: formatInt(int64(c.RateLimited)),
			WrongTenantText: formatInt(int64(c.WrongTenant)),
		})
	}
	return operatorAbuseSectionView{
		Day:                      dto.Day,
		RateLimitedThresholdText: formatInt(int64(dto.RateLimitedThreshold)),
		WrongTenantThresholdText: formatInt(int64(dto.WrongTenantThreshold)),
		Rows:                     rows,
	}
}

func buildOperatorAlertsView(dto *operatorAlertsResponseDTO) operatorAlertsSectionView {
	rows := make([]operatorAlertRowView, 0, len(dto.Alerts))
	firingCount := 0
	failedCount := 0
	for _, a := range dto.Alerts {
		if a.State == string(alerts.StateFiring) {
			firingCount++
		}
		if a.DeliveryStatus == "failed" {
			failedCount++
		}
		rows = append(rows, operatorAlertRowView{
			Scope:              a.Scope,
			UserID:             a.UserID,
			Rule:               a.Rule,
			Subject:            a.Subject,
			State:              a.State,
			ValueThresholdText: fmt.Sprintf("%.1f / %.1f", a.Value, a.Threshold),
			FirstFiredText:     formatOperatorTime(a.FirstFiredAt),
			LastSeenText:       formatOperatorTime(a.LastSeenAt),
			ResolvedText:       formatOperatorTimePtr(a.ResolvedAt),
			DeliveryStatus:     a.DeliveryStatus,
		})
	}
	return operatorAlertsSectionView{
		TotalCount:            len(rows),
		FiringCount:           firingCount,
		FailedDeliveriesCount: failedCount,
		Rows:                  rows,
	}
}

func (s *Server) computeOperatorTenantErrorsAndRetention(
	ctx context.Context,
	tenants *operatorTenantsResponseDTO,
	nowUTC time.Time,
) ([]operatorTenantErrorRowView, operatorRetentionSectionView, error) {
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	monthStartStr := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, time.UTC).Format("2006-01-02")
	monthEndStr := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, 1, -1).Format("2006-01-02")
	epoch := time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)

	pageTenantsByID := make(map[string]operatorTenantDTO, len(tenants.Tenants))
	userIDs := make([]string, 0, len(tenants.Tenants))
	for _, t := range tenants.Tenants {
		pageTenantsByID[t.UserID] = t
		userIDs = append(userIDs, t.UserID)
	}
	if tenants.Total > len(tenants.Tenants) {
		allUsers, err := s.store.AllUsers(ctx)
		if err != nil {
			return nil, operatorRetentionSectionView{}, err
		}
		userIDs = make([]string, 0, len(allUsers))
		for _, u := range allUsers {
			userIDs = append(userIDs, u.ID)
		}
	}

	var (
		oldestUsageDay    string
		oldestKeyUsageDay string
		tenantErrors      []operatorTenantErrorRowView
	)

	for _, uid := range userIDs {
		usageRows, err := s.store.UsageRange(ctx, uid, "", epoch, today)
		if err != nil {
			return nil, operatorRetentionSectionView{}, err
		}
		if len(usageRows) > 0 && (oldestUsageDay == "" || usageRows[0].Day < oldestUsageDay) {
			oldestUsageDay = usageRows[0].Day
		}

		if t, onPage := pageTenantsByID[uid]; onPage {
			var calls, errs, http5xx int
			for _, row := range usageRows {
				if row.Day >= monthStartStr && row.Day <= monthEndStr {
					calls += row.Calls
					errs += row.Errors
					http5xx += row.Http5xx
				}
			}
			if calls > 0 || errs > 0 {
				var pct float64
				rateText := "—"
				if calls > 0 {
					pct = float64(errs) * 100 / float64(calls)
					rateText = fmt.Sprintf("%.1f%%", pct)
				}
				tenantErrors = append(tenantErrors, operatorTenantErrorRowView{
					UserID:        t.UserID,
					GitHubLogin:   t.GitHubLogin,
					Calls:         calls,
					Errors:        errs,
					Http5xx:       http5xx,
					ErrorRate:     pct,
					CallsText:     formatInt(int64(calls)),
					ErrorsText:    formatInt(int64(errs)),
					Http5xxText:   formatInt(int64(http5xx)),
					ErrorRateText: rateText,
				})
			}
		}

		keyRows, err := s.store.KeyUsageForUser(ctx, uid, epoch, today)
		if err != nil {
			return nil, operatorRetentionSectionView{}, err
		}
		if len(keyRows) > 0 && (oldestKeyUsageDay == "" || keyRows[0].Day < oldestKeyUsageDay) {
			oldestKeyUsageDay = keyRows[0].Day
		}
	}

	ret := operatorRetentionSectionView{
		OldestUsageDayText:    "no data",
		OldestKeyUsageDayText: "no data",
		LastPruneRunText:      "never",
		LastPruneResultText:   "—",
		LastPruneDetailText:   "—",
	}
	if oldestUsageDay != "" {
		ret.OldestUsageDayText = oldestUsageDay
	}
	if oldestKeyUsageDay != "" {
		ret.OldestKeyUsageDayText = oldestKeyUsageDay
	}

	jobRun, err := s.store.GetJobRun(ctx, operatorPruneJobName)
	if err != nil && !errors.Is(err, cloud.ErrNotFound) {
		return nil, operatorRetentionSectionView{}, err
	}
	if jobRun != nil {
		ret.LastPruneRunText = formatOperatorTime(jobRun.LastRunAt)
		if jobRun.LastResult != "" {
			ret.LastPruneResultText = jobRun.LastResult
		}
		if jobRun.Detail != "" {
			ret.LastPruneDetailText = jobRun.Detail
		}
	}

	return tenantErrors, ret, nil
}

func (s *Server) handleOperatorPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	nowUTC := s.now().UTC()

	summary, err := s.computeOperatorSummary(ctx)
	if err != nil {
		s.logger.Error("operator page summary failed", "error", err)
		http.Error(w, "failed to load operator dashboard", http.StatusInternalServerError)
		return
	}
	tenants, err := s.computeOperatorTenants(ctx, "month_used_desc", 1)
	if err != nil {
		s.logger.Error("operator page tenants failed", "error", err)
		http.Error(w, "failed to load operator dashboard", http.StatusInternalServerError)
		return
	}
	health, err := s.computeOperatorHealth(ctx)
	if err != nil {
		s.logger.Error("operator page health failed", "error", err)
		http.Error(w, "failed to load operator dashboard", http.StatusInternalServerError)
		return
	}
	alertsResp, err := s.computeOperatorAlerts(ctx, "", "")
	if err != nil {
		s.logger.Error("operator page alerts failed", "error", err)
		http.Error(w, "failed to load operator dashboard", http.StatusInternalServerError)
		return
	}
	abuse, err := s.computeOperatorAbuse(ctx)
	if err != nil {
		s.logger.Error("operator page abuse failed", "error", err)
		http.Error(w, "failed to load operator dashboard", http.StatusInternalServerError)
		return
	}

	// Collect all >=80% tenants (usually all on page 1 since sorted by month_used_desc).
	quotaTenants := tenants.Tenants
	if len(quotaTenants) > 0 && tenants.TotalPages > 1 {
		last := quotaTenants[len(quotaTenants)-1]
		if last.Status == "warning" || last.Status == "exhausted" {
			allHigh := append([]operatorTenantDTO(nil), quotaTenants...)
			for p := 2; p <= tenants.TotalPages; p++ {
				nextPage, err := s.computeOperatorTenants(ctx, "month_used_desc", p)
				if err != nil {
					s.logger.Error("operator page quota tenants failed", "page", p, "error", err)
					http.Error(w, "failed to load operator dashboard", http.StatusInternalServerError)
					return
				}
				allHigh = append(allHigh, nextPage.Tenants...)
				if len(nextPage.Tenants) == 0 {
					break
				}
				tail := nextPage.Tenants[len(nextPage.Tenants)-1]
				if tail.Status != "warning" && tail.Status != "exhausted" {
					break
				}
			}
			quotaTenants = allHigh
		}
	}

	tenantErrors, retention, err := s.computeOperatorTenantErrorsAndRetention(ctx, tenants, nowUTC)
	if err != nil {
		s.logger.Error("operator page retention failed", "error", err)
		http.Error(w, "failed to load operator dashboard", http.StatusInternalServerError)
		return
	}

	view := operatorPageView{
		Summary:         buildOperatorSummaryView(summary),
		Tenants:         buildOperatorTenantsView(tenants),
		QuotaExhaustion: buildOperatorQuotaExhaustionRows(quotaTenants, nowUTC),
		Health:          buildOperatorHealthView(health),
		ErrorRates:      buildOperatorErrorRatesView(health, tenantErrors),
		Abuse:           buildOperatorAbuseView(abuse),
		Alerts:          buildOperatorAlertsView(alertsResp),
		Retention:       retention,
	}

	var buf bytes.Buffer
	if err := operatorTmpl.Execute(&buf, view); err != nil {
		s.logger.Error("operator page template render failed", "error", err)
		http.Error(w, "failed to render operator dashboard", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}
