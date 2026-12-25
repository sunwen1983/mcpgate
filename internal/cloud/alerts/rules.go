// Package alerts implements the pure, side-effect-free alert rule engine for
// mcpgate Cloud (spec §4.1, §4.2 step 3, §4.5, §4.6). It performs no I/O and
// imports no store, HTTP, or database packages.
package alerts

import (
	"strconv"
	"strings"
	"time"
)

// RuleID identifies one of the fixed M1 alert rules from spec §4.1.
type RuleID string

const (
	RuleQuota80            RuleID = "quota_80"
	RuleQuota100           RuleID = "quota_100"
	RuleBackendDown        RuleID = "backend_down"
	RuleBackendDegraded    RuleID = "backend_degraded"
	RuleServer5xxRate      RuleID = "server_5xx_rate"
	RuleGateway5xxRate     RuleID = "gateway_5xx_rate"
	RuleDemoBackendDown    RuleID = "demo_backend_down"
	RuleKeyRateLimited     RuleID = "key_rate_limited"
	RuleKeyWrongTenant     RuleID = "key_wrong_tenant"
	RuleGatewayUnreachable RuleID = "gateway_unreachable"
	RuleUsageFlushStale    RuleID = "usage_flush_stale"
	RuleChannelFailing     RuleID = "channel_failing"
)

// Scope distinguishes tenant-visible alerts from operator-only alerts (§4.6).
type Scope string

const (
	ScopeTenant   Scope = "tenant"
	ScopeOperator Scope = "operator"
)

// AlertState represents the lifecycle state of an alert instance (§5.2).
// Evaluate emits Desired rows with StateFiring or StateSuppressed; StateResolved
// is used when seeding prior state from persisted alert_state rows.
type AlertState string

const (
	StateFiring     AlertState = "firing"
	StateResolved   AlertState = "resolved"
	StateSuppressed AlertState = "suppressed"
)

// Breaker state string constants matching the gateway health snapshot (§3.3).
const (
	BreakerClosed   = "closed"
	BreakerHalfOpen = "half-open"
	BreakerOpen     = "open"
)

// Well-known subject identifiers for operator-global rules (§4.1, §5.2).
const (
	SubjectGlobal   = "global"
	SubjectDemoEcho = "demo-echo"
	SubjectGateway  = "gateway"
)

// PeriodKind describes how a rule's dedup period_key is formatted (§4.5).
type PeriodKind string

const (
	PeriodMonth   PeriodKind = "month"   // YYYY-MM (UTC)
	PeriodDay     PeriodKind = "day"     // YYYY-MM-DD (UTC)
	PeriodEpisode PeriodKind = "episode" // ep<n>
)

// OperatorWebhookMode describes how an alert is routed to the operator webhook (§4.6, OQ-8).
type OperatorWebhookMode string

const (
	OperatorWebhookNone      OperatorWebhookMode = "none"
	OperatorWebhookDigest    OperatorWebhookMode = "digest"
	OperatorWebhookImmediate OperatorWebhookMode = "immediate"
)

// Tunable rule thresholds and cadence constants (spec §4.1, OQ-5).
const (
	// DefaultMonthlyQuota is the fallback monthly tools/call quota when a
	// UserQuota snapshot entry does not specify a plan quota (free tier).
	DefaultMonthlyQuota   = 10000
	QuotaWarnPercent      = 80
	QuotaExhaustedPercent = 100

	// Evaluation cadence, hysteresis, and re-notify defaults (OQ-5).
	DefaultEvalInterval      = 60 * time.Second
	DefaultResolveTicks      = 2
	TenantRenotifyInterval   = 6 * time.Hour
	OperatorRenotifyInterval = 1 * time.Hour

	// backend_down (§4.1): breaker open for 2 ticks, closed for 2 ticks.
	BackendDownFireTicks    = 2
	BackendDownResolveTicks = 2

	// backend_degraded (§4.1): half-open or 5xx ratio >= 50% with >= 10 req/5m.
	BackendDegraded5xxRate      = 0.50
	BackendDegraded5xxPercent   = 50
	BackendDegradedMinRequests  = 10
	BackendDegradedFireTicks    = 1
	BackendDegradedResolveTicks = 2

	// server_5xx_rate (§4.1): 5xx ratio >= 25% with >= 20 req/5m;
	// resolves at < 10% or < 5 req/5m for 2 consecutive ticks.
	Server5xxFireRate       = 0.25
	Server5xxFirePercent    = 25
	Server5xxMinRequests    = 20
	Server5xxResolveRate    = 0.10
	Server5xxResolvePercent = 10
	Server5xxResolveMinReqs = 5
	Server5xxFireTicks      = 1
	Server5xxResolveTicks   = 2

	// gateway_5xx_rate (§4.1): gateway-wide 5xx ratio >= 10% with >= 100 req/5m;
	// resolves at < 5% for 2 consecutive ticks.
	Gateway5xxFireRate       = 0.10
	Gateway5xxFirePercent    = 10
	Gateway5xxMinRequests    = 100
	Gateway5xxResolveRate    = 0.05
	Gateway5xxResolvePercent = 5
	Gateway5xxFireTicks      = 1
	Gateway5xxResolveTicks   = 2

	// demo_backend_down (§4.1, OQ-7): >= 3 tenants' demo-echo breakers open.
	DemoBackendDownMinOpenBreakers = 3
	DemoBackendDownFireTicks       = 1
	DemoBackendDownResolveTicks    = 2

	// key_rate_limited (§4.1): >= 1,000 rate-limited requests per UTC day.
	KeyRateLimitedThreshold = 1000

	// key_wrong_tenant (§4.1): >= 10 wrong-tenant 403s per UTC day (operator-only).
	KeyWrongTenantThreshold = 10

	// gateway_unreachable (§4.1): 3 consecutive failed health reads; 1 success resolves.
	GatewayUnreachableFireTicks    = 3
	GatewayUnreachableResolveTicks = 1

	// usage_flush_stale (§4.1): 15 min without usage_daily write while requests_5m > 0.
	UsageFlushStaleDuration     = 15 * time.Minute
	UsageFlushStaleResolveTicks = 1

	// channel_failing (§4.1, §4.5): auto-disabled after 10 consecutive failures.
	ChannelFailingThreshold    = 10
	ChannelFailingResolveTicks = 1
)

// RuleSpec describes the static metadata, hysteresis, and §4.6 visibility/routing
// rules for one M1 alert rule.
type RuleSpec struct {
	ID                RuleID
	Scope             Scope
	PeriodKind        PeriodKind
	FireTicks         int
	ResolveTicks      int
	RenotifyInterval  time.Duration // 0 means never re-notify
	TenantDashboard   bool
	TenantWebhook     bool
	OperatorDashboard bool
	OperatorWebhook   OperatorWebhookMode
}

var ruleSpecs = []RuleSpec{
	{
		ID:                RuleQuota80,
		Scope:             ScopeTenant,
		PeriodKind:        PeriodMonth,
		FireTicks:         1,
		ResolveTicks:      0,
		RenotifyInterval:  0,
		TenantDashboard:   true,
		TenantWebhook:     true,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookDigest,
	},
	{
		ID:                RuleQuota100,
		Scope:             ScopeTenant,
		PeriodKind:        PeriodMonth,
		FireTicks:         1,
		ResolveTicks:      0,
		RenotifyInterval:  0,
		TenantDashboard:   true,
		TenantWebhook:     true,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookImmediate,
	},
	{
		ID:                RuleBackendDown,
		Scope:             ScopeTenant,
		PeriodKind:        PeriodEpisode,
		FireTicks:         BackendDownFireTicks,
		ResolveTicks:      BackendDownResolveTicks,
		RenotifyInterval:  TenantRenotifyInterval,
		TenantDashboard:   true,
		TenantWebhook:     true,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookNone,
	},
	{
		ID:                RuleBackendDegraded,
		Scope:             ScopeTenant,
		PeriodKind:        PeriodEpisode,
		FireTicks:         BackendDegradedFireTicks,
		ResolveTicks:      BackendDegradedResolveTicks,
		RenotifyInterval:  0,
		TenantDashboard:   true,
		TenantWebhook:     false,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookNone,
	},
	{
		ID:                RuleServer5xxRate,
		Scope:             ScopeTenant,
		PeriodKind:        PeriodEpisode,
		FireTicks:         Server5xxFireTicks,
		ResolveTicks:      Server5xxResolveTicks,
		RenotifyInterval:  TenantRenotifyInterval,
		TenantDashboard:   true,
		TenantWebhook:     true,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookNone,
	},
	{
		ID:                RuleGateway5xxRate,
		Scope:             ScopeOperator,
		PeriodKind:        PeriodEpisode,
		FireTicks:         Gateway5xxFireTicks,
		ResolveTicks:      Gateway5xxResolveTicks,
		RenotifyInterval:  OperatorRenotifyInterval,
		TenantDashboard:   false,
		TenantWebhook:     false,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookImmediate,
	},
	{
		ID:                RuleDemoBackendDown,
		Scope:             ScopeOperator,
		PeriodKind:        PeriodEpisode,
		FireTicks:         DemoBackendDownFireTicks,
		ResolveTicks:      DemoBackendDownResolveTicks,
		RenotifyInterval:  OperatorRenotifyInterval,
		TenantDashboard:   false,
		TenantWebhook:     false,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookImmediate,
	},
	{
		ID:                RuleKeyRateLimited,
		Scope:             ScopeTenant,
		PeriodKind:        PeriodDay,
		FireTicks:         1,
		ResolveTicks:      0,
		RenotifyInterval:  0,
		TenantDashboard:   true,
		TenantWebhook:     true,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookNone,
	},
	{
		ID:                RuleKeyWrongTenant,
		Scope:             ScopeOperator,
		PeriodKind:        PeriodDay,
		FireTicks:         1,
		ResolveTicks:      0,
		RenotifyInterval:  0,
		TenantDashboard:   false,
		TenantWebhook:     false,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookImmediate,
	},
	{
		ID:                RuleGatewayUnreachable,
		Scope:             ScopeOperator,
		PeriodKind:        PeriodEpisode,
		FireTicks:         GatewayUnreachableFireTicks,
		ResolveTicks:      GatewayUnreachableResolveTicks,
		RenotifyInterval:  OperatorRenotifyInterval,
		TenantDashboard:   false,
		TenantWebhook:     false,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookImmediate,
	},
	{
		ID:                RuleUsageFlushStale,
		Scope:             ScopeOperator,
		PeriodKind:        PeriodEpisode,
		FireTicks:         1,
		ResolveTicks:      UsageFlushStaleResolveTicks,
		RenotifyInterval:  OperatorRenotifyInterval,
		TenantDashboard:   false,
		TenantWebhook:     false,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookImmediate,
	},
	{
		ID:                RuleChannelFailing,
		Scope:             ScopeTenant,
		PeriodKind:        PeriodEpisode,
		FireTicks:         1,
		ResolveTicks:      ChannelFailingResolveTicks,
		RenotifyInterval:  0,
		TenantDashboard:   true,
		TenantWebhook:     false,
		OperatorDashboard: true,
		OperatorWebhook:   OperatorWebhookNone,
	},
}

var ruleSpecIndex = func() map[RuleID]RuleSpec {
	m := make(map[RuleID]RuleSpec, len(ruleSpecs))
	for _, s := range ruleSpecs {
		m[s.ID] = s
	}
	return m
}()

// Spec returns the RuleSpec for id, or false if id is unknown.
func Spec(id RuleID) (RuleSpec, bool) {
	s, ok := ruleSpecIndex[id]
	return s, ok
}

// AllRules returns a copy of all fixed M1 rule specifications.
func AllRules() []RuleSpec {
	out := make([]RuleSpec, len(ruleSpecs))
	copy(out, ruleSpecs)
	return out
}

// QuotaThreshold returns the call count threshold for pct% of quota
// (defaulting to DefaultMonthlyQuota when quota <= 0).
func QuotaThreshold(quota int64, pct int) int64 {
	if quota <= 0 {
		quota = DefaultMonthlyQuota
	}
	return quota * int64(pct) / 100
}

// FormatEpisode formats an episode number n (>= 1) as "ep<n>" (§4.5).
func FormatEpisode(n int) string {
	return "ep" + strconv.Itoa(n)
}

// ParseEpisode parses an episode period key "ep<n>" into n.
func ParseEpisode(periodKey string) (int, bool) {
	if !strings.HasPrefix(periodKey, "ep") {
		return 0, false
	}
	n, err := strconv.Atoi(periodKey[2:])
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}
