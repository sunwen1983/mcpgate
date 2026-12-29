package cloud

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// ErrInvalidBudget is returned when a per-key budget contains negative or
// non-finite values, empty tool names, or malformed tool glob patterns.
var ErrInvalidBudget = errors.New("cloud: invalid key budget")

// CostGate thresholds and documented default cost estimate.
const (
	// BudgetWarnPercent is the utilization threshold (%) that triggers a
	// warning header and a budget_warn receipt.
	BudgetWarnPercent = 80

	// DefaultToolCostUSD is the documented fallback estimated cost per
	// tools/call ($0.001) used when a key has a cost cap enabled and no
	// entry in ToolCosts or DefaultToolCost overrides it. All tool costs
	// are configurable estimates, not provider billing invoices.
	DefaultToolCostUSD = 0.001

	microsPerUSD     = 1_000_000
	maxRequestCap    = 1_000_000_000_000 // 1e12: prevents int64 overflow in *100 percentage checks
	maxBudgetCostUSD = 1_000_000_000     // $1B: prevents int64 overflow in USDToMicros and *100 checks
)

// USDToMicros converts a USD float amount to integer microdollars ($1 = 1e6)
// so cost accumulation and threshold comparisons avoid float rounding drift.
func USDToMicros(usd float64) int64 {
	return int64(math.Round(usd * microsPerUSD))
}

// MicrosToUSD converts integer microdollars back to USD.
func MicrosToUSD(micros int64) float64 {
	return float64(micros) / microsPerUSD
}

// KeyBudget configures per-API-key request and estimated-cost caps.
// Zero values disable the corresponding cap; when all four caps are zero,
// IsEmpty reports true and no budget enforcement runs.
type KeyBudget struct {
	DailyRequestCap   int64              `json:"daily_request_cap"`
	MonthlyRequestCap int64              `json:"monthly_request_cap"`
	DailyCostCapUSD   float64            `json:"daily_cost_cap_usd"`
	MonthlyCostCapUSD float64            `json:"monthly_cost_cap_usd"`
	DefaultToolCost   float64            `json:"default_tool_cost_usd"`
	ToolCosts         map[string]float64 `json:"tool_costs"`
}

// IsEmpty reports whether no request or cost caps are configured.
func (b KeyBudget) IsEmpty() bool {
	return b.DailyRequestCap <= 0 &&
		b.MonthlyRequestCap <= 0 &&
		USDToMicros(b.DailyCostCapUSD) <= 0 &&
		USDToMicros(b.MonthlyCostCapUSD) <= 0
}

// Normalize returns a copy of b with tool-cost keys trimmed of whitespace.
// Keys that become empty are preserved as "" so Validate rejects them clearly.
func (b KeyBudget) Normalize() KeyBudget {
	out := b
	if len(b.ToolCosts) == 0 {
		out.ToolCosts = nil
		return out
	}
	out.ToolCosts = make(map[string]float64, len(b.ToolCosts))
	for k, v := range b.ToolCosts {
		out.ToolCosts[strings.TrimSpace(k)] = v
	}
	return out
}

func validateCostUSD(name string, v float64, rejectSubMicro bool) error {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > maxBudgetCostUSD {
		return fmt.Errorf("%w: %s must be between 0 and %.0f", ErrInvalidBudget, name, float64(maxBudgetCostUSD))
	}
	if rejectSubMicro && v > 0 && USDToMicros(v) == 0 {
		return fmt.Errorf("%w: %s must be 0 or at least $0.000001", ErrInvalidBudget, name)
	}
	return nil
}

// Validate checks that all caps and tool cost entries are valid.
func (b KeyBudget) Validate() error {
	if b.DailyRequestCap < 0 || b.DailyRequestCap > maxRequestCap {
		return fmt.Errorf("%w: daily_request_cap must be between 0 and %d", ErrInvalidBudget, maxRequestCap)
	}
	if b.MonthlyRequestCap < 0 || b.MonthlyRequestCap > maxRequestCap {
		return fmt.Errorf("%w: monthly_request_cap must be between 0 and %d", ErrInvalidBudget, maxRequestCap)
	}
	if err := validateCostUSD("daily_cost_cap_usd", b.DailyCostCapUSD, true); err != nil {
		return err
	}
	if err := validateCostUSD("monthly_cost_cap_usd", b.MonthlyCostCapUSD, true); err != nil {
		return err
	}
	if err := validateCostUSD("default_tool_cost_usd", b.DefaultToolCost, false); err != nil {
		return err
	}
	for rawPat, cost := range b.ToolCosts {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			return fmt.Errorf("%w: tool_costs pattern must not be empty", ErrInvalidBudget)
		}
		if err := validateGlob(pat); err != nil {
			return fmt.Errorf("%w: tool_costs pattern %q: %v", ErrInvalidBudget, pat, err)
		}
		if err := validateCostUSD("tool_costs["+pat+"]", cost, false); err != nil {
			return err
		}
	}
	return nil
}

// EffectiveDefaultToolCostUSD returns the key's configured default tool cost
// estimate, or DefaultToolCostUSD when unset.
func (b KeyBudget) EffectiveDefaultToolCostUSD() float64 {
	if b.DefaultToolCost > 0 {
		return b.DefaultToolCost
	}
	return DefaultToolCostUSD
}

// ToolCostUSD resolves the estimated USD cost of calling tool using:
//  1. Exact match in ToolCosts
//  2. Deterministic glob match in ToolCosts (longest pattern first, then lexicographical)
//  3. DefaultToolCost if > 0
//  4. DefaultToolCostUSD ($0.001 documented estimate)
func (b KeyBudget) ToolCostUSD(tool string) float64 {
	if len(b.ToolCosts) > 0 {
		if cost, ok := b.ToolCosts[tool]; ok {
			return cost
		}
		patterns := make([]string, 0, len(b.ToolCosts))
		for pat := range b.ToolCosts {
			patterns = append(patterns, pat)
		}
		sort.Slice(patterns, func(i, j int) bool {
			if len(patterns[i]) != len(patterns[j]) {
				return len(patterns[i]) > len(patterns[j])
			}
			return patterns[i] < patterns[j]
		})
		for _, pat := range patterns {
			if matchGlob(pat, tool) {
				return b.ToolCosts[pat]
			}
		}
	}
	return b.EffectiveDefaultToolCostUSD()
}

// ToolCostMicros resolves the estimated cost of calling tool in microdollars.
func (b KeyBudget) ToolCostMicros(tool string) int64 {
	return USDToMicros(b.ToolCostUSD(tool))
}

func cloneKeyBudget(b KeyBudget) KeyBudget {
	out := b
	if b.ToolCosts != nil {
		out.ToolCosts = make(map[string]float64, len(b.ToolCosts))
		for k, v := range b.ToolCosts {
			out.ToolCosts[k] = v
		}
	}
	return out
}

// KeySpend holds one API key's accumulated spend counters for the current
// UTC day and UTC calendar month. Cost amounts are stored in microdollars
// ($1 = 1_000_000) to avoid floating-point drift.
type KeySpend struct {
	DayRequests     int64
	DayCostMicros   int64
	MonthRequests   int64
	MonthCostMicros int64
}

// BudgetResult is the deterministic circuit-breaker decision for a single
// tools/call evaluated against a KeyBudget and current KeySpend.
type BudgetResult struct {
	Decision    PolicyDecision
	Cap         string  // e.g. "daily_requests", "daily_cost", "monthly_requests", "monthly_cost"
	Rule        string  // receipt rule string, e.g. "budget:daily_cost:100%"
	Message     string  // human-readable warning or hard-deny explanation
	CostMicros  int64   // estimated cost of this call in microdollars
	PercentUsed float64 // highest utilization percentage that triggered warn/deny
}

// Evaluate applies deterministic circuit-breaker enforcement for one
// tools/call of tool given current spend:
//   - When b.IsEmpty(), returns DecisionAllow with zero enforcement overhead.
//   - Hard deny (DecisionBudgetDeny) triggers at 100% (used >= cap) OR if
//     admitting this call would exceed any configured cap (used + delta > cap).
//   - Warning (DecisionBudgetWarn) triggers when the call is admitted and
//     post-call utilization reaches >= 80% on any configured cap.
//   - Otherwise returns DecisionAllow.
func (b KeyBudget) Evaluate(spend KeySpend, tool string) BudgetResult {
	if b.IsEmpty() {
		return BudgetResult{Decision: DecisionAllow}
	}
	callCost := b.ToolCostMicros(tool)

	type capCheck struct {
		name      string
		used      int64
		delta     int64
		limit     int64
		formatVal func(int64) string
	}
	fmtReq := func(v int64) string { return fmt.Sprintf("%d", v) }
	fmtUSD := func(v int64) string { return fmt.Sprintf("$%.4f", MicrosToUSD(v)) }

	checks := []capCheck{
		{"daily_requests", spend.DayRequests, 1, b.DailyRequestCap, fmtReq},
		{"monthly_requests", spend.MonthRequests, 1, b.MonthlyRequestCap, fmtReq},
		{"daily_cost", spend.DayCostMicros, callCost, USDToMicros(b.DailyCostCapUSD), fmtUSD},
		{"monthly_cost", spend.MonthCostMicros, callCost, USDToMicros(b.MonthlyCostCapUSD), fmtUSD},
	}

	// Pass 1: hard deny (100% or call would exceed limit) always wins over warn.
	for _, c := range checks {
		if c.limit <= 0 {
			continue
		}
		if c.used >= c.limit || c.used+c.delta > c.limit {
			pct := roundPercent(c.used, c.limit)
			msg := fmt.Sprintf("%s limit reached (%s/%s; circuit breaker open)", c.name, c.formatVal(c.used), c.formatVal(c.limit))
			if c.used < c.limit {
				msg = fmt.Sprintf("%s cap would be exceeded (%s + %s > %s; circuit breaker open)",
					c.name, c.formatVal(c.used), c.formatVal(c.delta), c.formatVal(c.limit))
			}
			return BudgetResult{
				Decision:    DecisionBudgetDeny,
				Cap:         c.name,
				Rule:        fmt.Sprintf("budget:%s:%s/%s", c.name, c.formatVal(c.used), c.formatVal(c.limit)),
				Message:     msg,
				CostMicros:  callCost,
				PercentUsed: pct,
			}
		}
	}

	// Pass 2: 80% warning threshold across any active cap (pick highest utilization).
	var warnRes BudgetResult
	for _, c := range checks {
		if c.limit <= 0 {
			continue
		}
		next := c.used + c.delta
		if next*100 >= c.limit*BudgetWarnPercent {
			pct := roundPercent(next, c.limit)
			if warnRes.Decision == "" || pct > warnRes.PercentUsed {
				warnRes = BudgetResult{
					Decision:    DecisionBudgetWarn,
					Cap:         c.name,
					Rule:        fmt.Sprintf("budget:%s:%s/%s", c.name, c.formatVal(next), c.formatVal(c.limit)),
					Message:     fmt.Sprintf("%s at %.1f%% (%s/%s)", c.name, pct, c.formatVal(next), c.formatVal(c.limit)),
					CostMicros:  callCost,
					PercentUsed: pct,
				}
			}
		}
	}
	if warnRes.Decision != "" {
		return warnRes
	}
	return BudgetResult{
		Decision:   DecisionAllow,
		CostMicros: callCost,
	}
}

func roundPercent(used, limit int64) float64 {
	if limit <= 0 {
		return 0
	}
	return math.Round(float64(used)*1000/float64(limit)) / 10
}

// BudgetCapStatus describes utilization and burn-rate projection for one
// configured cap (daily/monthly requests or daily/monthly estimated cost).
type BudgetCapStatus struct {
	Name                  string     `json:"name"`
	Period                string     `json:"period"` // "daily" | "monthly"
	Unit                  string     `json:"unit"`   // "requests" | "usd"
	Used                  float64    `json:"used"`
	Limit                 float64    `json:"limit"`
	Remaining             float64    `json:"remaining"`
	PercentUsed           float64    `json:"percent_used"`
	Status                string     `json:"status"` // "ok" | "warning" | "exhausted"
	BurnRatePerHour       float64    `json:"burn_rate_per_hour"`
	ProjectedExhaustionAt *time.Time `json:"projected_exhaustion_at,omitempty"`
	ExhaustsBeforeReset   bool       `json:"exhausts_before_reset"`
	ResetAt               time.Time  `json:"reset_at"`
}

// BudgetProjection summarizes a key's overall budget status and earliest
// projected exhaustion time across all configured caps at a point in time.
type BudgetProjection struct {
	Configured            bool              `json:"configured"`
	Status                string            `json:"status"` // "unconfigured" | "ok" | "warning" | "exhausted"
	MaxPercentUsed        float64           `json:"max_percent_used"`
	LimitingCap           string            `json:"limiting_cap,omitempty"`
	ProjectedExhaustionAt *time.Time        `json:"projected_exhaustion_at,omitempty"`
	ExhaustsBeforeReset   bool              `json:"exhausts_before_reset"`
	Caps                  []BudgetCapStatus `json:"caps"`
}

// maxProjectionHorizonSeconds bounds projected exhaustion timestamps to avoid
// time.Duration overflow when spend is tiny relative to a very large cap.
const maxProjectionHorizonSeconds = 10 * 365 * 24 * 3600 // 10 years

// Project calculates utilization, burn rate (per hour), and projected
// exhaustion time for every active cap in b at time now (UTC).
func (b KeyBudget) Project(spend KeySpend, now time.Time) BudgetProjection {
	if b.IsEmpty() {
		return BudgetProjection{
			Configured: false,
			Status:     "unconfigured",
			Caps:       []BudgetCapStatus{},
		}
	}
	nowUTC := now.UTC()
	dayStart := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	dayReset := dayStart.AddDate(0, 0, 1)
	monthStart := time.Date(nowUTC.Year(), nowUTC.Month(), 1, 0, 0, 0, 0, time.UTC)
	monthReset := monthStart.AddDate(0, 1, 0)

	projectCap := func(name, period, unit string, usedRaw, limitRaw int64, scale float64, periodStart, resetAt time.Time) BudgetCapStatus {
		remainingRaw := limitRaw - usedRaw
		if remainingRaw < 0 {
			remainingRaw = 0
		}
		pct := roundPercent(usedRaw, limitRaw)
		status := "ok"
		switch {
		case usedRaw >= limitRaw:
			status = "exhausted"
		case usedRaw*100 >= limitRaw*BudgetWarnPercent:
			status = "warning"
		}

		elapsed := nowUTC.Sub(periodStart)
		var burnRate float64
		var exhAt *time.Time
		var exhaustsBeforeReset bool

		if usedRaw >= limitRaw {
			t := nowUTC
			exhAt = &t
			exhaustsBeforeReset = true
			if elapsed > 0 {
				burnRate = (float64(usedRaw) / scale) / elapsed.Hours()
			}
		} else if usedRaw > 0 && elapsed > 0 {
			burnRate = (float64(usedRaw) / scale) / elapsed.Hours()
			remainingSecs := (float64(remainingRaw) / float64(usedRaw)) * elapsed.Seconds()
			if remainingSecs <= maxProjectionHorizonSeconds {
				t := nowUTC.Add(time.Duration(math.Round(remainingSecs)) * time.Second)
				exhAt = &t
				exhaustsBeforeReset = !t.After(resetAt)
			}
		}

		return BudgetCapStatus{
			Name:                  name,
			Period:                period,
			Unit:                  unit,
			Used:                  float64(usedRaw) / scale,
			Limit:                 float64(limitRaw) / scale,
			Remaining:             float64(remainingRaw) / scale,
			PercentUsed:           pct,
			Status:                status,
			BurnRatePerHour:       burnRate,
			ProjectedExhaustionAt: exhAt,
			ExhaustsBeforeReset:   exhaustsBeforeReset,
			ResetAt:               resetAt,
		}
	}

	caps := make([]BudgetCapStatus, 0, 4)
	if b.DailyRequestCap > 0 {
		caps = append(caps, projectCap("daily_requests", "daily", "requests", spend.DayRequests, b.DailyRequestCap, 1, dayStart, dayReset))
	}
	if b.MonthlyRequestCap > 0 {
		caps = append(caps, projectCap("monthly_requests", "monthly", "requests", spend.MonthRequests, b.MonthlyRequestCap, 1, monthStart, monthReset))
	}
	if limit := USDToMicros(b.DailyCostCapUSD); limit > 0 {
		caps = append(caps, projectCap("daily_cost", "daily", "usd", spend.DayCostMicros, limit, microsPerUSD, dayStart, dayReset))
	}
	if limit := USDToMicros(b.MonthlyCostCapUSD); limit > 0 {
		caps = append(caps, projectCap("monthly_cost", "monthly", "usd", spend.MonthCostMicros, limit, microsPerUSD, monthStart, monthReset))
	}

	proj := BudgetProjection{
		Configured: true,
		Status:     "ok",
		Caps:       caps,
	}
	statusRank := func(s string) int {
		switch s {
		case "exhausted":
			return 2
		case "warning":
			return 1
		default:
			return 0
		}
	}
	var earliestBeforeReset *time.Time
	var earliestAny *time.Time
	for _, c := range caps {
		if statusRank(c.Status) > statusRank(proj.Status) {
			proj.Status = c.Status
		}
		if c.PercentUsed >= proj.MaxPercentUsed {
			proj.MaxPercentUsed = c.PercentUsed
			proj.LimitingCap = c.Name
		}
		if c.ProjectedExhaustionAt != nil {
			t := *c.ProjectedExhaustionAt
			if earliestAny == nil || t.Before(*earliestAny) {
				cp := t
				earliestAny = &cp
			}
			if c.ExhaustsBeforeReset && (earliestBeforeReset == nil || t.Before(*earliestBeforeReset)) {
				cp := t
				earliestBeforeReset = &cp
			}
		}
	}
	if earliestBeforeReset != nil {
		proj.ProjectedExhaustionAt = earliestBeforeReset
		proj.ExhaustsBeforeReset = true
	} else if earliestAny != nil {
		proj.ProjectedExhaustionAt = earliestAny
		proj.ExhaustsBeforeReset = false
	}
	return proj
}
