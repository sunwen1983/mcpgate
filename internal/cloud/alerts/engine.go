package alerts

import (
	"sort"
	"time"
)

// Snapshot is one point-in-time, read-only view gathered by the evaluator
// before calling Evaluate. No field may carry credentials, key plaintext,
// key hashes, session tokens, or full webhook URLs.
type Snapshot struct {
	// Quotas holds per-user monthly tools/call totals for now's UTC month.
	Quotas []UserQuota

	// GatewayUnreachable is true when the evaluator could not read
	// GET /admin/tenants/health on this tick. When true, Servers is ignored
	// (existing active server/gateway health alerts are preserved without
	// resolving) and gateway_unreachable increments toward firing.
	GatewayUnreachable bool

	// Servers holds per-tenant-backend health entries from the gateway
	// snapshot (used when GatewayUnreachable is false).
	Servers []ServerHealth

	// Keys holds per-key abuse counters for now's UTC day.
	Keys []KeyUsage

	// TotalUsageCalls is the all-users current-month SUM(calls + list_calls)
	// from usage_daily, used by usage_flush_stale to detect writes.
	TotalUsageCalls int64

	// Channels holds tenant webhook channel health summaries (host only,
	// never full URL or signing secret), used by channel_failing.
	Channels []ChannelHealth
}

// UserQuota is one tenant's monthly tools/call usage for quota_80 / quota_100.
type UserQuota struct {
	UserID string
	Used   int64
	// Quota is the user's monthly tools/call quota from their plan.
	// When <= 0, DefaultMonthlyQuota (free tier) is used.
	Quota int64
	// Quota80Notified indicates that a quota_80 firing notification was already
	// delivered for this user in the current UTC month. When false and Used
	// reaches 100% of Quota, quota_80 is emitted as StateSuppressed.
	Quota80Notified bool
}

// ServerHealth is one tenant backend entry from the gateway health snapshot.
type ServerHealth struct {
	UserID      string
	ServerID    string
	Server      string // human-readable server name (subject label)
	Breaker     string // BreakerClosed | BreakerHalfOpen | BreakerOpen
	Requests5m  int
	Errors5xx5m int
}

// KeyUsage is one key's daily abuse counters for key_rate_limited / key_wrong_tenant.
type KeyUsage struct {
	KeyID       string
	UserID      string
	Name        string // human-readable key name (never plaintext or hash)
	RateLimited int
	WrongTenant int
}

// ChannelHealth is one tenant webhook channel's health summary for channel_failing.
type ChannelHealth struct {
	ChannelID           string
	UserID              string
	URLHost             string // host only, never full URL or secret
	Enabled             bool
	ConsecutiveFailures int
}

// Desired is one alert instance that should exist in alert_state (firing or
// suppressed) as of the evaluated snapshot.
type Desired struct {
	Rule            RuleID
	Scope           Scope
	UserID          string
	Subject         string
	SubjectLabel    string
	PeriodKey       string
	State           AlertState // StateFiring or StateSuppressed
	Value           float64
	Threshold       float64
	ConsecutiveHits int
	ConsecutiveOK   int
}

// AlertKey identifies a rule instance across episodes or calendar periods
// (everything in alert_state's UNIQUE key except PeriodKey).
type AlertKey struct {
	Rule    RuleID
	UserID  string
	Subject string
}

// InstanceState holds the cross-tick continuity for one AlertKey: pre-fire hit
// count (evaluator memory only per §5.2), active state, resolve hysteresis
// counter, episode number, and notification status.
type InstanceState struct {
	Episode         int
	Active          bool
	ActiveState     AlertState
	ActivePeriodKey string
	Notified        bool
	ConsecutiveHits int
	ConsecutiveOK   int
	LastValue       float64
	LastThreshold   float64
	SubjectLabel    string
}

// State holds the evaluator's in-memory continuity between ticks. The zero
// value is valid for a fresh evaluator. Evaluate never mutates the input State;
// it always returns a fresh next State.
type State struct {
	Instances map[AlertKey]InstanceState

	UsageMonth      string
	UsageHasTotal   bool
	UsageTotal      int64
	UsageStaleSince time.Time
}

// ExistingAlert is the minimal projection of a persisted alert_state row needed
// to rebuild State on evaluator startup/restart without importing the store.
type ExistingAlert struct {
	Rule            RuleID
	UserID          string
	Subject         string
	SubjectLabel    string
	PeriodKey       string
	State           AlertState
	Value           float64
	Threshold       float64
	ConsecutiveHits int
	ConsecutiveOK   int
	Notified        bool
}

// SeedState constructs an initial State from persisted alert_state rows so an
// evaluator restart continues episode counters, resolve hysteresis, and
// quota_80 notification status without duplicating alerts (§4.3, §5.2).
func SeedState(existing []ExistingAlert) State {
	st := State{
		Instances: make(map[AlertKey]InstanceState, len(existing)),
	}
	for _, e := range existing {
		spec, ok := Spec(e.Rule)
		if !ok {
			continue
		}
		key := AlertKey{Rule: e.Rule, UserID: e.UserID, Subject: e.Subject}
		cur := st.Instances[key]

		switch spec.PeriodKind {
		case PeriodEpisode:
			ep, ok := ParseEpisode(e.PeriodKey)
			if ok && ep > cur.Episode {
				cur.Episode = ep
			}
			if e.State == StateFiring {
				cur.Active = true
				cur.ActiveState = StateFiring
				cur.ActivePeriodKey = e.PeriodKey
				cur.Notified = e.Notified
				cur.ConsecutiveHits = e.ConsecutiveHits
				cur.ConsecutiveOK = e.ConsecutiveOK
				cur.LastValue = e.Value
				cur.LastThreshold = e.Threshold
				cur.SubjectLabel = e.SubjectLabel
			}
		case PeriodMonth, PeriodDay:
			// Lexicographic comparison matches chronological order for YYYY-MM and YYYY-MM-DD.
			if cur.ActivePeriodKey == "" || e.PeriodKey > cur.ActivePeriodKey {
				cur.ActivePeriodKey = e.PeriodKey
				cur.Active = (e.State == StateFiring || e.State == StateSuppressed)
				cur.ActiveState = e.State
				cur.Notified = e.Notified
				cur.ConsecutiveHits = e.ConsecutiveHits
				cur.ConsecutiveOK = e.ConsecutiveOK
				cur.LastValue = e.Value
				cur.LastThreshold = e.Threshold
				cur.SubjectLabel = e.SubjectLabel
			} else if e.PeriodKey == cur.ActivePeriodKey {
				cur.Active = cur.Active || e.State == StateFiring || e.State == StateSuppressed
				if e.State == StateFiring || cur.ActiveState == "" {
					cur.ActiveState = e.State
				}
				cur.Notified = cur.Notified || e.Notified
				cur.ConsecutiveHits = max(cur.ConsecutiveHits, e.ConsecutiveHits)
				cur.ConsecutiveOK = e.ConsecutiveOK
				cur.LastValue = e.Value
				cur.LastThreshold = e.Threshold
				if e.SubjectLabel != "" {
					cur.SubjectLabel = e.SubjectLabel
				}
			}
		}

		st.Instances[key] = cur
	}
	return st
}

// Evaluate turns one evaluation snapshot and prior evaluator state into the
// desired alert states as of now (normalized to UTC) plus the next evaluator
// state. It is pure and deterministic: it does not mutate snap or prev and
// performs no I/O.
func Evaluate(snap Snapshot, prev State, now time.Time) ([]Desired, State) {
	now = now.UTC()
	monthKey := now.Format("2006-01")
	dayKey := now.Format("2006-01-02")

	next := State{
		Instances: make(map[AlertKey]InstanceState, len(prev.Instances)),
	}
	var desired []Desired

	evalQuotas(snap, prev, monthKey, &desired, &next)
	evalKeys(snap, prev, dayKey, &desired, &next)
	evalGatewayUnreachable(snap, prev, &desired, &next)
	evalHealthRules(snap, prev, &desired, &next)
	evalUsageFlushStale(snap, prev, now, monthKey, &desired, &next)
	evalChannels(snap, prev, &desired, &next)

	sortDesired(desired)
	return desired, next
}

func evalQuotas(snap Snapshot, prev State, monthKey string, desired *[]Desired, next *State) {
	seenUsers := make(map[string]struct{}, len(snap.Quotas))

	for _, q := range snap.Quotas {
		if q.UserID == "" {
			continue
		}
		seenUsers[q.UserID] = struct{}{}

		key80 := AlertKey{Rule: RuleQuota80, UserID: q.UserID, Subject: q.UserID}
		key100 := AlertKey{Rule: RuleQuota100, UserID: q.UserID, Subject: q.UserID}
		prev80 := prev.Instances[key80]
		prev100 := prev.Instances[key100]

		thresh80 := QuotaThreshold(q.Quota, QuotaWarnPercent)
		thresh100 := QuotaThreshold(q.Quota, QuotaExhaustedPercent)

		prev80SamePeriod := prev80.Active && prev80.ActivePeriodKey == monthKey && (prev80.LastThreshold == 0 || prev80.LastThreshold >= float64(thresh80))
		prev100SamePeriod := prev100.Active && prev100.ActivePeriodKey == monthKey && (prev100.LastThreshold == 0 || prev100.LastThreshold >= float64(thresh100))
		prior80Notified := q.Quota80Notified || (prev80.ActivePeriodKey == monthKey && prev80.Notified)

		fire100 := q.Used >= thresh100 || prev100SamePeriod
		fire80 := q.Used >= thresh80 || prev80SamePeriod

		if fire100 {
			d100 := Desired{
				Rule:            RuleQuota100,
				Scope:           ScopeTenant,
				UserID:          q.UserID,
				Subject:         q.UserID,
				SubjectLabel:    "monthly quota",
				PeriodKey:       monthKey,
				State:           StateFiring,
				Value:           float64(q.Used),
				Threshold:       float64(thresh100),
				ConsecutiveHits: 1,
			}
			*desired = append(*desired, d100)
			next.Instances[key100] = InstanceState{
				Active:          true,
				ActiveState:     StateFiring,
				ActivePeriodKey: monthKey,
				Notified:        prev100.ActivePeriodKey == monthKey && prev100.Notified,
				ConsecutiveHits: 1,
				LastValue:       d100.Value,
				LastThreshold:   d100.Threshold,
				SubjectLabel:    d100.SubjectLabel,
			}

			state80 := StateSuppressed
			if prior80Notified {
				state80 = StateFiring
			}
			d80 := Desired{
				Rule:            RuleQuota80,
				Scope:           ScopeTenant,
				UserID:          q.UserID,
				Subject:         q.UserID,
				SubjectLabel:    "monthly quota",
				PeriodKey:       monthKey,
				State:           state80,
				Value:           float64(q.Used),
				Threshold:       float64(thresh80),
				ConsecutiveHits: 1,
			}
			*desired = append(*desired, d80)
			next.Instances[key80] = InstanceState{
				Active:          true,
				ActiveState:     state80,
				ActivePeriodKey: monthKey,
				Notified:        prior80Notified,
				ConsecutiveHits: 1,
				LastValue:       d80.Value,
				LastThreshold:   d80.Threshold,
				SubjectLabel:    d80.SubjectLabel,
			}
			continue
		}

		if fire80 {
			d80 := Desired{
				Rule:            RuleQuota80,
				Scope:           ScopeTenant,
				UserID:          q.UserID,
				Subject:         q.UserID,
				SubjectLabel:    "monthly quota",
				PeriodKey:       monthKey,
				State:           StateFiring,
				Value:           float64(q.Used),
				Threshold:       float64(thresh80),
				ConsecutiveHits: 1,
			}
			*desired = append(*desired, d80)
			next.Instances[key80] = InstanceState{
				Active:          true,
				ActiveState:     StateFiring,
				ActivePeriodKey: monthKey,
				Notified:        prior80Notified,
				ConsecutiveHits: 1,
				LastValue:       d80.Value,
				LastThreshold:   d80.Threshold,
				SubjectLabel:    d80.SubjectLabel,
			}
		}
	}

	// Preserve active one-shot quota alerts for the current month even if the
	// user was omitted from snap.Quotas; month rollover naturally clears them.
	for k, inst := range prev.Instances {
		if k.Rule != RuleQuota80 && k.Rule != RuleQuota100 {
			continue
		}
		if _, seen := seenUsers[k.UserID]; seen {
			continue
		}
		if !inst.Active || inst.ActivePeriodKey != monthKey {
			continue
		}
		label := inst.SubjectLabel
		if label == "" {
			label = "monthly quota"
		}
		threshold := inst.LastThreshold
		if threshold <= 0 {
			if k.Rule == RuleQuota100 {
				threshold = float64(QuotaThreshold(0, QuotaExhaustedPercent))
			} else {
				threshold = float64(QuotaThreshold(0, QuotaWarnPercent))
			}
		}
		state := inst.ActiveState
		if state == "" {
			state = StateFiring
		}
		*desired = append(*desired, Desired{
			Rule:            k.Rule,
			Scope:           ScopeTenant,
			UserID:          k.UserID,
			Subject:         k.Subject,
			SubjectLabel:    label,
			PeriodKey:       monthKey,
			State:           state,
			Value:           inst.LastValue,
			Threshold:       threshold,
			ConsecutiveHits: max(1, inst.ConsecutiveHits),
		})
		next.Instances[k] = inst
	}
}

func evalKeys(snap Snapshot, prev State, dayKey string, desired *[]Desired, next *State) {
	seenKeys := make(map[string]struct{}, len(snap.Keys))

	for _, ku := range snap.Keys {
		if ku.KeyID == "" {
			continue
		}
		seenKeys[ku.KeyID] = struct{}{}
		label := ku.Name
		if label == "" {
			label = ku.KeyID
		}

		// key_rate_limited (tenant scope)
		keyRL := AlertKey{Rule: RuleKeyRateLimited, UserID: ku.UserID, Subject: ku.KeyID}
		prevRL := prev.Instances[keyRL]
		if ku.RateLimited >= KeyRateLimitedThreshold || (prevRL.Active && prevRL.ActivePeriodKey == dayKey) {
			d := Desired{
				Rule:            RuleKeyRateLimited,
				Scope:           ScopeTenant,
				UserID:          ku.UserID,
				Subject:         ku.KeyID,
				SubjectLabel:    label,
				PeriodKey:       dayKey,
				State:           StateFiring,
				Value:           float64(ku.RateLimited),
				Threshold:       float64(KeyRateLimitedThreshold),
				ConsecutiveHits: 1,
			}
			*desired = append(*desired, d)
			next.Instances[keyRL] = InstanceState{
				Active:          true,
				ActiveState:     StateFiring,
				ActivePeriodKey: dayKey,
				Notified:        prevRL.ActivePeriodKey == dayKey && prevRL.Notified,
				ConsecutiveHits: 1,
				LastValue:       d.Value,
				LastThreshold:   d.Threshold,
				SubjectLabel:    label,
			}
		}

		// key_wrong_tenant (operator scope only — never visible to tenants)
		keyWT := AlertKey{Rule: RuleKeyWrongTenant, UserID: ku.UserID, Subject: ku.KeyID}
		prevWT := prev.Instances[keyWT]
		if ku.WrongTenant >= KeyWrongTenantThreshold || (prevWT.Active && prevWT.ActivePeriodKey == dayKey) {
			d := Desired{
				Rule:            RuleKeyWrongTenant,
				Scope:           ScopeOperator,
				UserID:          ku.UserID,
				Subject:         ku.KeyID,
				SubjectLabel:    label,
				PeriodKey:       dayKey,
				State:           StateFiring,
				Value:           float64(ku.WrongTenant),
				Threshold:       float64(KeyWrongTenantThreshold),
				ConsecutiveHits: 1,
			}
			*desired = append(*desired, d)
			next.Instances[keyWT] = InstanceState{
				Active:          true,
				ActiveState:     StateFiring,
				ActivePeriodKey: dayKey,
				Notified:        prevWT.ActivePeriodKey == dayKey && prevWT.Notified,
				ConsecutiveHits: 1,
				LastValue:       d.Value,
				LastThreshold:   d.Threshold,
				SubjectLabel:    label,
			}
		}
	}

	// Preserve active daily key alerts for the current UTC day if the key was
	// omitted from snap.Keys; UTC day rollover naturally clears them.
	for k, inst := range prev.Instances {
		if k.Rule != RuleKeyRateLimited && k.Rule != RuleKeyWrongTenant {
			continue
		}
		if _, seen := seenKeys[k.Subject]; seen {
			continue
		}
		if !inst.Active || inst.ActivePeriodKey != dayKey {
			continue
		}
		spec, _ := Spec(k.Rule)
		label := inst.SubjectLabel
		if label == "" {
			label = k.Subject
		}
		threshold := float64(KeyRateLimitedThreshold)
		if k.Rule == RuleKeyWrongTenant {
			threshold = float64(KeyWrongTenantThreshold)
		}
		*desired = append(*desired, Desired{
			Rule:            k.Rule,
			Scope:           spec.Scope,
			UserID:          k.UserID,
			Subject:         k.Subject,
			SubjectLabel:    label,
			PeriodKey:       dayKey,
			State:           StateFiring,
			Value:           inst.LastValue,
			Threshold:       threshold,
			ConsecutiveHits: max(1, inst.ConsecutiveHits),
		})
		next.Instances[k] = inst
	}
}

func evalGatewayUnreachable(snap Snapshot, prev State, desired *[]Desired, next *State) {
	key := AlertKey{Rule: RuleGatewayUnreachable, UserID: "", Subject: SubjectGateway}
	spec, _ := Spec(RuleGatewayUnreachable)
	prevInst := prev.Instances[key]

	fireCond := snap.GatewayUnreachable
	resolveCond := !snap.GatewayUnreachable

	val := 0.0
	if fireCond {
		val = float64(prevInst.ConsecutiveHits + 1)
	}
	evalEpisodeRule(key, spec, prevInst, SubjectGateway, fireCond, resolveCond, val, float64(GatewayUnreachableFireTicks), desired, next)
}

func isHealthRule(r RuleID) bool {
	switch r {
	case RuleBackendDown, RuleBackendDegraded, RuleServer5xxRate, RuleGateway5xxRate, RuleDemoBackendDown:
		return true
	default:
		return false
	}
}

func evalHealthRules(snap Snapshot, prev State, desired *[]Desired, next *State) {
	// If the gateway health endpoint could not be read, freeze all health-based
	// rules so active alerts do not falsely resolve during a transient outage.
	if snap.GatewayUnreachable {
		for k, inst := range prev.Instances {
			if !isHealthRule(k.Rule) {
				continue
			}
			next.Instances[k] = inst
			if inst.Active {
				spec, _ := Spec(k.Rule)
				periodKey := inst.ActivePeriodKey
				if periodKey == "" {
					periodKey = FormatEpisode(max(1, inst.Episode))
				}
				*desired = append(*desired, Desired{
					Rule:            k.Rule,
					Scope:           spec.Scope,
					UserID:          k.UserID,
					Subject:         k.Subject,
					SubjectLabel:    inst.SubjectLabel,
					PeriodKey:       periodKey,
					State:           StateFiring,
					Value:           inst.LastValue,
					Threshold:       inst.LastThreshold,
					ConsecutiveHits: inst.ConsecutiveHits,
					ConsecutiveOK:   inst.ConsecutiveOK,
				})
			}
		}
		return
	}

	seenServers := make(map[string]struct{}, len(snap.Servers))
	var totalReqs, totalErrs int64
	demoOpenTenants := make(map[string]struct{})

	downSpec, _ := Spec(RuleBackendDown)
	degradedSpec, _ := Spec(RuleBackendDegraded)
	server5xxSpec, _ := Spec(RuleServer5xxRate)

	for _, srv := range snap.Servers {
		totalReqs += int64(max(0, srv.Requests5m))
		totalErrs += int64(max(0, srv.Errors5xx5m))

		if srv.Server == SubjectDemoEcho && srv.Breaker == BreakerOpen {
			tenantKey := srv.UserID
			if tenantKey == "" {
				tenantKey = srv.ServerID
			}
			demoOpenTenants[tenantKey] = struct{}{}
		}

		if srv.ServerID == "" {
			continue
		}
		seenServers[srv.ServerID] = struct{}{}
		label := srv.Server
		if label == "" {
			label = srv.ServerID
		}

		// 1. backend_down: open in 2 consecutive ticks; closed in 2 consecutive ticks.
		downKey := AlertKey{Rule: RuleBackendDown, UserID: srv.UserID, Subject: srv.ServerID}
		prevDown := prev.Instances[downKey]
		downFire := srv.Breaker == BreakerOpen
		downResolve := srv.Breaker == BreakerClosed
		downVal := 0.0
		if downFire {
			downVal = float64(prevDown.ConsecutiveHits + 1)
		}
		evalEpisodeRule(downKey, downSpec, prevDown, label, downFire, downResolve, downVal, float64(BackendDownFireTicks), desired, next)

		// 2. backend_degraded: half-open OR (requests_5m >= 10 && ratio >= 50%).
		degKey := AlertKey{Rule: RuleBackendDegraded, UserID: srv.UserID, Subject: srv.ServerID}
		prevDeg := prev.Instances[degKey]
		reqs := int64(max(0, srv.Requests5m))
		errs := int64(max(0, srv.Errors5xx5m))
		rate := 0.0
		if reqs > 0 {
			rate = float64(errs) / float64(reqs)
		}
		degFire := srv.Breaker == BreakerHalfOpen || (reqs >= BackendDegradedMinRequests && errs*100 >= reqs*BackendDegraded5xxPercent)
		degResolve := !degFire
		evalEpisodeRule(degKey, degradedSpec, prevDeg, label, degFire, degResolve, rate, BackendDegraded5xxRate, desired, next)

		// 3. server_5xx_rate: ratio >= 25% && requests_5m >= 20;
		//    resolves at (ratio < 10% || requests_5m < 5) for 2 consecutive ticks.
		s5xxKey := AlertKey{Rule: RuleServer5xxRate, UserID: srv.UserID, Subject: srv.ServerID}
		prevS5xx := prev.Instances[s5xxKey]
		s5xxFire := reqs >= Server5xxMinRequests && errs*100 >= reqs*Server5xxFirePercent
		s5xxResolve := reqs < Server5xxResolveMinReqs || errs*100 < reqs*Server5xxResolvePercent
		evalEpisodeRule(s5xxKey, server5xxSpec, prevS5xx, label, s5xxFire, s5xxResolve, rate, Server5xxFireRate, desired, next)
	}

	// Deleted/missing servers in a reachable snapshot resolve immediately (§5.7),
	// preserving their episode counter so a future re-fire would never collide.
	for k, inst := range prev.Instances {
		if k.Rule != RuleBackendDown && k.Rule != RuleBackendDegraded && k.Rule != RuleServer5xxRate {
			continue
		}
		if _, seen := seenServers[k.Subject]; seen {
			continue
		}
		if inst.Episode > 0 {
			next.Instances[k] = InstanceState{Episode: inst.Episode}
		}
	}

	// 4. gateway_5xx_rate: global ratio >= 10% && >= 100 req/5m; resolves at < 5% for 2 ticks.
	gwKey := AlertKey{Rule: RuleGateway5xxRate, UserID: "", Subject: SubjectGlobal}
	gwSpec, _ := Spec(RuleGateway5xxRate)
	prevGW := prev.Instances[gwKey]
	gwRate := 0.0
	if totalReqs > 0 {
		gwRate = float64(totalErrs) / float64(totalReqs)
	}
	gwFire := totalReqs >= Gateway5xxMinRequests && totalErrs*100 >= totalReqs*Gateway5xxFirePercent
	gwResolve := totalReqs == 0 || totalErrs*100 < totalReqs*Gateway5xxResolvePercent
	evalEpisodeRule(gwKey, gwSpec, prevGW, SubjectGlobal, gwFire, gwResolve, gwRate, Gateway5xxFireRate, desired, next)

	// 5. demo_backend_down: >= 3 tenants' demo-echo breakers open; resolves at < 3 for 2 ticks.
	demoKey := AlertKey{Rule: RuleDemoBackendDown, UserID: "", Subject: SubjectDemoEcho}
	demoSpec, _ := Spec(RuleDemoBackendDown)
	prevDemo := prev.Instances[demoKey]
	demoOpen := len(demoOpenTenants)
	demoFire := demoOpen >= DemoBackendDownMinOpenBreakers
	demoResolve := !demoFire
	evalEpisodeRule(demoKey, demoSpec, prevDemo, SubjectDemoEcho, demoFire, demoResolve, float64(demoOpen), float64(DemoBackendDownMinOpenBreakers), desired, next)
}

func evalUsageFlushStale(snap Snapshot, prev State, now time.Time, monthKey string, desired *[]Desired, next *State) {
	key := AlertKey{Rule: RuleUsageFlushStale, UserID: "", Subject: SubjectGateway}
	spec, _ := Spec(RuleUsageFlushStale)
	prevInst := prev.Instances[key]

	var totalReqs int64
	if !snap.GatewayUnreachable {
		for _, srv := range snap.Servers {
			totalReqs += int64(max(0, srv.Requests5m))
		}
	}

	next.UsageHasTotal = true
	next.UsageMonth = monthKey
	next.UsageTotal = snap.TotalUsageCalls

	writeObserved := false
	if prev.UsageHasTotal {
		if prev.UsageMonth == monthKey {
			writeObserved = snap.TotalUsageCalls > prev.UsageTotal
		} else {
			writeObserved = snap.TotalUsageCalls > 0
		}
	}

	if writeObserved {
		next.UsageStaleSince = time.Time{}
		evalEpisodeRule(key, spec, prevInst, "usage flush", false, true, 0, UsageFlushStaleDuration.Minutes(), desired, next)
		return
	}

	if snap.GatewayUnreachable {
		// Cannot observe requests_5m; keep prior staleness timer and active alert.
		next.UsageStaleSince = prev.UsageStaleSince
		if prevInst.Active {
			next.Instances[key] = prevInst
			*desired = append(*desired, Desired{
				Rule:            RuleUsageFlushStale,
				Scope:           ScopeOperator,
				UserID:          "",
				Subject:         SubjectGateway,
				SubjectLabel:    "usage flush",
				PeriodKey:       prevInst.ActivePeriodKey,
				State:           StateFiring,
				Value:           prevInst.LastValue,
				Threshold:       UsageFlushStaleDuration.Minutes(),
				ConsecutiveHits: prevInst.ConsecutiveHits,
				ConsecutiveOK:   prevInst.ConsecutiveOK,
			})
		} else if prevInst.Episode > 0 {
			next.Instances[key] = prevInst
		}
		return
	}

	if totalReqs > 0 {
		staleSince := prev.UsageStaleSince
		if staleSince.IsZero() {
			staleSince = now
		}
		next.UsageStaleSince = staleSince
		staleFor := now.Sub(staleSince)
		fireCond := staleFor >= UsageFlushStaleDuration
		evalEpisodeRule(key, spec, prevInst, "usage flush", fireCond, false, staleFor.Minutes(), UsageFlushStaleDuration.Minutes(), desired, next)
		return
	}

	// No traffic observed (requests_5m == 0). If not firing, reset the timer;
	// if already firing, keep firing until a write is actually observed (§4.1).
	if prevInst.Active {
		next.UsageStaleSince = prev.UsageStaleSince
		val := prevInst.LastValue
		if !prev.UsageStaleSince.IsZero() {
			val = now.Sub(prev.UsageStaleSince).Minutes()
		}
		evalEpisodeRule(key, spec, prevInst, "usage flush", false, false, val, UsageFlushStaleDuration.Minutes(), desired, next)
		return
	}
	next.UsageStaleSince = time.Time{}
	if prevInst.Episode > 0 {
		next.Instances[key] = InstanceState{Episode: prevInst.Episode}
	}
}

func evalChannels(snap Snapshot, prev State, desired *[]Desired, next *State) {
	spec, _ := Spec(RuleChannelFailing)
	seenChannels := make(map[string]struct{}, len(snap.Channels))

	for _, ch := range snap.Channels {
		if ch.ChannelID == "" {
			continue
		}
		seenChannels[ch.ChannelID] = struct{}{}
		label := ch.URLHost
		if label == "" {
			label = "webhook channel"
		}
		key := AlertKey{Rule: RuleChannelFailing, UserID: ch.UserID, Subject: ch.ChannelID}
		prevInst := prev.Instances[key]

		// Fires when channel was auto-disabled after >= 10 consecutive failures;
		// resolves when user re-enables or resets/edits the channel (§4.1, §4.5).
		fireCond := !ch.Enabled && ch.ConsecutiveFailures >= ChannelFailingThreshold
		resolveCond := !fireCond
		evalEpisodeRule(key, spec, prevInst, label, fireCond, resolveCond, float64(ch.ConsecutiveFailures), float64(ChannelFailingThreshold), desired, next)
	}

	// Deleted channels resolve immediately while retaining their episode counter.
	for k, inst := range prev.Instances {
		if k.Rule != RuleChannelFailing {
			continue
		}
		if _, seen := seenChannels[k.Subject]; seen {
			continue
		}
		if inst.Episode > 0 {
			next.Instances[k] = InstanceState{Episode: inst.Episode}
		}
	}
}

func evalEpisodeRule(
	key AlertKey,
	spec RuleSpec,
	prev InstanceState,
	subjectLabel string,
	fireCond bool,
	resolveCond bool,
	value float64,
	threshold float64,
	desired *[]Desired,
	next *State,
) {
	ep := prev.Episode

	if !prev.Active {
		if !fireCond {
			if ep > 0 {
				next.Instances[key] = InstanceState{Episode: ep}
			}
			return
		}
		hits := prev.ConsecutiveHits + 1
		if hits < spec.FireTicks {
			next.Instances[key] = InstanceState{
				Episode:         ep,
				ConsecutiveHits: hits,
			}
			return
		}
		ep++
		periodKey := FormatEpisode(ep)
		inst := InstanceState{
			Episode:         ep,
			Active:          true,
			ActiveState:     StateFiring,
			ActivePeriodKey: periodKey,
			ConsecutiveHits: hits,
			ConsecutiveOK:   0,
			LastValue:       value,
			LastThreshold:   threshold,
			SubjectLabel:    subjectLabel,
		}
		next.Instances[key] = inst
		*desired = append(*desired, Desired{
			Rule:            key.Rule,
			Scope:           spec.Scope,
			UserID:          key.UserID,
			Subject:         key.Subject,
			SubjectLabel:    subjectLabel,
			PeriodKey:       periodKey,
			State:           StateFiring,
			Value:           value,
			Threshold:       threshold,
			ConsecutiveHits: hits,
			ConsecutiveOK:   0,
		})
		return
	}

	// Currently active.
	periodKey := prev.ActivePeriodKey
	if periodKey == "" {
		ep++
		periodKey = FormatEpisode(ep)
	}

	if resolveCond {
		okCount := prev.ConsecutiveOK + 1
		if okCount >= spec.ResolveTicks {
			next.Instances[key] = InstanceState{Episode: ep}
			return
		}
		inst := InstanceState{
			Episode:         ep,
			Active:          true,
			ActiveState:     StateFiring,
			ActivePeriodKey: periodKey,
			Notified:        prev.Notified,
			ConsecutiveHits: prev.ConsecutiveHits,
			ConsecutiveOK:   okCount,
			LastValue:       value,
			LastThreshold:   threshold,
			SubjectLabel:    subjectLabel,
		}
		next.Instances[key] = inst
		*desired = append(*desired, Desired{
			Rule:            key.Rule,
			Scope:           spec.Scope,
			UserID:          key.UserID,
			Subject:         key.Subject,
			SubjectLabel:    subjectLabel,
			PeriodKey:       periodKey,
			State:           StateFiring,
			Value:           value,
			Threshold:       threshold,
			ConsecutiveHits: prev.ConsecutiveHits,
			ConsecutiveOK:   okCount,
		})
		return
	}

	// Still firing (or in hysteresis deadband): reset ConsecutiveOK to 0.
	hits := prev.ConsecutiveHits
	if fireCond {
		hits++
	}
	inst := InstanceState{
		Episode:         ep,
		Active:          true,
		ActiveState:     StateFiring,
		ActivePeriodKey: periodKey,
		Notified:        prev.Notified,
		ConsecutiveHits: hits,
		ConsecutiveOK:   0,
		LastValue:       value,
		LastThreshold:   threshold,
		SubjectLabel:    subjectLabel,
	}
	next.Instances[key] = inst
	*desired = append(*desired, Desired{
		Rule:            key.Rule,
		Scope:           spec.Scope,
		UserID:          key.UserID,
		Subject:         key.Subject,
		SubjectLabel:    subjectLabel,
		PeriodKey:       periodKey,
		State:           StateFiring,
		Value:           value,
		Threshold:       threshold,
		ConsecutiveHits: hits,
		ConsecutiveOK:   0,
	})
}

func sortDesired(ds []Desired) {
	sort.Slice(ds, func(i, j int) bool {
		if ds[i].Rule != ds[j].Rule {
			return ds[i].Rule < ds[j].Rule
		}
		if ds[i].Scope != ds[j].Scope {
			return ds[i].Scope < ds[j].Scope
		}
		if ds[i].UserID != ds[j].UserID {
			return ds[i].UserID < ds[j].UserID
		}
		if ds[i].Subject != ds[j].Subject {
			return ds[i].Subject < ds[j].Subject
		}
		return ds[i].PeriodKey < ds[j].PeriodKey
	})
}
