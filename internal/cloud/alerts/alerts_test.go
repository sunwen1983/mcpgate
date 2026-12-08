package alerts_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

func mustFindDesired(t *testing.T, got []alerts.Desired, rule alerts.RuleID, userID, subject string) alerts.Desired {
	t.Helper()
	for _, d := range got {
		if d.Rule == rule && d.UserID == userID && d.Subject == subject {
			return d
		}
	}
	t.Fatalf("desired alert (%s, user=%q, subject=%q) not found in %+v", rule, userID, subject, got)
	return alerts.Desired{}
}

func assertNoDesired(t *testing.T, got []alerts.Desired, rule alerts.RuleID, userID, subject string) {
	t.Helper()
	for _, d := range got {
		if d.Rule == rule && d.UserID == userID && d.Subject == subject {
			t.Fatalf("expected no desired alert (%s, user=%q, subject=%q), got %+v", rule, userID, subject, d)
		}
	}
}

func TestQuota80AndQuota100(t *testing.T) {
	dec := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name            string
		used            int64
		quota80Notified bool
		want            []alerts.Desired
	}{
		{
			name: "zero usage produces none",
			used: 0,
			want: nil,
		},
		{
			name: "7999 just below quota_80 produces none",
			used: 7999,
			want: nil,
		},
		{
			name: "8000 fires quota_80",
			used: 8000,
			want: []alerts.Desired{
				{
					Rule:            alerts.RuleQuota80,
					Scope:           alerts.ScopeTenant,
					UserID:          "u_1",
					Subject:         "u_1",
					SubjectLabel:    "monthly quota",
					PeriodKey:       "2026-12",
					State:           alerts.StateFiring,
					Value:           8000,
					Threshold:       8000,
					ConsecutiveHits: 1,
				},
			},
		},
		{
			name: "9999 just below quota_100 fires only quota_80",
			used: 9999,
			want: []alerts.Desired{
				{
					Rule:            alerts.RuleQuota80,
					Scope:           alerts.ScopeTenant,
					UserID:          "u_1",
					Subject:         "u_1",
					SubjectLabel:    "monthly quota",
					PeriodKey:       "2026-12",
					State:           alerts.StateFiring,
					Value:           9999,
					Threshold:       8000,
					ConsecutiveHits: 1,
				},
			},
		},
		{
			name:            "10000 without prior quota_80 notification fires quota_100 and suppresses quota_80",
			used:            10000,
			quota80Notified: false,
			want: []alerts.Desired{
				{
					Rule:            alerts.RuleQuota100,
					Scope:           alerts.ScopeTenant,
					UserID:          "u_1",
					Subject:         "u_1",
					SubjectLabel:    "monthly quota",
					PeriodKey:       "2026-12",
					State:           alerts.StateFiring,
					Value:           10000,
					Threshold:       10000,
					ConsecutiveHits: 1,
				},
				{
					Rule:            alerts.RuleQuota80,
					Scope:           alerts.ScopeTenant,
					UserID:          "u_1",
					Subject:         "u_1",
					SubjectLabel:    "monthly quota",
					PeriodKey:       "2026-12",
					State:           alerts.StateSuppressed,
					Value:           10000,
					Threshold:       8000,
					ConsecutiveHits: 1,
				},
			},
		},
		{
			name:            "10050 with prior quota_80 notification keeps quota_80 firing alongside quota_100",
			used:            10050,
			quota80Notified: true,
			want: []alerts.Desired{
				{
					Rule:            alerts.RuleQuota100,
					Scope:           alerts.ScopeTenant,
					UserID:          "u_1",
					Subject:         "u_1",
					SubjectLabel:    "monthly quota",
					PeriodKey:       "2026-12",
					State:           alerts.StateFiring,
					Value:           10050,
					Threshold:       10000,
					ConsecutiveHits: 1,
				},
				{
					Rule:            alerts.RuleQuota80,
					Scope:           alerts.ScopeTenant,
					UserID:          "u_1",
					Subject:         "u_1",
					SubjectLabel:    "monthly quota",
					PeriodKey:       "2026-12",
					State:           alerts.StateFiring,
					Value:           10050,
					Threshold:       8000,
					ConsecutiveHits: 1,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			snap := alerts.Snapshot{
				Quotas: []alerts.UserQuota{
					{UserID: "u_1", Used: tc.used, Quota80Notified: tc.quota80Notified},
				},
			}
			got, _ := alerts.Evaluate(snap, alerts.State{}, dec)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d desired alerts (%+v), want %d (%+v)", len(got), got, len(tc.want), tc.want)
			}
			for _, w := range tc.want {
				d := mustFindDesired(t, got, w.Rule, w.UserID, w.Subject)
				if d != w {
					t.Errorf("got %+v, want %+v", d, w)
				}
			}
		})
	}
}

func TestQuotaMonthRollover(t *testing.T) {
	decEnd := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	janStart := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	// Non-UTC clock whose UTC date is already 2027-01-01.
	nonUTC := time.Date(2026, 12, 31, 20, 0, 0, 0, time.FixedZone("PST", -8*3600))

	gotDec, st := alerts.Evaluate(alerts.Snapshot{
		Quotas: []alerts.UserQuota{{UserID: "u_1", Used: 10000}},
	}, alerts.State{}, decEnd)
	d100Dec := mustFindDesired(t, gotDec, alerts.RuleQuota100, "u_1", "u_1")
	if d100Dec.PeriodKey != "2026-12" || d100Dec.State != alerts.StateFiring {
		t.Fatalf("dec quota_100 = %+v", d100Dec)
	}
	d80Dec := mustFindDesired(t, gotDec, alerts.RuleQuota80, "u_1", "u_1")
	if d80Dec.PeriodKey != "2026-12" || d80Dec.State != alerts.StateSuppressed {
		t.Fatalf("dec quota_80 = %+v", d80Dec)
	}

	// Rollover into January with reset usage clears previous period.
	gotJanZero, st := alerts.Evaluate(alerts.Snapshot{
		Quotas: []alerts.UserQuota{{UserID: "u_1", Used: 0}},
	}, st, janStart)
	if len(gotJanZero) != 0 {
		t.Fatalf("expected no quota alerts after rollover with 0 usage, got %+v", gotJanZero)
	}

	// Hitting 8,000 in January produces period_key "2027-01" (even from non-UTC input).
	gotJan80, _ := alerts.Evaluate(alerts.Snapshot{
		Quotas: []alerts.UserQuota{{UserID: "u_1", Used: 8000}},
	}, st, nonUTC)
	d80Jan := mustFindDesired(t, gotJan80, alerts.RuleQuota80, "u_1", "u_1")
	if d80Jan.PeriodKey != "2027-01" || d80Jan.State != alerts.StateFiring {
		t.Fatalf("jan quota_80 = %+v", d80Jan)
	}
}

func TestBackendDown(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	makeSnap := func(breaker string) alerts.Snapshot {
		return alerts.Snapshot{
			Servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "github", Breaker: breaker},
			},
		}
	}

	type step struct {
		name       string
		snap       alerts.Snapshot
		wantFiring bool
		wantPeriod string
		wantOK     int
	}

	steps := []step{
		{name: "tick 1 closed -> none", snap: makeSnap(alerts.BreakerClosed), wantFiring: false},
		{name: "tick 2 single open -> pre-fire only", snap: makeSnap(alerts.BreakerOpen), wantFiring: false},
		{name: "tick 3 closed resets pre-fire counter", snap: makeSnap(alerts.BreakerClosed), wantFiring: false},
		{name: "tick 4 open again -> pre-fire 1/2", snap: makeSnap(alerts.BreakerOpen), wantFiring: false},
		{name: "tick 5 second consecutive open -> fires ep1", snap: makeSnap(alerts.BreakerOpen), wantFiring: true, wantPeriod: "ep1", wantOK: 0},
		{name: "tick 6 half-open does not count toward resolve", snap: makeSnap(alerts.BreakerHalfOpen), wantFiring: true, wantPeriod: "ep1", wantOK: 0},
		{name: "tick 7 first closed -> hysteresis holds ep1 (ok=1)", snap: makeSnap(alerts.BreakerClosed), wantFiring: true, wantPeriod: "ep1", wantOK: 1},
		{name: "tick 8 flap back to open resets ok=0", snap: makeSnap(alerts.BreakerOpen), wantFiring: true, wantPeriod: "ep1", wantOK: 0},
		{name: "tick 9 first closed again -> ok=1", snap: makeSnap(alerts.BreakerClosed), wantFiring: true, wantPeriod: "ep1", wantOK: 1},
		{name: "tick 10 second consecutive closed -> resolves ep1", snap: makeSnap(alerts.BreakerClosed), wantFiring: false},
		{name: "tick 11 open -> pre-fire 1/2 for ep2", snap: makeSnap(alerts.BreakerOpen), wantFiring: false},
		{name: "tick 12 open -> fires ep2", snap: makeSnap(alerts.BreakerOpen), wantFiring: true, wantPeriod: "ep2", wantOK: 0},
		{name: "tick 13 server deleted (missing from reachable snapshot) -> resolves immediately", snap: alerts.Snapshot{}, wantFiring: false},
	}

	var st alerts.State
	for i, tc := range steps {
		now := base.Add(time.Duration(i) * time.Minute)
		got, next := alerts.Evaluate(tc.snap, st, now)
		st = next
		if !tc.wantFiring {
			assertNoDesired(t, got, alerts.RuleBackendDown, "u_1", "s_1")
			continue
		}
		d := mustFindDesired(t, got, alerts.RuleBackendDown, "u_1", "s_1")
		if d.Scope != alerts.ScopeTenant || d.State != alerts.StateFiring {
			t.Fatalf("%s: unexpected scope/state: %+v", tc.name, d)
		}
		if d.PeriodKey != tc.wantPeriod {
			t.Fatalf("%s: period_key = %q, want %q", tc.name, d.PeriodKey, tc.wantPeriod)
		}
		if d.ConsecutiveOK != tc.wantOK {
			t.Fatalf("%s: consecutive_ok = %d, want %d", tc.name, d.ConsecutiveOK, tc.wantOK)
		}
		if d.SubjectLabel != "github" {
			t.Fatalf("%s: subject_label = %q, want %q", tc.name, d.SubjectLabel, "github")
		}
	}
}

func TestBackendDegraded(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	// Single-tick boundary table test.
	singleTests := []struct {
		name       string
		srv        alerts.ServerHealth
		wantFiring bool
	}{
		{
			name:       "closed with zero traffic -> none",
			srv:        alerts.ServerHealth{UserID: "u_1", ServerID: "s_1", Server: "srv", Breaker: alerts.BreakerClosed, Requests5m: 0, Errors5xx5m: 0},
			wantFiring: false,
		},
		{
			name:       "min-traffic guard: 9 requests all 5xx -> none",
			srv:        alerts.ServerHealth{UserID: "u_1", ServerID: "s_1", Server: "srv", Breaker: alerts.BreakerClosed, Requests5m: 9, Errors5xx5m: 9},
			wantFiring: false,
		},
		{
			name:       "just below 50%: 10 requests 4 5xx (40%) -> none",
			srv:        alerts.ServerHealth{UserID: "u_1", ServerID: "s_1", Server: "srv", Breaker: alerts.BreakerClosed, Requests5m: 10, Errors5xx5m: 4},
			wantFiring: false,
		},
		{
			name:       "at threshold: 10 requests 5 5xx (50%) -> firing",
			srv:        alerts.ServerHealth{UserID: "u_1", ServerID: "s_1", Server: "srv", Breaker: alerts.BreakerClosed, Requests5m: 10, Errors5xx5m: 5},
			wantFiring: true,
		},
		{
			name:       "breaker half-open with zero traffic -> firing",
			srv:        alerts.ServerHealth{UserID: "u_1", ServerID: "s_1", Server: "srv", Breaker: alerts.BreakerHalfOpen, Requests5m: 0, Errors5xx5m: 0},
			wantFiring: true,
		},
	}

	for _, tc := range singleTests {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := alerts.Evaluate(alerts.Snapshot{Servers: []alerts.ServerHealth{tc.srv}}, alerts.State{}, base)
			if !tc.wantFiring {
				assertNoDesired(t, got, alerts.RuleBackendDegraded, "u_1", "s_1")
				return
			}
			d := mustFindDesired(t, got, alerts.RuleBackendDegraded, "u_1", "s_1")
			if d.Scope != alerts.ScopeTenant || d.State != alerts.StateFiring || d.PeriodKey != "ep1" {
				t.Fatalf("unexpected desired: %+v", d)
			}
		})
	}

	// Resolve with 2-tick hysteresis and episode increment.
	healthy := alerts.Snapshot{Servers: []alerts.ServerHealth{{UserID: "u_1", ServerID: "s_1", Server: "srv", Breaker: alerts.BreakerClosed, Requests5m: 20, Errors5xx5m: 0}}}
	halfOpen := alerts.Snapshot{Servers: []alerts.ServerHealth{{UserID: "u_1", ServerID: "s_1", Server: "srv", Breaker: alerts.BreakerHalfOpen, Requests5m: 2, Errors5xx5m: 0}}}

	got, st := alerts.Evaluate(halfOpen, alerts.State{}, base)
	mustFindDesired(t, got, alerts.RuleBackendDegraded, "u_1", "s_1")

	// Tick 2 healthy -> still firing (ok=1)
	got, st = alerts.Evaluate(healthy, st, base.Add(time.Minute))
	d := mustFindDesired(t, got, alerts.RuleBackendDegraded, "u_1", "s_1")
	if d.ConsecutiveOK != 1 || d.PeriodKey != "ep1" {
		t.Fatalf("expected ok=1 on ep1, got %+v", d)
	}

	// Tick 3 healthy -> resolves
	got, st = alerts.Evaluate(healthy, st, base.Add(2*time.Minute))
	assertNoDesired(t, got, alerts.RuleBackendDegraded, "u_1", "s_1")

	// Tick 4 half-open again -> ep2
	got, _ = alerts.Evaluate(halfOpen, st, base.Add(3*time.Minute))
	d = mustFindDesired(t, got, alerts.RuleBackendDegraded, "u_1", "s_1")
	if d.PeriodKey != "ep2" {
		t.Fatalf("expected ep2, got %+v", d)
	}

	// Dashboard-only: verify rule spec has TenantWebhook=false and RenotifyInterval=0.
	spec, ok := alerts.Spec(alerts.RuleBackendDegraded)
	if !ok {
		t.Fatal("missing spec for backend_degraded")
	}
	if !spec.TenantDashboard || spec.TenantWebhook || spec.RenotifyInterval != 0 {
		t.Fatalf("backend_degraded spec = %+v, want dashboard-only no webhook no re-notify", spec)
	}
}

func TestServer5xxRate(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	singleTests := []struct {
		name       string
		reqs       int
		errs       int
		wantFiring bool
	}{
		{name: "min-traffic guard: 19 requests all 5xx -> none", reqs: 19, errs: 19, wantFiring: false},
		{name: "just below 25%: 20 requests 4 5xx (20%) -> none", reqs: 20, errs: 4, wantFiring: false},
		{name: "exact threshold: 20 requests 5 5xx (25%) -> firing", reqs: 20, errs: 5, wantFiring: true},
		{name: "above threshold: 100 requests 30 5xx (30%) -> firing", reqs: 100, errs: 30, wantFiring: true},
	}

	for _, tc := range singleTests {
		t.Run(tc.name, func(t *testing.T) {
			snap := alerts.Snapshot{
				Servers: []alerts.ServerHealth{
					{UserID: "u_1", ServerID: "s_1", Server: "github", Breaker: alerts.BreakerClosed, Requests5m: tc.reqs, Errors5xx5m: tc.errs},
				},
			}
			got, _ := alerts.Evaluate(snap, alerts.State{}, base)
			if !tc.wantFiring {
				assertNoDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")
				return
			}
			d := mustFindDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")
			if d.Scope != alerts.ScopeTenant || d.State != alerts.StateFiring || d.PeriodKey != "ep1" {
				t.Fatalf("unexpected desired: %+v", d)
			}
			if d.Threshold != alerts.Server5xxFireRate {
				t.Fatalf("threshold = %v, want %v", d.Threshold, alerts.Server5xxFireRate)
			}
		})
	}

	// Hysteresis deadband + resolve via <10% for 2 ticks + resolve via requests_5m < 5.
	makeSnap := func(reqs, errs int) alerts.Snapshot {
		return alerts.Snapshot{
			Servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "github", Breaker: alerts.BreakerClosed, Requests5m: reqs, Errors5xx5m: errs},
			},
		}
	}

	// Fire ep1 at 25% (5/20).
	got, st := alerts.Evaluate(makeSnap(20, 5), alerts.State{}, base)
	mustFindDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")

	// Drop to 15% (3/20): in deadband (not < 10% and reqs >= 5) -> stays firing with ok=0.
	got, st = alerts.Evaluate(makeSnap(20, 3), st, base.Add(time.Minute))
	d := mustFindDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")
	if d.ConsecutiveOK != 0 {
		t.Fatalf("15%% deadband should keep ok=0, got %d", d.ConsecutiveOK)
	}

	// Exact 10% (2/20): resolve requires STRICTLY < 10% -> still deadband, ok=0.
	got, st = alerts.Evaluate(makeSnap(20, 2), st, base.Add(2*time.Minute))
	d = mustFindDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")
	if d.ConsecutiveOK != 0 {
		t.Fatalf("exact 10%% should keep ok=0, got %d", d.ConsecutiveOK)
	}

	// 5% (1/20) tick 1 -> ok=1, still firing.
	got, st = alerts.Evaluate(makeSnap(20, 1), st, base.Add(3*time.Minute))
	d = mustFindDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")
	if d.ConsecutiveOK != 1 {
		t.Fatalf("expected ok=1, got %d", d.ConsecutiveOK)
	}

	// 5% (1/20) tick 2 -> resolves!
	got, st = alerts.Evaluate(makeSnap(20, 1), st, base.Add(4*time.Minute))
	assertNoDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")

	// Re-fire -> ep2, then resolve via low traffic (requests_5m < 5) for 2 ticks.
	got, st = alerts.Evaluate(makeSnap(20, 6), st, base.Add(5*time.Minute))
	d = mustFindDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")
	if d.PeriodKey != "ep2" {
		t.Fatalf("expected ep2, got %q", d.PeriodKey)
	}
	got, st = alerts.Evaluate(makeSnap(4, 4), st, base.Add(6*time.Minute))
	d = mustFindDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")
	if d.ConsecutiveOK != 1 {
		t.Fatalf("low-traffic tick 1 expected ok=1, got %d", d.ConsecutiveOK)
	}
	got, _ = alerts.Evaluate(makeSnap(4, 4), st, base.Add(7*time.Minute))
	assertNoDesired(t, got, alerts.RuleServer5xxRate, "u_1", "s_1")
}

func TestGateway5xxRate(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	singleTests := []struct {
		name       string
		servers    []alerts.ServerHealth
		wantFiring bool
	}{
		{
			name: "min-traffic guard: 99 requests all 5xx -> none",
			servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "a", Breaker: alerts.BreakerClosed, Requests5m: 50, Errors5xx5m: 50},
				{UserID: "u_2", ServerID: "s_2", Server: "b", Breaker: alerts.BreakerClosed, Requests5m: 49, Errors5xx5m: 49},
			},
			wantFiring: false,
		},
		{
			name: "just below 10%: 100 requests 9 5xx -> none",
			servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "a", Breaker: alerts.BreakerClosed, Requests5m: 60, Errors5xx5m: 5},
				{UserID: "u_2", ServerID: "s_2", Server: "b", Breaker: alerts.BreakerClosed, Requests5m: 40, Errors5xx5m: 4},
			},
			wantFiring: false,
		},
		{
			name: "exact threshold: 100 requests 10 5xx across servers -> firing",
			servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "a", Breaker: alerts.BreakerClosed, Requests5m: 60, Errors5xx5m: 6},
				{UserID: "u_2", ServerID: "s_2", Server: "b", Breaker: alerts.BreakerClosed, Requests5m: 40, Errors5xx5m: 4},
			},
			wantFiring: true,
		},
	}

	for _, tc := range singleTests {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := alerts.Evaluate(alerts.Snapshot{Servers: tc.servers}, alerts.State{}, base)
			if !tc.wantFiring {
				assertNoDesired(t, got, alerts.RuleGateway5xxRate, "", alerts.SubjectGlobal)
				return
			}
			d := mustFindDesired(t, got, alerts.RuleGateway5xxRate, "", alerts.SubjectGlobal)
			if d.Scope != alerts.ScopeOperator || d.UserID != "" || d.PeriodKey != "ep1" {
				t.Fatalf("unexpected desired: %+v", d)
			}
		})
	}

	// Deadband [5%, 10%) and 2-tick resolve < 5%.
	mk := func(reqs, errs int) alerts.Snapshot {
		return alerts.Snapshot{
			Servers: []alerts.ServerHealth{{UserID: "u_1", ServerID: "s_1", Server: "a", Breaker: alerts.BreakerClosed, Requests5m: reqs, Errors5xx5m: errs}},
		}
	}
	got, st := alerts.Evaluate(mk(100, 10), alerts.State{}, base)
	mustFindDesired(t, got, alerts.RuleGateway5xxRate, "", alerts.SubjectGlobal)

	// 5% (5/100) is NOT < 5% -> stays firing with ok=0.
	got, st = alerts.Evaluate(mk(100, 5), st, base.Add(time.Minute))
	d := mustFindDesired(t, got, alerts.RuleGateway5xxRate, "", alerts.SubjectGlobal)
	if d.ConsecutiveOK != 0 {
		t.Fatalf("5%% should not increment ok, got %d", d.ConsecutiveOK)
	}

	// 4% (4/100) tick 1 -> ok=1.
	got, st = alerts.Evaluate(mk(100, 4), st, base.Add(2*time.Minute))
	d = mustFindDesired(t, got, alerts.RuleGateway5xxRate, "", alerts.SubjectGlobal)
	if d.ConsecutiveOK != 1 {
		t.Fatalf("expected ok=1, got %d", d.ConsecutiveOK)
	}

	// 0/0 tick 2 -> resolves!
	got, st = alerts.Evaluate(mk(0, 0), st, base.Add(3*time.Minute))
	assertNoDesired(t, got, alerts.RuleGateway5xxRate, "", alerts.SubjectGlobal)

	// Re-fire -> ep2.
	got, _ = alerts.Evaluate(mk(100, 12), st, base.Add(4*time.Minute))
	d = mustFindDesired(t, got, alerts.RuleGateway5xxRate, "", alerts.SubjectGlobal)
	if d.PeriodKey != "ep2" {
		t.Fatalf("expected ep2, got %q", d.PeriodKey)
	}
}

func TestDemoBackendDown(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	singleTests := []struct {
		name       string
		servers    []alerts.ServerHealth
		wantFiring bool
	}{
		{
			name: "2 tenants demo-echo open -> none",
			servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "demo-echo", Breaker: alerts.BreakerOpen},
				{UserID: "u_2", ServerID: "s_2", Server: "demo-echo", Breaker: alerts.BreakerOpen},
			},
			wantFiring: false,
		},
		{
			name: "2 open + 1 half-open demo-echo -> none",
			servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "demo-echo", Breaker: alerts.BreakerOpen},
				{UserID: "u_2", ServerID: "s_2", Server: "demo-echo", Breaker: alerts.BreakerOpen},
				{UserID: "u_3", ServerID: "s_3", Server: "demo-echo", Breaker: alerts.BreakerHalfOpen},
			},
			wantFiring: false,
		},
		{
			name: "3 non-demo servers open -> none",
			servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "github", Breaker: alerts.BreakerOpen},
				{UserID: "u_2", ServerID: "s_2", Server: "github", Breaker: alerts.BreakerOpen},
				{UserID: "u_3", ServerID: "s_3", Server: "github", Breaker: alerts.BreakerOpen},
			},
			wantFiring: false,
		},
		{
			name: "3 tenants demo-echo open -> firing",
			servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "demo-echo", Breaker: alerts.BreakerOpen},
				{UserID: "u_2", ServerID: "s_2", Server: "demo-echo", Breaker: alerts.BreakerOpen},
				{UserID: "u_3", ServerID: "s_3", Server: "demo-echo", Breaker: alerts.BreakerOpen},
			},
			wantFiring: true,
		},
	}

	for _, tc := range singleTests {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := alerts.Evaluate(alerts.Snapshot{Servers: tc.servers}, alerts.State{}, base)
			if !tc.wantFiring {
				assertNoDesired(t, got, alerts.RuleDemoBackendDown, "", alerts.SubjectDemoEcho)
				return
			}
			d := mustFindDesired(t, got, alerts.RuleDemoBackendDown, "", alerts.SubjectDemoEcho)
			if d.Scope != alerts.ScopeOperator || d.UserID != "" || d.Value != 3 || d.Threshold != 3 || d.PeriodKey != "ep1" {
				t.Fatalf("unexpected desired: %+v", d)
			}
		})
	}

	// Resolve with 2-tick hysteresis.
	downSnap := alerts.Snapshot{Servers: []alerts.ServerHealth{
		{UserID: "u_1", ServerID: "s_1", Server: "demo-echo", Breaker: alerts.BreakerOpen},
		{UserID: "u_2", ServerID: "s_2", Server: "demo-echo", Breaker: alerts.BreakerOpen},
		{UserID: "u_3", ServerID: "s_3", Server: "demo-echo", Breaker: alerts.BreakerOpen},
	}}
	okSnap := alerts.Snapshot{Servers: []alerts.ServerHealth{
		{UserID: "u_1", ServerID: "s_1", Server: "demo-echo", Breaker: alerts.BreakerOpen},
		{UserID: "u_2", ServerID: "s_2", Server: "demo-echo", Breaker: alerts.BreakerOpen},
		{UserID: "u_3", ServerID: "s_3", Server: "demo-echo", Breaker: alerts.BreakerClosed},
	}}

	got, st := alerts.Evaluate(downSnap, alerts.State{}, base)
	mustFindDesired(t, got, alerts.RuleDemoBackendDown, "", alerts.SubjectDemoEcho)

	got, st = alerts.Evaluate(okSnap, st, base.Add(time.Minute))
	d := mustFindDesired(t, got, alerts.RuleDemoBackendDown, "", alerts.SubjectDemoEcho)
	if d.ConsecutiveOK != 1 {
		t.Fatalf("expected ok=1, got %d", d.ConsecutiveOK)
	}

	got, st = alerts.Evaluate(okSnap, st, base.Add(2*time.Minute))
	assertNoDesired(t, got, alerts.RuleDemoBackendDown, "", alerts.SubjectDemoEcho)

	got, _ = alerts.Evaluate(downSnap, st, base.Add(3*time.Minute))
	d = mustFindDesired(t, got, alerts.RuleDemoBackendDown, "", alerts.SubjectDemoEcho)
	if d.PeriodKey != "ep2" {
		t.Fatalf("expected ep2, got %q", d.PeriodKey)
	}
}

func TestKeyRateLimitedAndWrongTenant(t *testing.T) {
	day1 := time.Date(2026, 12, 8, 23, 55, 0, 0, time.UTC)
	day2 := time.Date(2026, 12, 9, 0, 5, 0, 0, time.UTC)

	tests := []struct {
		name          string
		key           alerts.KeyUsage
		wantRateLimit bool
		wantWrongTen  bool
	}{
		{
			name:          "just below both thresholds -> none",
			key:           alerts.KeyUsage{KeyID: "k_1", UserID: "u_1", Name: "cli", RateLimited: 999, WrongTenant: 9},
			wantRateLimit: false,
			wantWrongTen:  false,
		},
		{
			name:          "rate_limited at 1000 fires tenant-scoped alert",
			key:           alerts.KeyUsage{KeyID: "k_1", UserID: "u_1", Name: "cli", RateLimited: 1000, WrongTenant: 0},
			wantRateLimit: true,
			wantWrongTen:  false,
		},
		{
			name:          "wrong_tenant at 10 fires operator-scoped alert",
			key:           alerts.KeyUsage{KeyID: "k_1", UserID: "u_1", Name: "cli", RateLimited: 0, WrongTenant: 10},
			wantRateLimit: false,
			wantWrongTen:  true,
		},
		{
			name:          "both above threshold fire independently with distinct scopes",
			key:           alerts.KeyUsage{KeyID: "k_1", UserID: "u_1", Name: "cli", RateLimited: 1200, WrongTenant: 15},
			wantRateLimit: true,
			wantWrongTen:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := alerts.Evaluate(alerts.Snapshot{Keys: []alerts.KeyUsage{tc.key}}, alerts.State{}, day1)
			if tc.wantRateLimit {
				d := mustFindDesired(t, got, alerts.RuleKeyRateLimited, "u_1", "k_1")
				if d.Scope != alerts.ScopeTenant || d.PeriodKey != "2026-12-08" || d.Threshold != 1000 || d.SubjectLabel != "cli" {
					t.Fatalf("unexpected key_rate_limited desired: %+v", d)
				}
			} else {
				assertNoDesired(t, got, alerts.RuleKeyRateLimited, "u_1", "k_1")
			}

			if tc.wantWrongTen {
				d := mustFindDesired(t, got, alerts.RuleKeyWrongTenant, "u_1", "k_1")
				if d.Scope != alerts.ScopeOperator || d.PeriodKey != "2026-12-08" || d.Threshold != 10 || d.SubjectLabel != "cli" {
					t.Fatalf("unexpected key_wrong_tenant desired: %+v", d)
				}
			} else {
				assertNoDesired(t, got, alerts.RuleKeyWrongTenant, "u_1", "k_1")
			}
		})
	}

	// Day rollover resets previous day's alerts and emits new YYYY-MM-DD period key.
	got1, st := alerts.Evaluate(alerts.Snapshot{
		Keys: []alerts.KeyUsage{{KeyID: "k_1", UserID: "u_1", Name: "cli", RateLimited: 1000, WrongTenant: 10}},
	}, alerts.State{}, day1)
	if len(got1) != 2 {
		t.Fatalf("day1 expected 2 alerts, got %+v", got1)
	}

	got2Empty, st := alerts.Evaluate(alerts.Snapshot{
		Keys: []alerts.KeyUsage{{KeyID: "k_1", UserID: "u_1", Name: "cli", RateLimited: 0, WrongTenant: 0}},
	}, st, day2)
	if len(got2Empty) != 0 {
		t.Fatalf("day2 with 0 counters expected 0 alerts, got %+v", got2Empty)
	}

	got2Fire, _ := alerts.Evaluate(alerts.Snapshot{
		Keys: []alerts.KeyUsage{{KeyID: "k_1", UserID: "u_1", Name: "cli", RateLimited: 1000, WrongTenant: 10}},
	}, st, day2)
	dRL := mustFindDesired(t, got2Fire, alerts.RuleKeyRateLimited, "u_1", "k_1")
	dWT := mustFindDesired(t, got2Fire, alerts.RuleKeyWrongTenant, "u_1", "k_1")
	if dRL.PeriodKey != "2026-12-09" || dWT.PeriodKey != "2026-12-09" {
		t.Fatalf("expected 2026-12-09 period keys, got rl=%q wt=%q", dRL.PeriodKey, dWT.PeriodKey)
	}
}

func TestGatewayUnreachable(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	unreach := alerts.Snapshot{GatewayUnreachable: true}
	reach := alerts.Snapshot{GatewayUnreachable: false}

	type step struct {
		name       string
		snap       alerts.Snapshot
		wantFiring bool
		wantPeriod string
		wantVal    float64
	}
	steps := []step{
		{name: "tick 1 unreachable -> 1/3", snap: unreach, wantFiring: false},
		{name: "tick 2 unreachable -> 2/3 (just below)", snap: unreach, wantFiring: false},
		{name: "tick 3 reachable resets counter", snap: reach, wantFiring: false},
		{name: "tick 4 unreachable -> 1/3", snap: unreach, wantFiring: false},
		{name: "tick 5 unreachable -> 2/3", snap: unreach, wantFiring: false},
		{name: "tick 6 unreachable -> 3/3 fires ep1", snap: unreach, wantFiring: true, wantPeriod: "ep1", wantVal: 3},
		{name: "tick 7 still unreachable -> ep1 val=4", snap: unreach, wantFiring: true, wantPeriod: "ep1", wantVal: 4},
		{name: "tick 8 1 successful read -> resolves immediately", snap: reach, wantFiring: false},
		{name: "tick 9 unreachable -> 1/3", snap: unreach, wantFiring: false},
		{name: "tick 10 unreachable -> 2/3", snap: unreach, wantFiring: false},
		{name: "tick 11 unreachable -> 3/3 fires ep2", snap: unreach, wantFiring: true, wantPeriod: "ep2", wantVal: 3},
	}

	var st alerts.State
	for i, tc := range steps {
		got, next := alerts.Evaluate(tc.snap, st, base.Add(time.Duration(i)*time.Minute))
		st = next
		if !tc.wantFiring {
			assertNoDesired(t, got, alerts.RuleGatewayUnreachable, "", alerts.SubjectGateway)
			continue
		}
		d := mustFindDesired(t, got, alerts.RuleGatewayUnreachable, "", alerts.SubjectGateway)
		if d.Scope != alerts.ScopeOperator || d.UserID != "" || d.PeriodKey != tc.wantPeriod || d.Value != tc.wantVal || d.Threshold != 3 {
			t.Fatalf("%s: unexpected desired: %+v", tc.name, d)
		}
	}
}

func TestGatewayUnreachablePreservesActiveServerAlerts(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	openSnap := alerts.Snapshot{
		Servers: []alerts.ServerHealth{{UserID: "u_1", ServerID: "s_1", Server: "github", Breaker: alerts.BreakerOpen}},
	}
	_, st := alerts.Evaluate(openSnap, alerts.State{}, base)
	got, st := alerts.Evaluate(openSnap, st, base.Add(time.Minute))
	mustFindDesired(t, got, alerts.RuleBackendDown, "u_1", "s_1")

	// Gateway becomes unreachable for 2 ticks: backend_down must NOT falsely resolve.
	got, st = alerts.Evaluate(alerts.Snapshot{GatewayUnreachable: true}, st, base.Add(2*time.Minute))
	mustFindDesired(t, got, alerts.RuleBackendDown, "u_1", "s_1")
	got, _ = alerts.Evaluate(alerts.Snapshot{GatewayUnreachable: true}, st, base.Add(3*time.Minute))
	mustFindDesired(t, got, alerts.RuleBackendDown, "u_1", "s_1")
}

func TestUsageFlushStale(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	withTraffic := func(total int64, reqs int) alerts.Snapshot {
		return alerts.Snapshot{
			TotalUsageCalls: total,
			Servers: []alerts.ServerHealth{
				{UserID: "u_1", ServerID: "s_1", Server: "github", Breaker: alerts.BreakerClosed, Requests5m: reqs},
			},
		}
	}

	// Min-traffic guard: 20 minutes with requests_5m == 0 never fires.
	var st alerts.State
	_, st = alerts.Evaluate(withTraffic(100, 0), st, base)
	got, _ := alerts.Evaluate(withTraffic(100, 0), st, base.Add(20*time.Minute))
	assertNoDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)

	// Traffic present without writes: 14m -> none, 15m -> fires ep1, write observed -> resolves in 1 tick.
	st = alerts.State{}
	got, st = alerts.Evaluate(withTraffic(100, 5), st, base)
	assertNoDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)

	got, st = alerts.Evaluate(withTraffic(100, 5), st, base.Add(14*time.Minute))
	assertNoDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)

	got, st = alerts.Evaluate(withTraffic(100, 5), st, base.Add(15*time.Minute))
	d := mustFindDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)
	if d.Scope != alerts.ScopeOperator || d.UserID != "" || d.PeriodKey != "ep1" || d.Value != 15 || d.Threshold != 15 {
		t.Fatalf("unexpected usage_flush_stale desired: %+v", d)
	}

	// Write observed (100 -> 105) resolves immediately on 1 tick.
	got, st = alerts.Evaluate(withTraffic(105, 5), st, base.Add(16*time.Minute))
	assertNoDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)

	// Re-stale after another 15m produces ep2.
	got, st = alerts.Evaluate(withTraffic(105, 5), st, base.Add(17*time.Minute))
	assertNoDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)
	got, st = alerts.Evaluate(withTraffic(105, 5), st, base.Add(32*time.Minute))
	d = mustFindDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)
	if d.PeriodKey != "ep2" {
		t.Fatalf("expected ep2, got %q", d.PeriodKey)
	}

	// While firing, traffic dropping to 0 without an observed write keeps firing.
	got, st = alerts.Evaluate(withTraffic(105, 0), st, base.Add(33*time.Minute))
	mustFindDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)

	// Write observed resolves ep2.
	got, _ = alerts.Evaluate(withTraffic(106, 0), st, base.Add(34*time.Minute))
	assertNoDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)

	// Traffic stopping before 15m resets the stale timer.
	st = alerts.State{}
	_, st = alerts.Evaluate(withTraffic(10, 5), st, base)
	_, st = alerts.Evaluate(withTraffic(10, 0), st, base.Add(10*time.Minute))
	got, _ = alerts.Evaluate(withTraffic(10, 5), st, base.Add(20*time.Minute))
	assertNoDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)

	// Month rollover with 0 new usage does not falsely count as a write.
	dec2355 := time.Date(2026, 12, 31, 23, 55, 0, 0, time.UTC)
	jan0010 := time.Date(2027, 1, 1, 0, 10, 0, 0, time.UTC)
	st = alerts.State{}
	_, st = alerts.Evaluate(withTraffic(5000, 5), st, dec2355)
	got, st = alerts.Evaluate(withTraffic(0, 5), st, jan0010)
	mustFindDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)
	// First write in January resolves it.
	got, _ = alerts.Evaluate(withTraffic(1, 5), st, jan0010.Add(time.Minute))
	assertNoDesired(t, got, alerts.RuleUsageFlushStale, "", alerts.SubjectGateway)
}

func TestChannelFailing(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		ch         alerts.ChannelHealth
		wantFiring bool
	}{
		{
			name:       "enabled with 9 failures -> none",
			ch:         alerts.ChannelHealth{ChannelID: "ch_1", UserID: "u_1", URLHost: "hooks.slack.com", Enabled: true, ConsecutiveFailures: 9},
			wantFiring: false,
		},
		{
			name:       "manually disabled with 9 failures -> none",
			ch:         alerts.ChannelHealth{ChannelID: "ch_1", UserID: "u_1", URLHost: "hooks.slack.com", Enabled: false, ConsecutiveFailures: 9},
			wantFiring: false,
		},
		{
			name:       "re-enabled channel with stale 10 failures -> none",
			ch:         alerts.ChannelHealth{ChannelID: "ch_1", UserID: "u_1", URLHost: "hooks.slack.com", Enabled: true, ConsecutiveFailures: 10},
			wantFiring: false,
		},
		{
			name:       "auto-disabled after 10 failures -> firing",
			ch:         alerts.ChannelHealth{ChannelID: "ch_1", UserID: "u_1", URLHost: "hooks.slack.com", Enabled: false, ConsecutiveFailures: 10},
			wantFiring: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := alerts.Evaluate(alerts.Snapshot{Channels: []alerts.ChannelHealth{tc.ch}}, alerts.State{}, base)
			if !tc.wantFiring {
				assertNoDesired(t, got, alerts.RuleChannelFailing, "u_1", "ch_1")
				return
			}
			d := mustFindDesired(t, got, alerts.RuleChannelFailing, "u_1", "ch_1")
			if d.Scope != alerts.ScopeTenant || d.SubjectLabel != "hooks.slack.com" || d.PeriodKey != "ep1" || d.Value != 10 || d.Threshold != 10 {
				t.Fatalf("unexpected desired: %+v", d)
			}
		})
	}

	// Re-enabling resolves immediately; auto-disabling again yields ep2.
	failing := alerts.Snapshot{Channels: []alerts.ChannelHealth{{ChannelID: "ch_1", UserID: "u_1", URLHost: "hooks.slack.com", Enabled: false, ConsecutiveFailures: 10}}}
	reenabled := alerts.Snapshot{Channels: []alerts.ChannelHealth{{ChannelID: "ch_1", UserID: "u_1", URLHost: "hooks.slack.com", Enabled: true, ConsecutiveFailures: 0}}}

	got, st := alerts.Evaluate(failing, alerts.State{}, base)
	mustFindDesired(t, got, alerts.RuleChannelFailing, "u_1", "ch_1")

	got, st = alerts.Evaluate(reenabled, st, base.Add(time.Minute))
	assertNoDesired(t, got, alerts.RuleChannelFailing, "u_1", "ch_1")

	got, st = alerts.Evaluate(failing, st, base.Add(2*time.Minute))
	d := mustFindDesired(t, got, alerts.RuleChannelFailing, "u_1", "ch_1")
	if d.PeriodKey != "ep2" {
		t.Fatalf("expected ep2, got %q", d.PeriodKey)
	}

	// Deleted channel resolves immediately.
	got, _ = alerts.Evaluate(alerts.Snapshot{}, st, base.Add(3*time.Minute))
	assertNoDesired(t, got, alerts.RuleChannelFailing, "u_1", "ch_1")
}

func TestRuleSpecsMatchSpec41And46(t *testing.T) {
	all := alerts.AllRules()
	if len(all) != 12 {
		t.Fatalf("expected 12 rules per spec §4.1, got %d", len(all))
	}

	want := map[alerts.RuleID]alerts.RuleSpec{
		alerts.RuleQuota80: {
			ID: alerts.RuleQuota80, Scope: alerts.ScopeTenant, PeriodKind: alerts.PeriodMonth,
			FireTicks: 1, ResolveTicks: 0, RenotifyInterval: 0,
			TenantDashboard: true, TenantWebhook: true, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookDigest,
		},
		alerts.RuleQuota100: {
			ID: alerts.RuleQuota100, Scope: alerts.ScopeTenant, PeriodKind: alerts.PeriodMonth,
			FireTicks: 1, ResolveTicks: 0, RenotifyInterval: 0,
			TenantDashboard: true, TenantWebhook: true, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookImmediate,
		},
		alerts.RuleBackendDown: {
			ID: alerts.RuleBackendDown, Scope: alerts.ScopeTenant, PeriodKind: alerts.PeriodEpisode,
			FireTicks: 2, ResolveTicks: 2, RenotifyInterval: 6 * time.Hour,
			TenantDashboard: true, TenantWebhook: true, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookNone,
		},
		alerts.RuleBackendDegraded: {
			ID: alerts.RuleBackendDegraded, Scope: alerts.ScopeTenant, PeriodKind: alerts.PeriodEpisode,
			FireTicks: 1, ResolveTicks: 2, RenotifyInterval: 0,
			TenantDashboard: true, TenantWebhook: false, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookNone,
		},
		alerts.RuleServer5xxRate: {
			ID: alerts.RuleServer5xxRate, Scope: alerts.ScopeTenant, PeriodKind: alerts.PeriodEpisode,
			FireTicks: 1, ResolveTicks: 2, RenotifyInterval: 6 * time.Hour,
			TenantDashboard: true, TenantWebhook: true, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookNone,
		},
		alerts.RuleGateway5xxRate: {
			ID: alerts.RuleGateway5xxRate, Scope: alerts.ScopeOperator, PeriodKind: alerts.PeriodEpisode,
			FireTicks: 1, ResolveTicks: 2, RenotifyInterval: 1 * time.Hour,
			TenantDashboard: false, TenantWebhook: false, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookImmediate,
		},
		alerts.RuleDemoBackendDown: {
			ID: alerts.RuleDemoBackendDown, Scope: alerts.ScopeOperator, PeriodKind: alerts.PeriodEpisode,
			FireTicks: 1, ResolveTicks: 2, RenotifyInterval: 1 * time.Hour,
			TenantDashboard: false, TenantWebhook: false, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookImmediate,
		},
		alerts.RuleKeyRateLimited: {
			ID: alerts.RuleKeyRateLimited, Scope: alerts.ScopeTenant, PeriodKind: alerts.PeriodDay,
			FireTicks: 1, ResolveTicks: 0, RenotifyInterval: 0,
			TenantDashboard: true, TenantWebhook: true, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookNone,
		},
		alerts.RuleKeyWrongTenant: {
			ID: alerts.RuleKeyWrongTenant, Scope: alerts.ScopeOperator, PeriodKind: alerts.PeriodDay,
			FireTicks: 1, ResolveTicks: 0, RenotifyInterval: 0,
			TenantDashboard: false, TenantWebhook: false, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookImmediate,
		},
		alerts.RuleGatewayUnreachable: {
			ID: alerts.RuleGatewayUnreachable, Scope: alerts.ScopeOperator, PeriodKind: alerts.PeriodEpisode,
			FireTicks: 3, ResolveTicks: 1, RenotifyInterval: 1 * time.Hour,
			TenantDashboard: false, TenantWebhook: false, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookImmediate,
		},
		alerts.RuleUsageFlushStale: {
			ID: alerts.RuleUsageFlushStale, Scope: alerts.ScopeOperator, PeriodKind: alerts.PeriodEpisode,
			FireTicks: 1, ResolveTicks: 1, RenotifyInterval: 1 * time.Hour,
			TenantDashboard: false, TenantWebhook: false, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookImmediate,
		},
		alerts.RuleChannelFailing: {
			ID: alerts.RuleChannelFailing, Scope: alerts.ScopeTenant, PeriodKind: alerts.PeriodEpisode,
			FireTicks: 1, ResolveTicks: 1, RenotifyInterval: 0,
			TenantDashboard: true, TenantWebhook: false, OperatorDashboard: true, OperatorWebhook: alerts.OperatorWebhookNone,
		},
	}

	for id, w := range want {
		got, ok := alerts.Spec(id)
		if !ok {
			t.Fatalf("Spec(%q) not found", id)
		}
		if got != w {
			t.Errorf("Spec(%q) = %+v, want %+v", id, got, w)
		}
	}
}

func TestSeedStateRestartContinuity(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	st := alerts.SeedState([]alerts.ExistingAlert{
		// Resolved ep2 for backend_down -> next episode must be ep3.
		{Rule: alerts.RuleBackendDown, UserID: "u_1", Subject: "s_1", PeriodKey: "ep2", State: alerts.StateResolved},
		// Active ep1 for server_5xx_rate with ok=1 -> one more ok tick resolves it.
		{Rule: alerts.RuleServer5xxRate, UserID: "u_1", Subject: "s_2", SubjectLabel: "api", PeriodKey: "ep1", State: alerts.StateFiring, ConsecutiveHits: 1, ConsecutiveOK: 1},
		// Already notified quota_80 -> hitting 10000 must NOT suppress quota_80.
		{Rule: alerts.RuleQuota80, UserID: "u_1", Subject: "u_1", PeriodKey: "2026-12", State: alerts.StateFiring, Notified: true},
	})

	snap := alerts.Snapshot{
		Quotas: []alerts.UserQuota{{UserID: "u_1", Used: 10000}},
		Servers: []alerts.ServerHealth{
			{UserID: "u_1", ServerID: "s_1", Server: "github", Breaker: alerts.BreakerOpen},
			{UserID: "u_1", ServerID: "s_2", Server: "api", Breaker: alerts.BreakerClosed, Requests5m: 20, Errors5xx5m: 0},
		},
	}

	// Tick 1 after restart: s_2 resolves (ok 1->2), s_1 pre-fires 1/2, quota_80 stays firing (not suppressed).
	got1, st := alerts.Evaluate(snap, st, now)
	assertNoDesired(t, got1, alerts.RuleServer5xxRate, "u_1", "s_2")
	assertNoDesired(t, got1, alerts.RuleBackendDown, "u_1", "s_1")
	d80 := mustFindDesired(t, got1, alerts.RuleQuota80, "u_1", "u_1")
	if d80.State != alerts.StateFiring {
		t.Fatalf("quota_80 should remain firing after prior notification, got %+v", d80)
	}
	mustFindDesired(t, got1, alerts.RuleQuota100, "u_1", "u_1")

	// Tick 2 after restart: s_1 fires as ep3 (not ep1).
	got2, _ := alerts.Evaluate(snap, st, now.Add(time.Minute))
	dDown := mustFindDesired(t, got2, alerts.RuleBackendDown, "u_1", "s_1")
	if dDown.PeriodKey != "ep3" {
		t.Fatalf("expected ep3 after resolved ep2, got %q", dDown.PeriodKey)
	}

	// Prior month notified quota_80 must NOT leak Notified into the new month.
	stCrossMonth := alerts.SeedState([]alerts.ExistingAlert{
		{Rule: alerts.RuleQuota80, UserID: "u_2", Subject: "u_2", PeriodKey: "2026-11", State: alerts.StateFiring, Notified: true},
		{Rule: alerts.RuleQuota80, UserID: "u_2", Subject: "u_2", PeriodKey: "2026-12", State: alerts.StateSuppressed, Notified: false},
	})
	gotCross, _ := alerts.Evaluate(alerts.Snapshot{
		Quotas: []alerts.UserQuota{{UserID: "u_2", Used: 10000}},
	}, stCrossMonth, now)
	d80u2 := mustFindDesired(t, gotCross, alerts.RuleQuota80, "u_2", "u_2")
	if d80u2.State != alerts.StateSuppressed {
		t.Fatalf("expected Dec quota_80 suppressed despite Nov notification, got %+v", d80u2)
	}
}

func TestTenantIsolationSameServerName(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	snap := alerts.Snapshot{
		Servers: []alerts.ServerHealth{
			{UserID: "u_a", ServerID: "s_a", Server: "github", Breaker: alerts.BreakerOpen, Requests5m: 20, Errors5xx5m: 20},
			{UserID: "u_b", ServerID: "s_b", Server: "github", Breaker: alerts.BreakerClosed, Requests5m: 20, Errors5xx5m: 0},
		},
	}
	_, st := alerts.Evaluate(snap, alerts.State{}, now)
	got, _ := alerts.Evaluate(snap, st, now.Add(time.Minute))

	mustFindDesired(t, got, alerts.RuleBackendDown, "u_a", "s_a")
	mustFindDesired(t, got, alerts.RuleServer5xxRate, "u_a", "s_a")
	assertNoDesired(t, got, alerts.RuleBackendDown, "u_b", "s_b")
	assertNoDesired(t, got, alerts.RuleServer5xxRate, "u_b", "s_b")
}

func TestParseAndFormatEpisode(t *testing.T) {
	if got := alerts.FormatEpisode(7); got != "ep7" {
		t.Fatalf("FormatEpisode(7) = %q, want ep7", got)
	}
	cases := []struct {
		in     string
		wantN  int
		wantOK bool
	}{
		{"ep1", 1, true},
		{"ep42", 42, true},
		{"", 0, false},
		{"ep0", 0, false},
		{"ep-1", 0, false},
		{"epabc", 0, false},
		{"2026-12", 0, false},
	}
	for _, tc := range cases {
		n, ok := alerts.ParseEpisode(tc.in)
		if n != tc.wantN || ok != tc.wantOK {
			t.Errorf("ParseEpisode(%q) = (%d, %v), want (%d, %v)", tc.in, n, ok, tc.wantN, tc.wantOK)
		}
	}
}

func TestEvaluatePurityAndDeterminism(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	prev := alerts.SeedState([]alerts.ExistingAlert{
		{Rule: alerts.RuleBackendDown, UserID: "u_1", Subject: "s_1", PeriodKey: "ep1", State: alerts.StateFiring},
	})
	prevCopy := make(map[alerts.AlertKey]alerts.InstanceState, len(prev.Instances))
	for k, v := range prev.Instances {
		prevCopy[k] = v
	}

	snap := alerts.Snapshot{
		Quotas: []alerts.UserQuota{
			{UserID: "u_2", Used: 10000},
			{UserID: "u_1", Used: 8500},
		},
		Servers: []alerts.ServerHealth{
			{UserID: "u_1", ServerID: "s_1", Server: "github", Breaker: alerts.BreakerClosed},
		},
	}

	got1, _ := alerts.Evaluate(snap, prev, now)
	got2, _ := alerts.Evaluate(snap, prev, now)

	if !reflect.DeepEqual(prev.Instances, prevCopy) {
		t.Fatalf("Evaluate mutated prev.Instances: got %+v, want %+v", prev.Instances, prevCopy)
	}
	if !reflect.DeepEqual(got1, got2) {
		t.Fatalf("Evaluate is non-deterministic: %+v vs %+v", got1, got2)
	}
}
