package cloud

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestKeyBudgetValidationAndToolCostLookup(t *testing.T) {
	// Empty budget is valid and reports IsEmpty() == true.
	var empty KeyBudget
	if !empty.IsEmpty() {
		t.Fatal("zero KeyBudget should report IsEmpty() == true")
	}
	if err := empty.Validate(); err != nil {
		t.Fatalf("empty.Validate() = %v, want nil", err)
	}
	// Documented default fallback estimate is $0.001 (1000 microdollars).
	if got := empty.ToolCostMicros("echo"); got != 1000 {
		t.Fatalf("empty.ToolCostMicros(echo) = %d, want 1000 ($0.001)", got)
	}
	if got := empty.ToolCostUSD("echo"); got != 0.001 {
		t.Fatalf("empty.ToolCostUSD(echo) = %v, want 0.001", got)
	}

	// Custom per-tool table supports exact matches, glob matches (exact wins
	// over glob, more specific glob wins over wildcard), and custom default.
	b := KeyBudget{
		DailyCostCapUSD: 1.50,
		DefaultToolCost: 0.005,
		ToolCosts: map[string]float64{
			"web_search":  0.025,
			"web_*":       0.01,
			"*":           0.002,
			"github/push": 0.05,
		},
	}.Normalize()
	if b.IsEmpty() {
		t.Fatal("budget with DailyCostCapUSD should not be empty")
	}
	if err := b.Validate(); err != nil {
		t.Fatalf("b.Validate() = %v, want nil", err)
	}

	costCases := []struct {
		tool       string
		wantMicros int64
	}{
		{"web_search", 25000},
		{"web_fetch", 10000},
		{"github/push", 50000},
		{"other_tool", 2000}, // matched by "*"
	}
	for _, tc := range costCases {
		if got := b.ToolCostMicros(tc.tool); got != tc.wantMicros {
			t.Errorf("ToolCostMicros(%q) = %d, want %d", tc.tool, got, tc.wantMicros)
		}
	}

	// Without a wildcard entry, unmatched tools fall back to DefaultToolCost.
	bNoWild := KeyBudget{
		DailyCostCapUSD: 1.0,
		DefaultToolCost: 0.005,
		ToolCosts:       map[string]float64{"web_search": 0.02},
	}
	if got := bNoWild.ToolCostMicros("echo"); got != 5000 {
		t.Errorf("fallback ToolCostMicros(echo) = %d, want 5000", got)
	}

	// Invalid budgets are rejected with ErrInvalidBudget.
	badCases := []struct {
		name   string
		budget KeyBudget
	}{
		{"negative daily requests", KeyBudget{DailyRequestCap: -1}},
		{"negative monthly requests", KeyBudget{MonthlyRequestCap: -5}},
		{"negative daily cost", KeyBudget{DailyCostCapUSD: -0.01}},
		{"negative monthly cost", KeyBudget{MonthlyCostCapUSD: -1}},
		{"negative default tool cost", KeyBudget{DefaultToolCost: -0.001}},
		{"NaN cost", KeyBudget{DailyCostCapUSD: math.NaN()}},
		{"Inf cost", KeyBudget{MonthlyCostCapUSD: math.Inf(1)}},
		{"negative tool cost", KeyBudget{ToolCosts: map[string]float64{"echo": -0.01}}},
		{"bad glob in tool costs", KeyBudget{ToolCosts: map[string]float64{"[unclosed": 0.01}}},
		{"empty key in tool costs", KeyBudget{ToolCosts: map[string]float64{"   ": 0.01}}},
		{"sub-microdollar cost cap", KeyBudget{DailyCostCapUSD: 1e-9}},
		{"overflowing huge cost cap", KeyBudget{DailyCostCapUSD: 1e15}},
		{"overflowing huge request cap", KeyBudget{DailyRequestCap: math.MaxInt64}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.budget.Validate(); !errors.Is(err, ErrInvalidBudget) {
				t.Errorf("Validate() = %v, want ErrInvalidBudget", err)
			}
		})
	}
}

func TestKeyBudgetEvaluateCircuitBreakerAndWarnThresholds(t *testing.T) {
	// Daily request cap = 5:
	//   used=2 -> next=3 (60%) -> allow (no warn)
	//   used=3 -> next=4 (80%) -> allow + budget_warn
	//   used=4 -> next=5 (100%) -> allow + budget_warn (5th of 5 allowed calls)
	//   used=5 -> already at 100% -> budget_deny
	reqBudget := KeyBudget{DailyRequestCap: 5}
	cases := []struct {
		name         string
		budget       KeyBudget
		spend        KeySpend
		tool         string
		wantDecision PolicyDecision
		wantCap      string
	}{
		{
			name:         "no caps configured allows without warning",
			budget:       KeyBudget{},
			spend:        KeySpend{DayRequests: 999, DayCostMicros: 999_000_000},
			tool:         "echo",
			wantDecision: DecisionAllow,
		},
		{
			name:         "daily requests below 80% allows cleanly",
			budget:       reqBudget,
			spend:        KeySpend{DayRequests: 2},
			tool:         "echo",
			wantDecision: DecisionAllow,
		},
		{
			name:         "daily requests hitting 80% warns",
			budget:       reqBudget,
			spend:        KeySpend{DayRequests: 3},
			tool:         "echo",
			wantDecision: DecisionBudgetWarn,
			wantCap:      "daily_requests",
		},
		{
			name:         "daily requests final allowed call at 100% warns",
			budget:       reqBudget,
			spend:        KeySpend{DayRequests: 4},
			tool:         "echo",
			wantDecision: DecisionBudgetWarn,
			wantCap:      "daily_requests",
		},
		{
			name:         "daily requests at 100% hard denies next call",
			budget:       reqBudget,
			spend:        KeySpend{DayRequests: 5},
			tool:         "echo",
			wantDecision: DecisionBudgetDeny,
			wantCap:      "daily_requests",
		},
		{
			name:         "monthly requests at 100% hard denies",
			budget:       KeyBudget{MonthlyRequestCap: 100},
			spend:        KeySpend{MonthRequests: 100},
			tool:         "echo",
			wantDecision: DecisionBudgetDeny,
			wantCap:      "monthly_requests",
		},
		{
			name: "daily cost cap warns at 80% using per-tool cost",
			budget: KeyBudget{
				DailyCostCapUSD: 1.00,
				ToolCosts:       map[string]float64{"web_search": 0.20},
			},
			spend:        KeySpend{DayCostMicros: 600_000}, // $0.60 + $0.20 = $0.80 (80%)
			tool:         "web_search",
			wantDecision: DecisionBudgetWarn,
			wantCap:      "daily_cost",
		},
		{
			name: "daily cost cap hard denies when single call would exceed cap",
			budget: KeyBudget{
				DailyCostCapUSD: 1.00,
				ToolCosts:       map[string]float64{"expensive": 0.60},
			},
			spend:        KeySpend{DayCostMicros: 600_000}, // $0.60 + $0.60 = $1.20 > $1.00
			tool:         "expensive",
			wantDecision: DecisionBudgetDeny,
			wantCap:      "daily_cost",
		},
		{
			name: "monthly cost cap hard denies when already exhausted",
			budget: KeyBudget{
				MonthlyCostCapUSD: 5.00,
				ToolCosts:         map[string]float64{"free_tool": 0},
			},
			spend:        KeySpend{MonthCostMicros: 5_000_000},
			tool:         "free_tool",
			wantDecision: DecisionBudgetDeny,
			wantCap:      "monthly_cost",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := tc.budget.Evaluate(tc.spend, tc.tool)
			if res.Decision != tc.wantDecision {
				t.Fatalf("Evaluate() decision = %q, want %q (full=%+v)", res.Decision, tc.wantDecision, res)
			}
			if tc.wantCap != "" && res.Cap != tc.wantCap {
				t.Errorf("Evaluate() cap = %q, want %q", res.Cap, tc.wantCap)
			}
		})
	}
}

func TestKeyBudgetBurnRateProjectionMath(t *testing.T) {
	// Worked example 1 (Daily cost cap):
	//   now = 2026-12-29 06:00:00 UTC (6 hours elapsed in UTC day)
	//   DailyCostCapUSD = $10.00, used = $5.00 -> remaining = $5.00
	//   Burn rate = $5.00 / 6h = $0.833333/h
	//   Time to exhaust remaining $5.00 = 6h -> projected exhaustion = 2026-12-29 12:00:00 UTC
	//   Reset = 2026-12-30 00:00:00 UTC -> exhausts before reset = true.
	now := time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	b1 := KeyBudget{DailyCostCapUSD: 10.00}
	s1 := KeySpend{DayCostMicros: 5_000_000}
	proj1 := b1.Project(s1, now)

	if !proj1.Configured {
		t.Fatal("expected Configured=true")
	}
	if proj1.Status != "ok" {
		t.Errorf("status = %q, want ok", proj1.Status)
	}
	if proj1.MaxPercentUsed != 50.0 {
		t.Errorf("MaxPercentUsed = %v, want 50.0", proj1.MaxPercentUsed)
	}
	wantExh1 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	if proj1.ProjectedExhaustionAt == nil || !proj1.ProjectedExhaustionAt.Equal(wantExh1) {
		t.Fatalf("ProjectedExhaustionAt = %v, want %v", proj1.ProjectedExhaustionAt, wantExh1)
	}
	if !proj1.ExhaustsBeforeReset {
		t.Error("expected ExhaustsBeforeReset=true")
	}
	if len(proj1.Caps) != 1 {
		t.Fatalf("Caps len = %d, want 1", len(proj1.Caps))
	}
	if math.Abs(proj1.Caps[0].BurnRatePerHour-(5.0/6.0)) > 1e-6 {
		t.Errorf("BurnRatePerHour = %v, want %v", proj1.Caps[0].BurnRatePerHour, 5.0/6.0)
	}

	// Worked example 2 (Slow burn, won't exhaust before reset):
	//   now = 2026-12-29 12:00:00 UTC (12h elapsed)
	//   DailyRequestCap = 100, used = 25 -> remaining = 75
	//   Time to exhaust = (75/25) * 12h = 36h -> 2026-12-31 00:00:00 UTC (after reset 2026-12-30 00:00:00 UTC).
	now2 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	b2 := KeyBudget{DailyRequestCap: 100}
	s2 := KeySpend{DayRequests: 25}
	proj2 := b2.Project(s2, now2)
	wantExh2 := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	if proj2.ProjectedExhaustionAt == nil || !proj2.ProjectedExhaustionAt.Equal(wantExh2) {
		t.Fatalf("ProjectedExhaustionAt = %v, want %v", proj2.ProjectedExhaustionAt, wantExh2)
	}
	if proj2.ExhaustsBeforeReset {
		t.Error("expected ExhaustsBeforeReset=false for slow burn")
	}

	// Worked example 3 (Monthly cap, 10 days into 31-day December):
	//   now = 2026-12-11 00:00:00 UTC (exactly 10 days = 240h elapsed since Dec 1 00:00)
	//   MonthlyCostCapUSD = $100, used = $50 -> remaining = $50
	//   Time to exhaust = 10 days -> 2026-12-21 00:00:00 UTC (before Jan 1 reset).
	now3 := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	b3 := KeyBudget{MonthlyCostCapUSD: 100.00}
	s3 := KeySpend{MonthCostMicros: 50_000_000}
	proj3 := b3.Project(s3, now3)
	wantExh3 := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	if proj3.ProjectedExhaustionAt == nil || !proj3.ProjectedExhaustionAt.Equal(wantExh3) {
		t.Fatalf("ProjectedExhaustionAt = %v, want %v", proj3.ProjectedExhaustionAt, wantExh3)
	}
	if !proj3.ExhaustsBeforeReset {
		t.Error("expected ExhaustsBeforeReset=true")
	}

	// Worked example 4 (Zero spend -> no exhaustion projected; exhausted -> exhausted at now).
	projZero := b1.Project(KeySpend{}, now)
	if projZero.ProjectedExhaustionAt != nil || projZero.ExhaustsBeforeReset {
		t.Errorf("zero spend projection = %+v, want nil ProjectedExhaustionAt", projZero)
	}
	projExh := b1.Project(KeySpend{DayCostMicros: 10_000_000}, now)
	if projExh.Status != "exhausted" || projExh.ProjectedExhaustionAt == nil || !projExh.ProjectedExhaustionAt.Equal(now) || !projExh.ExhaustsBeforeReset {
		t.Errorf("exhausted projection = %+v, want status=exhausted at now", projExh)
	}

	// Worked example 5 (Cross-cap mismatch regression):
	//   now = 2026-12-16 12:00:00 UTC (12h into day, 15.5d = 372h into Dec)
	//   Daily cap = 100 req, used = 25 -> projects Dec 18 00:00 UTC (AFTER daily reset Dec 17 00:00, ExhaustsBeforeReset=false)
	//   Monthly cap = 1000 req, used = 620 -> remaining = 380 -> (380/620)*372h = 228h = 9d12h -> Dec 26 00:00 UTC (BEFORE Jan 1 reset, ExhaustsBeforeReset=true)
	//   Summary MUST pick the monthly cap's Dec 26 exhaustion (which actually exhausts before reset),
	//   NOT the daily cap's Dec 18 timestamp paired with ExhaustsBeforeReset=true!
	now5 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	b5 := KeyBudget{DailyRequestCap: 100, MonthlyRequestCap: 1000}
	s5 := KeySpend{DayRequests: 25, MonthRequests: 620}
	proj5 := b5.Project(s5, now5)
	wantExh5 := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	if !proj5.ExhaustsBeforeReset {
		t.Fatal("expected ExhaustsBeforeReset=true from monthly cap")
	}
	if proj5.ProjectedExhaustionAt == nil || !proj5.ProjectedExhaustionAt.Equal(wantExh5) {
		t.Fatalf("cross-cap ProjectedExhaustionAt = %v, want %v (monthly cap that exhausts before reset)", proj5.ProjectedExhaustionAt, wantExh5)
	}
}

func TestStoreBudgetPersistenceSpendAndReceipts(t *testing.T) {
	encKey := []byte("0123456789abcdef0123456789abcdef")
	stores := []struct {
		name string
		open func(t *testing.T) Store
	}{
		{
			name: "mem",
			open: func(t *testing.T) Store { return NewMemStore(encKey) },
		},
		{
			name: "sqlite",
			open: func(t *testing.T) Store {
				s, err := Open(filepath.Join(t.TempDir(), "budget.db"), encKey)
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			},
		},
	}

	for _, st := range stores {
		t.Run(st.name, func(t *testing.T) {
			ctx := context.Background()
			s := st.open(t)

			alice, err := s.CreateUser(ctx, 9101, "alice", "")
			if err != nil {
				t.Fatalf("CreateUser alice: %v", err)
			}
			bob, err := s.CreateUser(ctx, 9102, "bob", "")
			if err != nil {
				t.Fatalf("CreateUser bob: %v", err)
			}
			plainA, keyA, err := s.CreateAPIKey(ctx, alice.ID, "agent-a")
			if err != nil {
				t.Fatalf("CreateAPIKey alice: %v", err)
			}
			_, keyB, err := s.CreateAPIKey(ctx, bob.ID, "agent-b")
			if err != nil {
				t.Fatalf("CreateAPIKey bob: %v", err)
			}

			// New key defaults to empty budget.
			if !keyA.Budget.IsEmpty() {
				t.Fatalf("new key budget = %+v, want empty", keyA.Budget)
			}

			// Cross-tenant UpdateAPIKeyBudget fails with ErrNotFound.
			if _, err := s.UpdateAPIKeyBudget(ctx, bob.ID, keyA.ID, KeyBudget{DailyRequestCap: 10}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("cross-tenant UpdateAPIKeyBudget = %v, want ErrNotFound", err)
			}
			// Invalid budget fails with ErrInvalidBudget.
			if _, err := s.UpdateAPIKeyBudget(ctx, alice.ID, keyA.ID, KeyBudget{DailyCostCapUSD: -1}); !errors.Is(err, ErrInvalidBudget) {
				t.Fatalf("invalid UpdateAPIKeyBudget = %v, want ErrInvalidBudget", err)
			}

			wantBudget := KeyBudget{
				DailyRequestCap:   50,
				MonthlyRequestCap: 1000,
				DailyCostCapUSD:   2.50,
				MonthlyCostCapUSD: 25.00,
				DefaultToolCost:   0.002,
				ToolCosts: map[string]float64{
					"web_search": 0.05,
					"code_*":     0.10,
				},
			}
			updated, err := s.UpdateAPIKeyBudget(ctx, alice.ID, keyA.ID, wantBudget)
			if err != nil {
				t.Fatalf("UpdateAPIKeyBudget: %v", err)
			}
			if updated.Budget.DailyRequestCap != 50 || updated.Budget.DailyCostCapUSD != 2.50 || updated.Budget.ToolCosts["web_search"] != 0.05 {
				t.Fatalf("updated budget = %+v, want %+v", updated.Budget, wantBudget)
			}
			// Read back via UserByKeyHash (gateway auth path).
			_, resolved, err := s.UserByKeyHash(ctx, HashAPIKey(plainA))
			if err != nil {
				t.Fatalf("UserByKeyHash: %v", err)
			}
			if resolved.Budget.MonthlyCostCapUSD != 25.00 || resolved.Budget.ToolCosts["code_*"] != 0.10 {
				t.Fatalf("UserByKeyHash budget = %+v, want %+v", resolved.Budget, wantBudget)
			}

			// Record spend across prior month, earlier this month, and today.
			prevMonth := time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC)
			earlierMonth := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
			today := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)

			if err := s.RecordKeyBudgetSpend(ctx, keyA.ID, alice.ID, prevMonth, 99, 990_000); err != nil {
				t.Fatalf("RecordKeyBudgetSpend prevMonth: %v", err)
			}
			if err := s.RecordKeyBudgetSpend(ctx, keyA.ID, alice.ID, earlierMonth, 10, 500_000); err != nil {
				t.Fatalf("RecordKeyBudgetSpend earlierMonth: %v", err)
			}
			if err := s.RecordKeyBudgetSpend(ctx, keyA.ID, alice.ID, today, 3, 150_000); err != nil {
				t.Fatalf("RecordKeyBudgetSpend today 1: %v", err)
			}
			if err := s.RecordKeyBudgetSpend(ctx, keyA.ID, alice.ID, today.Add(time.Minute), 2, 100_000); err != nil {
				t.Fatalf("RecordKeyBudgetSpend today 2: %v", err)
			}
			// Bob's spend must stay isolated from Alice's BudgetSpendForUser.
			if err := s.RecordKeyBudgetSpend(ctx, keyB.ID, bob.ID, today, 7, 700_000); err != nil {
				t.Fatalf("RecordKeyBudgetSpend bob: %v", err)
			}

			spendA, err := s.KeyBudgetSpend(ctx, keyA.ID, today)
			if err != nil {
				t.Fatalf("KeyBudgetSpend: %v", err)
			}
			if spendA.DayRequests != 5 || spendA.DayCostMicros != 250_000 ||
				spendA.MonthRequests != 15 || spendA.MonthCostMicros != 750_000 {
				t.Fatalf("spendA = %+v, want day=(5, 250000) month=(15, 750000)", spendA)
			}

			byUser, err := s.BudgetSpendForUser(ctx, alice.ID, today)
			if err != nil {
				t.Fatalf("BudgetSpendForUser: %v", err)
			}
			if len(byUser) != 1 || byUser[keyA.ID] != spendA {
				t.Fatalf("BudgetSpendForUser(alice) = %+v, want only keyA=%+v", byUser, spendA)
			}

			// Receipts with budget_warn and budget_deny verify cleanly in hash chain.
			if _, err := s.AppendReceipt(ctx, &Receipt{
				UserID: alice.ID, KeyID: keyA.ID, Server: "srv", Tool: "echo",
				Decision: DecisionAllow, Rule: "default:allow", Timestamp: today,
			}); err != nil {
				t.Fatalf("AppendReceipt allow: %v", err)
			}
			if _, err := s.AppendReceipt(ctx, &Receipt{
				UserID: alice.ID, KeyID: keyA.ID, Server: "srv", Tool: "web_search",
				Decision: DecisionBudgetWarn, Rule: "budget:daily_cost:$2.0000/$2.5000", Timestamp: today.Add(time.Second),
			}); err != nil {
				t.Fatalf("AppendReceipt budget_warn: %v", err)
			}
			if _, err := s.AppendReceipt(ctx, &Receipt{
				UserID: alice.ID, KeyID: keyA.ID, Server: "srv", Tool: "web_search",
				Decision: DecisionBudgetDeny, Rule: "budget:daily_cost:$2.5000/$2.5000", Timestamp: today.Add(2 * time.Second),
			}); err != nil {
				t.Fatalf("AppendReceipt budget_deny: %v", err)
			}
			recs, err := s.ReceiptsForUser(ctx, alice.ID, "", 10)
			if err != nil {
				t.Fatalf("ReceiptsForUser: %v", err)
			}
			if len(recs) != 3 {
				t.Fatalf("receipts len = %d, want 3", len(recs))
			}
			slices.Reverse(recs)
			if err := VerifyReceiptChain(recs); err != nil {
				t.Fatalf("VerifyReceiptChain with budget decisions: %v", err)
			}
		})
	}
}
