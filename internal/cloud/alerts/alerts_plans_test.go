package alerts

import (
	"testing"
	"time"
)

func TestEvaluatePerPlanQuotaThresholds(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	// Pro user (250,000 quota) at 10,000 calls must NOT fire quota_80 or quota_100.
	desired, _ := Evaluate(Snapshot{
		Quotas: []UserQuota{
			{UserID: "u_pro", Used: 10_000, Quota: 250_000},
		},
	}, State{}, now)
	for _, d := range desired {
		if d.UserID == "u_pro" && (d.Rule == RuleQuota80 || d.Rule == RuleQuota100) {
			t.Fatalf("unexpected quota alert for Pro user at 10k calls: %+v", d)
		}
	}

	// Pro user at 200,000 calls (80% of 250,000) fires quota_80 with threshold 200,000.
	desired, st := Evaluate(Snapshot{
		Quotas: []UserQuota{
			{UserID: "u_pro", Used: 200_000, Quota: 250_000},
		},
	}, State{}, now)
	var found80 *Desired
	for i := range desired {
		if desired[i].UserID == "u_pro" && desired[i].Rule == RuleQuota80 {
			found80 = &desired[i]
		}
	}
	if found80 == nil {
		t.Fatalf("expected quota_80 for Pro user at 200k, got %+v", desired)
	}
	if found80.Threshold != 200_000 {
		t.Fatalf("pro quota_80 threshold = %v, want 200000", found80.Threshold)
	}

	// Pro user at 250,000 calls (100% of 250,000) fires quota_100 with threshold 250,000.
	desired, _ = Evaluate(Snapshot{
		Quotas: []UserQuota{
			{UserID: "u_pro", Used: 250_000, Quota: 250_000, Quota80Notified: true},
		},
	}, st, now.Add(time.Minute))
	var found100 *Desired
	for i := range desired {
		if desired[i].UserID == "u_pro" && desired[i].Rule == RuleQuota100 {
			found100 = &desired[i]
		}
	}
	if found100 == nil {
		t.Fatalf("expected quota_100 for Pro user at 250k, got %+v", desired)
	}
	if found100.Threshold != 250_000 {
		t.Fatalf("pro quota_100 threshold = %v, want 250000", found100.Threshold)
	}
}

func TestEvaluateQuotaAlertResolvesAfterMidMonthUpgrade(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	// Free user hits 10,000 calls -> quota_100 fires.
	desired, st := Evaluate(Snapshot{
		Quotas: []UserQuota{
			{UserID: "u_upg", Used: 10_000, Quota: 10_000},
		},
	}, State{}, now)
	found100 := false
	for _, d := range desired {
		if d.UserID == "u_upg" && d.Rule == RuleQuota100 && d.State == StateFiring {
			found100 = true
		}
	}
	if !found100 {
		t.Fatalf("expected quota_100 on Free at 10k, got %+v", desired)
	}

	// Same month, user upgrades to Pro (250,000 quota): at 10,000 calls, quota alerts must clear.
	desired, _ = Evaluate(Snapshot{
		Quotas: []UserQuota{
			{UserID: "u_upg", Used: 10_000, Quota: 250_000},
		},
	}, st, now.Add(time.Minute))
	for _, d := range desired {
		if d.UserID == "u_upg" && (d.Rule == RuleQuota80 || d.Rule == RuleQuota100) {
			t.Fatalf("quota alert stayed stuck after mid-month upgrade to Pro: %+v", d)
		}
	}
}
