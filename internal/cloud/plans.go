package cloud

import "errors"

// Plan identifiers stored on users.plan.
const (
	PlanFree = "free"
	PlanPro  = "pro"
	PlanTeam = "team"
)

// ErrInvalidPlan is returned when a caller attempts to assign an unknown plan.
var ErrInvalidPlan = errors.New("cloud: invalid plan")

// PlanSpec defines the quota, resource caps, rate limits, and pricing metadata
// for one mcpgate Cloud plan (approved pricing plan A, 2026-12-24).
type PlanSpec struct {
	ID               string
	Name             string
	MonthlyCallQuota int64
	MaxServers       int
	MaxKeys          int
	RateRPS          float64
	RateBurst        int
	HistoryLabel     string
	MonthlyPriceUSD  int
	YearlyPriceUSD   int
	Purchasable      bool
}

var planTable = []PlanSpec{
	{
		ID:               PlanFree,
		Name:             "Free",
		MonthlyCallQuota: 10_000,
		MaxServers:       5,
		MaxKeys:          3,
		RateRPS:          10,
		RateBurst:        20,
		HistoryLabel:     "Current month",
		MonthlyPriceUSD:  0,
		YearlyPriceUSD:   0,
		Purchasable:      false,
	},
	{
		ID:               PlanPro,
		Name:             "Pro",
		MonthlyCallQuota: 250_000,
		MaxServers:       20,
		MaxKeys:          10,
		RateRPS:          50,
		RateBurst:        100,
		HistoryLabel:     "90 days",
		MonthlyPriceUSD:  19,
		YearlyPriceUSD:   190,
		Purchasable:      true,
	},
	{
		ID:               PlanTeam,
		Name:             "Team",
		MonthlyCallQuota: 2_000_000,
		MaxServers:       50,
		MaxKeys:          30,
		RateRPS:          200,
		RateBurst:        400,
		HistoryLabel:     "1 year",
		MonthlyPriceUSD:  49,
		YearlyPriceUSD:   0,
		Purchasable:      false,
	},
}

var planByID = func() map[string]PlanSpec {
	m := make(map[string]PlanSpec, len(planTable))
	for _, p := range planTable {
		m[p.ID] = p
	}
	return m
}()

// PlanFor returns the PlanSpec for id, safely defaulting to Free if id is empty
// or unrecognized.
func PlanFor(id string) PlanSpec {
	if p, ok := planByID[id]; ok {
		return p
	}
	return planByID[PlanFree]
}

// ValidPlan reports whether id is a known plan identifier.
func ValidPlan(id string) bool {
	_, ok := planByID[id]
	return ok
}

// AllPlans returns a copy of all plans in display order (Free, Pro, Team).
func AllPlans() []PlanSpec {
	out := make([]PlanSpec, len(planTable))
	copy(out, planTable)
	return out
}
