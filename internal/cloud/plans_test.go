package cloud

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestPlanTableApprovedValues(t *testing.T) {
	all := AllPlans()
	if len(all) != 3 {
		t.Fatalf("AllPlans len = %d, want 3", len(all))
	}
	if all[0].ID != PlanFree || all[1].ID != PlanPro || all[2].ID != PlanTeam {
		t.Fatalf("AllPlans order = [%s, %s, %s], want [free, pro, team]", all[0].ID, all[1].ID, all[2].ID)
	}

	cases := []struct {
		id          string
		name        string
		quota       int64
		maxServers  int
		maxKeys     int
		rateRPS     float64
		rateBurst   int
		monthlyUSD  int
		yearlyUSD   int
		purchasable bool
	}{
		{PlanFree, "Free", 10_000, 5, 3, 10, 20, 0, 0, false},
		{PlanPro, "Pro", 250_000, 20, 10, 50, 100, 19, 190, true},
		{PlanTeam, "Team", 2_000_000, 50, 30, 200, 400, 49, 0, false},
	}

	for _, tc := range cases {
		p := PlanFor(tc.id)
		if p.ID != tc.id || p.Name != tc.name {
			t.Errorf("PlanFor(%q) id/name = %q/%q, want %q/%q", tc.id, p.ID, p.Name, tc.id, tc.name)
		}
		if p.MonthlyCallQuota != tc.quota {
			t.Errorf("PlanFor(%q).MonthlyCallQuota = %d, want %d", tc.id, p.MonthlyCallQuota, tc.quota)
		}
		if p.MaxServers != tc.maxServers {
			t.Errorf("PlanFor(%q).MaxServers = %d, want %d", tc.id, p.MaxServers, tc.maxServers)
		}
		if p.MaxKeys != tc.maxKeys {
			t.Errorf("PlanFor(%q).MaxKeys = %d, want %d", tc.id, p.MaxKeys, tc.maxKeys)
		}
		if p.RateRPS != tc.rateRPS || p.RateBurst != tc.rateBurst {
			t.Errorf("PlanFor(%q) rps/burst = %v/%d, want %v/%d", tc.id, p.RateRPS, p.RateBurst, tc.rateRPS, tc.rateBurst)
		}
		if p.MonthlyPriceUSD != tc.monthlyUSD || p.YearlyPriceUSD != tc.yearlyUSD {
			t.Errorf("PlanFor(%q) price = $%d/$%d, want $%d/$%d", tc.id, p.MonthlyPriceUSD, p.YearlyPriceUSD, tc.monthlyUSD, tc.yearlyUSD)
		}
		if p.Purchasable != tc.purchasable {
			t.Errorf("PlanFor(%q).Purchasable = %v, want %v", tc.id, p.Purchasable, tc.purchasable)
		}
		if !ValidPlan(tc.id) {
			t.Errorf("ValidPlan(%q) = false, want true", tc.id)
		}
	}

	// Empty or unknown plan safely falls back to Free.
	for _, unknown := range []string{"", "enterprise", "PRO"} {
		if p := PlanFor(unknown); p.ID != PlanFree || p.MonthlyCallQuota != 10_000 {
			t.Errorf("PlanFor(%q) = %+v, want free fallback", unknown, p)
		}
		if ValidPlan(unknown) {
			t.Errorf("ValidPlan(%q) = true, want false", unknown)
		}
	}
}

// TestSQLiteExistingDBMigrationToPlans verifies that an existing production
// SQLite database created before billing columns (and even without a plan
// column) opens cleanly with additive migrations only, preserving existing
// users on the free tier with identical limits.
func TestSQLiteExistingDBMigrationToPlans(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy.db")

	raw, err := sql.Open(sqliteDriverName, dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	// Simulate an existing production DB before stripe columns existed
	// (including a legacy user row with no plan column at all).
	legacyStmts := []string{
		`CREATE TABLE users(
			id TEXT PRIMARY KEY,
			github_id INTEGER UNIQUE NOT NULL,
			github_login TEXT NOT NULL,
			avatar_url TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		)`,
		`INSERT INTO users(id, github_id, github_login, avatar_url, created_at)
		 VALUES('u_legacy01', 9001, 'beta-user', 'https://example.com/a.png', '2026-12-01T00:00:00Z')`,
	}
	for _, stmt := range legacyStmts {
		if _, err := raw.Exec(stmt); err != nil {
			raw.Close()
			t.Fatalf("exec legacy stmt: %v", err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close legacy db: %v", err)
	}

	encKey := []byte("0123456789abcdef0123456789abcdef")
	store, err := Open(dbPath, encKey)
	if err != nil {
		t.Fatalf("Open migrated db: %v", err)
	}
	defer store.Close()

	// Re-opening a second time must be idempotent.
	store2, err := Open(dbPath, encKey)
	if err != nil {
		t.Fatalf("second Open on migrated db: %v", err)
	}
	defer store2.Close()

	ctx := context.Background()
	u, err := store.UserByID(ctx, "u_legacy01")
	if err != nil {
		t.Fatalf("UserByID(u_legacy01): %v", err)
	}
	if u.Plan != PlanFree {
		t.Fatalf("migrated user Plan = %q, want %q", u.Plan, PlanFree)
	}
	if u.StripeCustomerID != "" || u.StripeSubscriptionID != "" {
		t.Fatalf("migrated user stripe IDs = %q/%q, want empty", u.StripeCustomerID, u.StripeSubscriptionID)
	}

	// Free limits unchanged: 5 servers allowed, 6th rejected; 3 keys allowed, 4th rejected.
	for i := 0; i < 5; i++ {
		if _, err := store.CreateServer(ctx, u.ID, &Server{
			Name: "srv-" + string(rune('a'+i)),
			URL:  "https://example.com/mcp",
		}); err != nil {
			t.Fatalf("CreateServer %d: %v", i, err)
		}
	}
	if _, err := store.CreateServer(ctx, u.ID, &Server{Name: "srv-6", URL: "https://example.com/mcp"}); err != ErrTooManyServers {
		t.Fatalf("6th server for migrated free user err = %v, want ErrTooManyServers", err)
	}
	for i := 0; i < 3; i++ {
		if _, _, err := store.CreateAPIKey(ctx, u.ID, "k-"+string(rune('a'+i))); err != nil {
			t.Fatalf("CreateAPIKey %d: %v", i, err)
		}
	}
	if _, _, err := store.CreateAPIKey(ctx, u.ID, "k-4"); err != ErrTooManyKeys {
		t.Fatalf("4th key for migrated free user err = %v, want ErrTooManyKeys", err)
	}
}

func TestStorePlansAndBillingParity(t *testing.T) {
	encKey := []byte("0123456789abcdef0123456789abcdef")
	backends := []struct {
		name string
		open func(t *testing.T) Store
	}{
		{"memstore", func(t *testing.T) Store { return NewMemStore(encKey) }},
		{"sqlite", func(t *testing.T) Store {
			s, err := Open(filepath.Join(t.TempDir(), "plans.db"), encKey)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		}},
	}

	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			ctx := context.Background()
			s := b.open(t)
			u, err := s.CreateUser(ctx, 42001, "plan-tester", "")
			if err != nil {
				t.Fatalf("CreateUser: %v", err)
			}
			if u.Plan != PlanFree {
				t.Fatalf("default plan = %q, want free", u.Plan)
			}

			// Invalid plan rejected.
			if err := s.UpdateUserPlan(ctx, u.ID, "bogus"); err != ErrInvalidPlan {
				t.Fatalf("UpdateUserPlan(bogus) = %v, want ErrInvalidPlan", err)
			}
			if err := s.UpdateUserPlan(ctx, "u_missing", PlanPro); err != ErrNotFound {
				t.Fatalf("UpdateUserPlan(missing) = %v, want ErrNotFound", err)
			}

			// Set Stripe customer ID and look up by customer ID.
			if err := s.SetUserStripeCustomerID(ctx, u.ID, "cus_test123"); err != nil {
				t.Fatalf("SetUserStripeCustomerID: %v", err)
			}
			byCust, err := s.UserByStripeCustomerID(ctx, "cus_test123")
			if err != nil {
				t.Fatalf("UserByStripeCustomerID: %v", err)
			}
			if byCust.ID != u.ID || byCust.StripeCustomerID != "cus_test123" || byCust.Plan != PlanFree {
				t.Fatalf("UserByStripeCustomerID = %+v", byCust)
			}
			if _, err := s.UserByStripeCustomerID(ctx, ""); err != ErrNotFound {
				t.Fatalf("UserByStripeCustomerID(empty) = %v, want ErrNotFound", err)
			}

			// Activate Pro subscription.
			if err := s.SetUserStripeSubscription(ctx, u.ID, "cus_test123", "sub_test456", PlanPro); err != nil {
				t.Fatalf("SetUserStripeSubscription: %v", err)
			}
			got, err := s.UserByID(ctx, u.ID)
			if err != nil {
				t.Fatalf("UserByID: %v", err)
			}
			if got.Plan != PlanPro || got.StripeCustomerID != "cus_test123" || got.StripeSubscriptionID != "sub_test456" {
				t.Fatalf("after pro subscription: %+v", got)
			}

			// Pro user can create 6 servers (and up to 20) and 4 keys (and up to 10).
			for i := 0; i < 6; i++ {
				if _, err := s.CreateServer(ctx, u.ID, &Server{
					Name: "pro-srv-" + string(rune('a'+i)),
					URL:  "https://example.com/mcp",
				}); err != nil {
					t.Fatalf("pro CreateServer %d: %v", i, err)
				}
			}
			for i := 0; i < 4; i++ {
				_, k, err := s.CreateAPIKey(ctx, u.ID, "pro-key-"+string(rune('a'+i)))
				if err != nil {
					t.Fatalf("pro CreateAPIKey %d: %v", i, err)
				}
				if k.RateRPS != 50 || k.RateBurst != 100 {
					t.Fatalf("pro key rps/burst = %v/%d, want 50/100", k.RateRPS, k.RateBurst)
				}
			}

			// UpsertUser on subsequent GitHub login preserves plan and Stripe IDs.
			relogin, err := s.UpsertUser(ctx, 42001, "plan-tester-renamed", "https://example.com/new.png")
			if err != nil {
				t.Fatalf("UpsertUser: %v", err)
			}
			if relogin.Plan != PlanPro || relogin.StripeCustomerID != "cus_test123" || relogin.StripeSubscriptionID != "sub_test456" {
				t.Fatalf("UpsertUser lost billing state: %+v", relogin)
			}

			// Cancel subscription returns user to Free while retaining StripeCustomerID.
			if err := s.SetUserStripeSubscription(ctx, u.ID, "", "", PlanFree); err != nil {
				t.Fatalf("SetUserStripeSubscription cancel: %v", err)
			}
			afterCancel, err := s.UserByID(ctx, u.ID)
			if err != nil {
				t.Fatalf("UserByID after cancel: %v", err)
			}
			if afterCancel.Plan != PlanFree || afterCancel.StripeCustomerID != "cus_test123" || afterCancel.StripeSubscriptionID != "" {
				t.Fatalf("after cancel: %+v", afterCancel)
			}
		})
	}
}
