package gateway_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

// TestCloudPlanQuotaEnforcement verifies that Free users are hard-capped at
// 10,000 tools/call/month with an upgrade prompt, while Pro users can pass
// 10,000 and are capped at 250,000 tools/call/month. Upgrading a user to Pro
// takes effect without restarting the gateway.
func TestCloudPlanQuotaEnforcement(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()

	freeUser, freeKey := f.addUser(t, 5001, "free-user")
	proUser, proKey := f.addUser(t, 5002, "pro-user")
	if err := f.store.UpdateUserPlan(ctx, proUser, cloud.PlanPro); err != nil {
		t.Fatalf("UpdateUserPlan(pro): %v", err)
	}

	f.addServer(t, freeUser, "srv", "http://fake-free", "tool-a")
	f.addServer(t, proUser, "srv", "http://fake-pro", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	freeSrvID := usageServerID(t, f.store, freeUser, "srv")
	proSrvID := usageServerID(t, f.store, proUser, "srv")

	// Both users at 10,000 calls this month.
	if err := f.store.RecordUsage(ctx, freeUser, freeSrvID, time.Now(), 10_000, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage(free): %v", err)
	}
	if err := f.store.RecordUsage(ctx, proUser, proSrvID, time.Now(), 10_000, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage(pro): %v", err)
	}

	// Free user is rejected with 429 + upgrade prompt.
	status, resp := f.call(t, freeKey, freeUser, "srv", callBody)
	if status != http.StatusTooManyRequests {
		t.Fatalf("free user at 10,000 calls status = %d, want 429", status)
	}
	if resp.Error == nil || resp.Error.Code != -32002 ||
		!strings.Contains(resp.Error.Message, "quota exceeded") ||
		!strings.Contains(strings.ToLower(resp.Error.Message), "upgrade") {
		t.Fatalf("free user over-quota error = %+v, want -32002 with quota exceeded + upgrade prompt", resp.Error)
	}

	// Pro user at 10,000 calls succeeds.
	status, _ = f.call(t, proKey, proUser, "srv", callBody)
	if status != http.StatusOK {
		t.Fatalf("pro user at 10,000 calls status = %d, want 200", status)
	}

	// Upgrading the free user to Pro immediately unblocks them on the live gateway.
	if err := f.store.UpdateUserPlan(ctx, freeUser, cloud.PlanPro); err != nil {
		t.Fatalf("UpdateUserPlan(free->pro): %v", err)
	}
	status, _ = f.call(t, freeKey, freeUser, "srv", callBody)
	if status != http.StatusOK {
		t.Fatalf("upgraded user at 10,000 calls status = %d, want 200", status)
	}

	// Pro user hits hard cap at 250,000 calls.
	if err := f.store.RecordUsage(ctx, proUser, proSrvID, time.Now(), 239_999, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage(pro to 250k): %v", err)
	}
	srv2 := f.rebuildGateway(t)
	status, _, _ = post(t, srv2, "/mcp/"+proUser+"/srv", proKey, callBody)
	if status != http.StatusOK {
		t.Fatalf("pro user at 249,999 calls status = %d, want 200", status)
	}
	status, _, _ = post(t, srv2, "/mcp/"+proUser+"/srv", proKey, callBody)
	if status != http.StatusTooManyRequests {
		t.Fatalf("pro user at 250,000 calls status = %d, want 429", status)
	}
}

// TestCloudPlanRateLimitEnforcement verifies that per-key rate limiting follows
// the user's plan (Free: 10 rps / burst 20; Pro: 50 rps / burst 100) and
// updates dynamically when the user upgrades plans.
func TestCloudPlanRateLimitEnforcement(t *testing.T) {
	f := newCloudFixture(t, cloudTestOpts())
	ctx := context.Background()

	userID, key := f.addUser(t, 5003, "rl-user")
	f.addServer(t, userID, "srv", "http://fake-rl", "tool-a")
	if status := f.poke(t, "reload-secret-123"); status != http.StatusOK {
		t.Fatalf("poke = %d, want 200", status)
	}

	// Free plan burst is 20: rapid burst of 25 tools/list calls must trigger 429.
	saw429 := false
	for i := 0; i < 25; i++ {
		status, _ := f.listTools(t, key, userID, "srv")
		if status == http.StatusTooManyRequests {
			saw429 = true
			break
		}
		if status != http.StatusOK {
			t.Fatalf("free burst req %d status = %d, want 200 or 429", i, status)
		}
	}
	if !saw429 {
		t.Fatal("free user did not hit rate limit within 25 rapid requests (burst 20)")
	}

	// Upgrading to Pro switches the same existing key to 50 rps / burst 100.
	if err := f.store.UpdateUserPlan(ctx, userID, cloud.PlanPro); err != nil {
		t.Fatalf("UpdateUserPlan(pro): %v", err)
	}
	for i := 0; i < 25; i++ {
		status, _ := f.listTools(t, key, userID, "srv")
		if status != http.StatusOK {
			t.Fatalf("pro user rapid req %d status = %d, want 200 (burst 100)", i, status)
		}
	}
}
