package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

func testRecorderLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func testRecorderStore(t *testing.T) *cloud.MemStore {
	t.Helper()
	return cloud.NewMemStore([]byte("0123456789abcdef0123456789abcdef"))
}

// TestUsageRecorderMonthRollover: the in-memory month total is keyed by
// calendar month, so a new month starts from zero while the old month's
// total is still readable from the store.
func TestUsageRecorderMonthRollover(t *testing.T) {
	ctx := context.Background()
	store := testRecorderStore(t)
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	dec := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	jan := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		rec.record("u1", "s1", "tools/call", false, time.Millisecond, dec)
	}
	over := rec.checkQuota(ctx, "u1", dec)
	if over {
		t.Fatal("5 calls in December is over quota")
	}
	rec.record("u1", "s1", "tools/call", false, time.Millisecond, jan)
	over = rec.checkQuota(ctx, "u1", jan)
	if over {
		t.Fatal("1 call in January is over quota")
	}
	// The December total is unchanged by the January call.
	if err := rec.flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	calls, err := store.QuotaForUser(ctx, "u1", dec)
	if err != nil {
		t.Fatalf("QuotaForUser: %v", err)
	}
	if calls != 5 {
		t.Fatalf("December quota after January call = %d, want 5", calls)
	}
	calls, err = store.QuotaForUser(ctx, "u1", jan)
	if err != nil {
		t.Fatalf("QuotaForUser: %v", err)
	}
	if calls != 1 {
		t.Fatalf("January quota = %d, want 1", calls)
	}
}

// TestUsageRecorderQuotaBoundary: the check seeds from the store, so
// usage recorded before the gateway started counts.
func TestUsageRecorderQuotaBoundary(t *testing.T) {
	ctx := context.Background()
	store := testRecorderStore(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if err := store.RecordUsage(ctx, "u1", "s1", now, cloud.FreeTierMonthlyQuota, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	over := rec.checkQuota(ctx, "u1", now)
	if !over {
		t.Fatal("10,000 calls is not over quota")
	}
	// One under the cap is fine, and the next recorded call tips it over.
	if err := store.RecordUsage(ctx, "u2", "s1", now, cloud.FreeTierMonthlyQuota-1, 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	over = rec.checkQuota(ctx, "u2", now)
	if over {
		t.Fatal("9,999 calls is over quota")
	}
	rec.record("u2", "s1", "tools/call", false, time.Millisecond, now)
	over = rec.checkQuota(ctx, "u2", now)
	if !over {
		t.Fatal("10,000 calls after one more recorded call is not over quota")
	}
}

// TestUsageRecorderFlushThreshold: hitting the call threshold flushes
// without waiting for the timer.
func TestUsageRecorderFlushThreshold(t *testing.T) {
	ctx := context.Background()
	store := testRecorderStore(t)
	rec := newUsageRecorder(store, testRecorderLogger(), -1, 5)
	rec.start()
	defer rec.stop()
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		rec.record("u1", "s1", "tools/call", false, time.Millisecond, now)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		calls, err := store.QuotaForUser(ctx, "u1", now)
		if err != nil {
			t.Fatalf("QuotaForUser: %v", err)
		}
		if calls == 5 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("threshold flush did not land within 2s (quota = %d, want 5)", calls)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// failOnceStore fails its first RecordUsage call, then behaves like the
// wrapped store. A flush that fails must keep its rows, not drop them.
type failOnceStore struct {
	cloud.Store
	mu   sync.Mutex
	fail bool
}

func (s *failOnceStore) RecordUsage(ctx context.Context, userID, serverID string, day time.Time, calls, listCalls, errs int, totalMS int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		s.fail = false
		return errors.New("boom")
	}
	return s.Store.RecordUsage(ctx, userID, serverID, day, calls, listCalls, errs, totalMS)
}

// TestUsageRecorderFlushFailureKeepsPending: a failed flush retries the
// same rows instead of dropping them or double-counting.
func TestUsageRecorderFlushFailureKeepsPending(t *testing.T) {
	ctx := context.Background()
	inner := testRecorderStore(t)
	store := &failOnceStore{Store: inner, fail: true}
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		rec.record("u1", "s1", "tools/call", false, time.Millisecond, now)
	}
	if err := rec.flush(ctx); err == nil {
		t.Fatal("flush with a failing store succeeded")
	}
	if calls, _ := inner.QuotaForUser(ctx, "u1", now); calls != 0 {
		t.Fatalf("quota after failed flush = %d, want 0", calls)
	}
	if err := rec.flush(ctx); err != nil {
		t.Fatalf("retry flush: %v", err)
	}
	if calls, _ := inner.QuotaForUser(ctx, "u1", now); calls != 3 {
		t.Fatalf("quota after retry flush = %d, want 3 (no double count)", calls)
	}
}

// TestUsageRecorderStopFlushes: stopping the recorder flushes pending
// rows one last time.
func TestUsageRecorderStopFlushes(t *testing.T) {
	ctx := context.Background()
	store := testRecorderStore(t)
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		rec.record("u1", "s1", "tools/call", false, time.Millisecond, now)
	}
	rec.stop()
	if calls, _ := store.QuotaForUser(ctx, "u1", now); calls != 3 {
		t.Fatalf("quota after stop = %d, want 3", calls)
	}
	// Stopping twice is safe.
	rec.stop()
}

// TestUsageRecorderIgnoresOtherMethods: initialize/ping and other
// non-tool methods never touch quota or usage rows.
func TestUsageRecorderIgnoresOtherMethods(t *testing.T) {
	ctx := context.Background()
	store := testRecorderStore(t)
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	rec.record("u1", "s1", "initialize", false, time.Millisecond, now)
	rec.record("u1", "s1", "ping", false, time.Millisecond, now)
	rec.record("u1", "s1", "notifications/cancelled", false, time.Millisecond, now)
	if err := rec.flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if calls, _ := store.QuotaForUser(ctx, "u1", now); calls != 0 {
		t.Fatalf("quota after non-tool methods = %d, want 0", calls)
	}
	calls, lists, errs, ms, err := store.UsageDay(ctx, "u1", "s1", now)
	if err != nil {
		t.Fatalf("UsageDay: %v", err)
	}
	if calls != 0 || lists != 0 || errs != 0 || ms != 0 {
		t.Fatalf("UsageDay = (%d, %d, %d, %d), want zeros", calls, lists, errs, ms)
	}
}

// TestUsageRecorderListCallsDoNotCount: tools/list fills the list_calls
// column and never the quota.
func TestUsageRecorderListCallsDoNotCount(t *testing.T) {
	ctx := context.Background()
	store := testRecorderStore(t)
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		rec.record("u1", "s1", "tools/list", false, time.Millisecond, now)
	}
	over := rec.checkQuota(ctx, "u1", now)
	if over {
		t.Fatal("tools/list calls are over quota")
	}
	if err := rec.flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	calls, lists, _, _, err := store.UsageDay(ctx, "u1", "s1", now)
	if err != nil {
		t.Fatalf("UsageDay: %v", err)
	}
	if calls != 0 || lists != 4 {
		t.Fatalf("UsageDay = calls %d lists %d, want 0 and 4", calls, lists)
	}
}
