package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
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
		rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond, dec)
	}
	over := rec.checkQuota(ctx, "u1", 10_000, dec)
	if over {
		t.Fatal("5 calls in December is over quota")
	}
	rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond, jan)
	over = rec.checkQuota(ctx, "u1", 10_000, jan)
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
	const freeQuota int64 = 10_000
	if err := store.RecordUsage(ctx, "u1", "s1", now, int(freeQuota), 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	over := rec.checkQuota(ctx, "u1", freeQuota, now)
	if !over {
		t.Fatal("10,000 calls is not over quota")
	}
	// One under the cap is fine, and the next recorded call tips it over.
	if err := store.RecordUsage(ctx, "u2", "s1", now, int(freeQuota-1), 0, 0, 0); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	over = rec.checkQuota(ctx, "u2", freeQuota, now)
	if over {
		t.Fatal("9,999 calls is over quota")
	}
	rec.record("u2", "s1", "k2", "tools/call", false, http.StatusOK, time.Millisecond, now)
	over = rec.checkQuota(ctx, "u2", freeQuota, now)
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
		rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond, now)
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

func (s *failOnceStore) RecordUsageDelta(ctx context.Context, userID, serverID string, day time.Time, d cloud.UsageDelta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		s.fail = false
		return errors.New("boom")
	}
	return s.Store.RecordUsageDelta(ctx, userID, serverID, day, d)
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
		rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond, now)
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
		rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond, now)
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
	rec.record("u1", "s1", "k1", "initialize", false, http.StatusOK, time.Millisecond, now)
	rec.record("u1", "s1", "k1", "ping", false, http.StatusOK, time.Millisecond, now)
	rec.record("u1", "s1", "k1", "notifications/cancelled", false, http.StatusOK, time.Millisecond, now)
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
		rec.record("u1", "s1", "k1", "tools/list", false, http.StatusOK, time.Millisecond, now)
	}
	over := rec.checkQuota(ctx, "u1", 10_000, now)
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

// failKeyOnceStore fails its first RecordKeyUsage call for failKeyID,
// then delegates to the wrapped store.
type failKeyOnceStore struct {
	cloud.Store
	mu        sync.Mutex
	failKeyID string
	failed    bool
}

func (s *failKeyOnceStore) RecordKeyUsage(ctx context.Context, keyID, userID string, day time.Time, d cloud.KeyUsageDelta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.failed && keyID == s.failKeyID {
		s.failed = true
		return errors.New("key boom")
	}
	return s.Store.RecordKeyUsage(ctx, keyID, userID, day, d)
}

// TestUsageRecorderKeyUsageAndRejections checks per-key call/list/error
// aggregation alongside rate_limited and wrong_tenant rejections, and
// ensures rejections do not touch usage_daily or quota.
func TestUsageRecorderKeyUsageAndRejections(t *testing.T) {
	ctx := context.Background()
	store := testRecorderStore(t)
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, 10*time.Millisecond, now)
	rec.record("u1", "s1", "k1", "tools/call", true, http.StatusOK, 20*time.Millisecond, now)
	rec.record("u1", "s1", "k1", "tools/list", false, http.StatusOK, 5*time.Millisecond, now)
	rec.record("u1", "s1", "k1", "initialize", false, http.StatusOK, 5*time.Millisecond, now)
	rec.recordKeyRejection("k1", "u1", keyRejectionRateLimited, now)
	rec.recordKeyRejection("k1", "u1", keyRejectionRateLimited, now)
	rec.recordKeyRejection("k2", "u1", keyRejectionWrongTenant, now)

	if err := rec.flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}

	// usage_daily has only the 2 tools/call and 1 tools/list (no rejections).
	calls, lists, errs, ms, err := store.UsageDay(ctx, "u1", "s1", now)
	if err != nil {
		t.Fatalf("UsageDay: %v", err)
	}
	if calls != 2 || lists != 1 || errs != 1 || ms != 35 {
		t.Fatalf("UsageDay = (%d, %d, %d, %d), want (2, 1, 1, 35)", calls, lists, errs, ms)
	}
	if q, _ := store.QuotaForUser(ctx, "u1", now); q != 2 {
		t.Fatalf("QuotaForUser = %d, want 2", q)
	}

	rows, err := store.KeyUsageForUser(ctx, "u1", now, now)
	if err != nil {
		t.Fatalf("KeyUsageForUser: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("KeyUsageForUser returned %d rows, want 2: %+v", len(rows), rows)
	}
	byKey := map[string]cloud.KeyUsageRow{}
	for _, r := range rows {
		byKey[r.KeyID] = r
	}
	k1 := byKey["k1"]
	if k1.Calls != 2 || k1.ListCalls != 1 || k1.Errors != 1 || k1.RateLimited != 2 || k1.WrongTenant != 0 {
		t.Fatalf("k1 row = %+v, want calls=2 list=1 errors=1 rate_limited=2 wrong_tenant=0", k1)
	}
	k2 := byKey["k2"]
	if k2.Calls != 0 || k2.ListCalls != 0 || k2.Errors != 0 || k2.RateLimited != 0 || k2.WrongTenant != 1 {
		t.Fatalf("k2 row = %+v, want calls=0 list=0 errors=0 rate_limited=0 wrong_tenant=1", k2)
	}
}

// TestUsageRecorderPartialKeyFlushRebuffersOnlyFailed verifies spec §5.1:
// a partial failure in RecordKeyUsage re-buffers only the failed row,
// leaving succeeded usage_daily and other key rows intact without double-counting.
func TestUsageRecorderPartialKeyFlushRebuffersOnlyFailed(t *testing.T) {
	ctx := context.Background()
	inner := testRecorderStore(t)
	store := &failKeyOnceStore{Store: inner, failKeyID: "k1"}
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond, now)
	rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond, now)
	rec.record("u1", "s1", "k2", "tools/call", false, http.StatusOK, time.Millisecond, now)

	if err := rec.flush(ctx); err == nil {
		t.Fatal("flush with failing RecordKeyUsage succeeded, want error")
	}
	// usage_daily and k2 already landed; k1 did not.
	if calls, _, _, _, _ := inner.UsageDay(ctx, "u1", "s1", now); calls != 3 {
		t.Fatalf("usage_daily calls after partial failure = %d, want 3", calls)
	}
	rows, err := inner.KeyUsageForUser(ctx, "u1", now, now)
	if err != nil {
		t.Fatalf("KeyUsageForUser: %v", err)
	}
	if len(rows) != 1 || rows[0].KeyID != "k2" || rows[0].Calls != 1 {
		t.Fatalf("key rows after partial failure = %+v, want only k2 calls=1", rows)
	}

	// Retry flush lands k1 without double-counting usage_daily or k2.
	if err := rec.flush(ctx); err != nil {
		t.Fatalf("retry flush: %v", err)
	}
	if calls, _, _, _, _ := inner.UsageDay(ctx, "u1", "s1", now); calls != 3 {
		t.Fatalf("usage_daily calls after retry = %d, want 3 (no double count)", calls)
	}
	rows, err = inner.KeyUsageForUser(ctx, "u1", now, now)
	if err != nil {
		t.Fatalf("KeyUsageForUser after retry: %v", err)
	}
	byKey := map[string]cloud.KeyUsageRow{}
	for _, r := range rows {
		byKey[r.KeyID] = r
	}
	if byKey["k1"].Calls != 2 || byKey["k2"].Calls != 1 {
		t.Fatalf("key rows after retry = %+v, want k1=2 k2=1", rows)
	}
}

// TestUsageRecorderPartialUsageFlushNoDoubleCountKeys verifies that if
// RecordUsage fails while RecordKeyUsage succeeds, retrying flush only
// re-writes usage_daily and does not double-count key_usage_daily.
func TestUsageRecorderPartialUsageFlushNoDoubleCountKeys(t *testing.T) {
	ctx := context.Background()
	inner := testRecorderStore(t)
	store := &failOnceStore{Store: inner, fail: true}
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond, now)
	rec.record("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond, now)

	if err := rec.flush(ctx); err == nil {
		t.Fatal("flush with failing RecordUsage succeeded, want error")
	}
	if err := rec.flush(ctx); err != nil {
		t.Fatalf("retry flush: %v", err)
	}
	if calls, _, _, _, _ := inner.UsageDay(ctx, "u1", "s1", now); calls != 2 {
		t.Fatalf("usage_daily calls = %d, want 2", calls)
	}
	rows, err := inner.KeyUsageForUser(ctx, "u1", now, now)
	if err != nil {
		t.Fatalf("KeyUsageForUser: %v", err)
	}
	if len(rows) != 1 || rows[0].Calls != 2 {
		t.Fatalf("key_usage_daily after retry = %+v, want k1 calls=2 (no double count)", rows)
	}
}

// TestOSSGatewayHasNoUsageRecorder verifies structurally that OSS mode
// creates no usageRecorder (so no recorder calls can occur).
func TestOSSGatewayHasNoUsageRecorder(t *testing.T) {
	cfg := &config.Config{
		Listen:           ":0",
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
		APIKeys:          []config.APIKey{{Key: "oss-key", Name: "oss"}},
	}
	g, err := newWithBackendFactory(cfg, testRecorderLogger(), "", func(c config.Backend) (backend.Backend, error) {
		return nil, errors.New("unexpected backend build")
	})
	if err != nil {
		t.Fatalf("newWithBackendFactory: %v", err)
	}
	defer g.Close()
	if g.usageRecorder != nil {
		t.Fatal("OSS gateway initialized usageRecorder, want nil")
	}
	// Calling recordUsage and recordKeyRejection in OSS mode must be safe no-ops.
	g.recordUsage("u1", "s1", "k1", "tools/call", false, http.StatusOK, time.Millisecond)
	g.recordUsage("u1", "s1", "k1", "tools/call", false, http.StatusServiceUnavailable, 0)
	g.recordKeyRejection("k1", "u1", keyRejectionRateLimited)
	g.recordKeyRejection("k1", "u1", keyRejectionWrongTenant)
}

// TestUsageRecorderHttp5xxSemantics checks the D5b recorder mapping:
// 200+JSON-RPC error -> errors+1 only; 502 -> errors+1 and http_5xx+1;
// 503 -> http_5xx+1 only (calls, listCalls, errors, quota untouched).
func TestUsageRecorderHttp5xxSemantics(t *testing.T) {
	ctx := context.Background()
	store := testRecorderStore(t)
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	// 1. HTTP 200 + JSON-RPC error -> calls+1, errors+1, http_5xx+0
	rec.record("u1", "s1", "k1", "tools/call", true, http.StatusOK, 10*time.Millisecond, now)
	// 2. HTTP 502 backend transport error -> calls+1, errors+1, http_5xx+1
	rec.record("u1", "s1", "k1", "tools/call", true, http.StatusBadGateway, 20*time.Millisecond, now)
	// 3. HTTP 503 breaker open (tools/call and tools/list) -> http_5xx+1 only
	rec.record("u1", "s1", "k2", "tools/call", false, http.StatusServiceUnavailable, 0, now)
	rec.record("u1", "s1", "k2", "tools/list", false, http.StatusServiceUnavailable, 0, now)

	if err := rec.flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if q, err := store.QuotaForUser(ctx, "u1", now); err != nil || q != 2 {
		t.Fatalf("QuotaForUser = (%d, %v), want 2 (503 must not consume quota)", q, err)
	}
	rows, err := store.UsageRange(ctx, "u1", "s1", now, now)
	if err != nil || len(rows) != 1 {
		t.Fatalf("UsageRange = (%+v, %v), want 1 row", rows, err)
	}
	want := cloud.UsageRow{
		ServerID: "s1", Day: "2026-12-05",
		Calls: 2, ListCalls: 0, Errors: 2, Http5xx: 3, TotalMS: 30,
	}
	if rows[0] != want {
		t.Fatalf("usage_daily = %+v, want %+v", rows[0], want)
	}
	krows, err := store.KeyUsageForUser(ctx, "u1", now, now)
	if err != nil {
		t.Fatalf("KeyUsageForUser: %v", err)
	}
	byKey := map[string]cloud.KeyUsageRow{}
	for _, r := range krows {
		byKey[r.KeyID] = r
	}
	wantK1 := cloud.KeyUsageRow{KeyID: "k1", UserID: "u1", Day: "2026-12-05", Calls: 2, Errors: 2, Http5xx: 1}
	wantK2 := cloud.KeyUsageRow{KeyID: "k2", UserID: "u1", Day: "2026-12-05", Calls: 0, ListCalls: 0, Errors: 0, Http5xx: 2}
	if byKey["k1"] != wantK1 {
		t.Fatalf("k1 = %+v, want %+v", byKey["k1"], wantK1)
	}
	if byKey["k2"] != wantK2 {
		t.Fatalf("k2 = %+v, want %+v", byKey["k2"], wantK2)
	}
}

// TestUsageRecorderFlushFailureRebuffersHttp5xx verifies that http_5xx
// counters on both usage_daily and key_usage_daily survive a failed flush
// and land accurately on retry without double-counting.
func TestUsageRecorderFlushFailureRebuffersHttp5xx(t *testing.T) {
	ctx := context.Background()
	inner := testRecorderStore(t)
	store := &failOnceStore{Store: &failKeyOnceStore{Store: inner, failKeyID: "k1"}, fail: true}
	rec := newUsageRecorder(store, testRecorderLogger(), -1, -1)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	rec.record("u1", "s1", "k1", "tools/call", false, http.StatusServiceUnavailable, 0, now)
	rec.record("u1", "s1", "k1", "tools/call", true, http.StatusBadGateway, 5*time.Millisecond, now)

	if err := rec.flush(ctx); err == nil {
		t.Fatal("first flush succeeded, want error")
	}
	if err := rec.flush(ctx); err != nil {
		t.Fatalf("retry flush: %v", err)
	}
	rows, err := inner.UsageRange(ctx, "u1", "s1", now, now)
	if err != nil || len(rows) != 1 || rows[0].Calls != 1 || rows[0].Errors != 1 || rows[0].Http5xx != 2 {
		t.Fatalf("usage_daily after retry = (%+v, %v), want calls=1 errors=1 http_5xx=2", rows, err)
	}
	krows, err := inner.KeyUsageForUser(ctx, "u1", now, now)
	if err != nil || len(krows) != 1 || krows[0].Calls != 1 || krows[0].Errors != 1 || krows[0].Http5xx != 2 {
		t.Fatalf("key_usage_daily after retry = (%+v, %v), want calls=1 errors=1 http_5xx=2", krows, err)
	}
}
