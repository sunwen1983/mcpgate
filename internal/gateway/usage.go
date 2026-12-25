package gateway

// Usage recording and quota enforcement for cloud mode (spec M1 D3,
// dashboards spec D5).
//
// One recorder per gateway, fed from the request path (handleMCP) and
// flushed to the Slice 1 store in the background:
//
//   - record() is called once per served MCP request (tools/call,
//     tools/list, and every other method the backend answers) with
//     the API key ID, outcome, and elapsed time. Unknown methods are
//     ignored: they are not quota-relevant and their payloads are not
//     counted. tools/list increments listCalls but never the quota
//     counter. Both usage_daily (per user/server/day) and
//     key_usage_daily (per key/day) are buffered.
//   - recordKeyRejection() records per-key rate_limited (429 rate
//     limit) and wrong_tenant (403) rejections into key_usage_daily
//     without affecting usage_daily or quota.
//   - checkQuota() answers from memory: the store total at month
//     start (base, seeded lazily per user per month) plus calls
//     recorded since (sinceSync). The store is read at most once per
//     user per month, never per request; a seed failure fails open
//     (logs, counts from 0) and retries on the next record/check.
//     Quota stays sourced from usage_daily only.
//   - flush() writes the buffered usage_daily and key_usage_daily
//     rows to the store in the same batch. It runs on a ticker (10s),
//     when 1,000 calls have buffered, and on Close. A failed row is
//     re-buffered independently (never double-counted, never lost);
//     a failed flush is logged, not fatal to any request.
//
// Quota state lives in the store, so a gateway restart re-seeds from
// the persisted totals. The recorder's month totals are keyed by the
// UTC calendar month of the request, matching the store's
// QuotaForUser month semantics.

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/metrics"
)

// defaultUsageFlushInterval and defaultUsageFlushMaxCalls are the
// spec's flush triggers: every 10s or 1,000 buffered calls.
const (
	defaultUsageFlushInterval = 10 * time.Second
	defaultUsageFlushMaxCalls = 1000

	keyRejectionRateLimited = "rate_limited"
	keyRejectionWrongTenant = "wrong_tenant"
)

// usageKey identifies one usage_daily row.
type usageKey struct {
	userID   string
	serverID string
	day      string // "2006-01-02", UTC
}

// keyUsageKey identifies one key_usage_daily row.
type keyUsageKey struct {
	keyID  string
	userID string
	day    string // "2006-01-02", UTC
}

// usageCounters is the buffered delta for one usageKey.
type usageCounters struct {
	calls     int
	listCalls int
	errors    int
	http5xx   int
	totalMS   int64
}

// monthTotal is one user's quota position for one calendar month:
// the store total when first seen (base) plus calls recorded since
// (sinceSync). A successful flush moves calls from sinceSync to base,
// so base + sinceSync is always the user's total for the month.
type monthTotal struct {
	base      int64
	sinceSync int64
	seeded    bool
}

// usageRecorder buffers usage rows and flushes them to the store.
type usageRecorder struct {
	store    cloud.Store
	logger   *slog.Logger
	interval time.Duration
	maxCalls int

	mu           sync.Mutex
	pending      map[usageKey]*usageCounters
	pendingKeys  map[keyUsageKey]*cloud.KeyUsageDelta
	pendingCalls int
	months       map[string]map[string]*monthTotal // userID -> "2006-01" -> total

	stopCh   chan struct{}
	stopOnce sync.Once
	doneCh   chan struct{}
	flushReq chan struct{}
	loopOn   bool
}

func newUsageRecorder(store cloud.Store, logger *slog.Logger, interval time.Duration, maxCalls int) *usageRecorder {
	// The background loop is off only when both triggers are
	// disabled (negative); a zero value means the spec default.
	loopOn := interval >= 0 || maxCalls >= 0
	if interval == 0 {
		interval = defaultUsageFlushInterval
	}
	if maxCalls == 0 {
		maxCalls = defaultUsageFlushMaxCalls
	}
	if logger == nil {
		logger = slog.Default()
	}
	metrics.CloudUsagePendingCalls.Set(0)
	return &usageRecorder{
		store:       store,
		logger:      logger,
		interval:    interval,
		maxCalls:    maxCalls,
		pending:     map[usageKey]*usageCounters{},
		pendingKeys: map[keyUsageKey]*cloud.KeyUsageDelta{},
		months:      map[string]map[string]*monthTotal{},
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
		flushReq:    make(chan struct{}, 1),
		loopOn:      loopOn,
	}
}

// start launches the background flusher (no-op when disabled).
func (r *usageRecorder) start() {
	if r.loopOn {
		go r.loop()
	}
}

// stop halts the background flusher and drains the buffer into the
// store. Safe to call more than once.
func (r *usageRecorder) stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
		if r.loopOn {
			<-r.doneCh
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r.flushLogged(ctx)
	})
}

// loop flushes on the ticker and on the call-count signal.
func (r *usageRecorder) loop() {
	var tick <-chan time.Time
	if r.interval >= 0 {
		t := time.NewTicker(r.interval)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-tick:
			r.flushLogged(context.Background())
		case <-r.flushReq:
			r.flushLogged(context.Background())
		case <-r.stopCh:
			close(r.doneCh)
			return
		}
	}
}

func (r *usageRecorder) flushLogged(ctx context.Context) {
	if err := r.flush(ctx); err != nil {
		r.logger.Warn("usage flush failed", "error", err)
	}
}

// monthTotalLocked returns the (user, month) total, seeding base
// from the store on first sight. The caller must hold r.mu. A seed
// failure leaves the entry unseeded (base 0) and logs: the check
// fails open and the next record/check retries the seed, while
// sinceSync keeps every call recorded so far.
func (r *usageRecorder) monthTotalLocked(ctx context.Context, userID, month string) *monthTotal {
	byMonth, ok := r.months[userID]
	if !ok {
		byMonth = map[string]*monthTotal{}
		r.months[userID] = byMonth
	}
	mt, ok := byMonth[month]
	if ok {
		if mt.seeded {
			return mt
		}
	} else {
		mt = &monthTotal{}
		byMonth[month] = mt
	}
	monthStart, err := time.Parse("2006-01", month)
	if err != nil {
		// Unreachable: month is always formatted "2006-01" by the
		// callers. Treat as unseeded rather than crashing.
		r.logger.Warn("usage month parse failed", "month", month, "error", err)
		return mt
	}
	base, err := r.store.QuotaForUser(ctx, userID, monthStart)
	if err != nil {
		r.logger.Warn("usage quota seed failed", "user", userID, "month", month, "error", err)
		return mt
	}
	mt.base = base
	mt.seeded = true
	return mt
}

// record counts one MCP request in both usage_daily (per user and
// server) and key_usage_daily (per API key ID). method must be the
// JSON-RPC method ("tools/call", "tools/list", ...); anything else is
// ignored. tools/list increments listCalls only and never the quota
// counter. httpStatus is the HTTP status code actually sent:
//
//   - HTTP 200 + JSON-RPC error (isError=true): errors +1, http_5xx unchanged.
//   - HTTP 502 (backend transport error): errors +1 AND http_5xx +1.
//   - HTTP 503 (breaker open / unhealthy): http_5xx +1 ONLY — calls,
//     listCalls, errors, totalMS, and quota are untouched because the
//     call was never served.
//
// at is the request time (UTC month/day are derived from it, so tests
// can fix the clock).
func (r *usageRecorder) record(userID, serverID, keyID, method string, isError bool, httpStatus int, elapsed time.Duration, at time.Time) {
	var isCall, isList bool
	switch method {
	case "tools/call":
		isCall = true
	case "tools/list":
		isList = true
	default:
		return
	}
	day := at.UTC().Format("2006-01-02")
	r.mu.Lock()
	defer r.mu.Unlock()
	key := usageKey{userID: userID, serverID: serverID, day: day}
	row, ok := r.pending[key]
	if !ok {
		row = &usageCounters{}
		r.pending[key] = row
	}
	if httpStatus == http.StatusServiceUnavailable {
		// 503 means the call was never served: increment http_5xx only
		// so quota (calls) and historical errors semantics stay intact.
		row.http5xx++
		if keyID != "" {
			kkey := keyUsageKey{keyID: keyID, userID: userID, day: day}
			krow, ok := r.pendingKeys[kkey]
			if !ok {
				krow = &cloud.KeyUsageDelta{}
				r.pendingKeys[kkey] = krow
			}
			krow.Http5xx++
		}
		return
	}
	is5xx := httpStatus >= 500
	mt := r.monthTotalLocked(context.Background(), userID, at.UTC().Format("2006-01"))
	if isCall {
		row.calls++
		r.pendingCalls++
		metrics.CloudUsagePendingCalls.Set(float64(r.pendingCalls))
		mt.sinceSync++
	}
	if isList {
		row.listCalls++
	}
	if isError {
		row.errors++
	}
	if is5xx {
		row.http5xx++
	}
	row.totalMS += elapsed.Milliseconds()
	if keyID != "" {
		kkey := keyUsageKey{keyID: keyID, userID: userID, day: day}
		krow, ok := r.pendingKeys[kkey]
		if !ok {
			krow = &cloud.KeyUsageDelta{}
			r.pendingKeys[kkey] = krow
		}
		if isCall {
			krow.Calls++
		}
		if isList {
			krow.ListCalls++
		}
		if isError {
			krow.Errors++
		}
		if is5xx {
			krow.Http5xx++
		}
	}
	if r.maxCalls > 0 && r.pendingCalls >= r.maxCalls {
		select {
		case r.flushReq <- struct{}{}:
		default: // a flush is already queued
		}
	}
}

// recordKeyRejection counts one per-key rejection (rate_limited or
// wrong_tenant) into key_usage_daily without affecting usage_daily or
// quota totals. Quota-exceeded 429s must not call this.
func (r *usageRecorder) recordKeyRejection(keyID, userID, kind string, at time.Time) {
	if keyID == "" || userID == "" {
		return
	}
	if kind != keyRejectionRateLimited && kind != keyRejectionWrongTenant {
		return
	}
	day := at.UTC().Format("2006-01-02")
	r.mu.Lock()
	defer r.mu.Unlock()
	kkey := keyUsageKey{keyID: keyID, userID: userID, day: day}
	krow, ok := r.pendingKeys[kkey]
	if !ok {
		krow = &cloud.KeyUsageDelta{}
		r.pendingKeys[kkey] = krow
	}
	switch kind {
	case keyRejectionRateLimited:
		krow.RateLimited++
	case keyRejectionWrongTenant:
		krow.WrongTenant++
	}
}

// checkQuota reports whether userID has reached or exceeded quota at
// time at. A seed failure fails open (false) and logs inside
// monthTotalLocked.
func (r *usageRecorder) checkQuota(ctx context.Context, userID string, quota int64, at time.Time) bool {
	if quota <= 0 {
		quota = cloud.PlanFor(cloud.PlanFree).MonthlyCallQuota
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	mt := r.monthTotalLocked(ctx, userID, at.UTC().Format("2006-01"))
	return mt.base+mt.sinceSync >= quota
}

// flush writes every buffered usage_daily and key_usage_daily row to
// the store. A row whose write fails is re-buffered (no double count,
// no loss); the first error is returned. Rows are snapshotted and the
// buffers cleared up front, so recording never blocks on the store.
func (r *usageRecorder) flush(ctx context.Context) error {
	r.mu.Lock()
	if len(r.pending) == 0 && len(r.pendingKeys) == 0 {
		r.mu.Unlock()
		return nil
	}
	type row struct {
		key usageKey
		c   usageCounters
	}
	rows := make([]row, 0, len(r.pending))
	for k, c := range r.pending {
		rows = append(rows, row{key: k, c: *c})
	}
	r.pending = map[usageKey]*usageCounters{}
	r.pendingCalls = 0
	metrics.CloudUsagePendingCalls.Set(0)

	type keyRow struct {
		key keyUsageKey
		d   cloud.KeyUsageDelta
	}
	keyRows := make([]keyRow, 0, len(r.pendingKeys))
	for k, d := range r.pendingKeys {
		keyRows = append(keyRows, keyRow{key: k, d: *d})
	}
	r.pendingKeys = map[keyUsageKey]*cloud.KeyUsageDelta{}
	r.mu.Unlock()

	var firstErr error
	for _, rw := range rows {
		day, err := time.Parse("2006-01-02", rw.key.day)
		if err != nil {
			// Unreachable: day is always formatted "2006-01-02".
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := r.store.RecordUsageDelta(ctx, rw.key.userID, rw.key.serverID, day, cloud.UsageDelta{
			Calls:     rw.c.calls,
			ListCalls: rw.c.listCalls,
			Errors:    rw.c.errors,
			Http5xx:   rw.c.http5xx,
			TotalMS:   rw.c.totalMS,
		}); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// Re-buffer the failed row.
			r.mu.Lock()
			dst, ok := r.pending[rw.key]
			if !ok {
				dst = &usageCounters{}
				r.pending[rw.key] = dst
			}
			dst.calls += rw.c.calls
			dst.listCalls += rw.c.listCalls
			dst.errors += rw.c.errors
			dst.http5xx += rw.c.http5xx
			dst.totalMS += rw.c.totalMS
			r.pendingCalls += rw.c.calls
			metrics.CloudUsagePendingCalls.Set(float64(r.pendingCalls))
			r.mu.Unlock()
			continue
		}
		// Fold the flushed calls into base so base + sinceSync is
		// unchanged by the flush.
		r.mu.Lock()
		month := rw.key.day[:7]
		if byMonth, ok := r.months[rw.key.userID]; ok {
			if mt, ok := byMonth[month]; ok {
				mt.base += int64(rw.c.calls)
				mt.sinceSync -= int64(rw.c.calls)
			}
		}
		r.mu.Unlock()
	}
	for _, krw := range keyRows {
		day, err := time.Parse("2006-01-02", krw.key.day)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := r.store.RecordKeyUsage(ctx, krw.key.keyID, krw.key.userID, day, krw.d); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// Re-buffer only the failed key_usage_daily row.
			r.mu.Lock()
			dst, ok := r.pendingKeys[krw.key]
			if !ok {
				dst = &cloud.KeyUsageDelta{}
				r.pendingKeys[krw.key] = dst
			}
			dst.Calls += krw.d.Calls
			dst.ListCalls += krw.d.ListCalls
			dst.Errors += krw.d.Errors
			dst.Http5xx += krw.d.Http5xx
			dst.RateLimited += krw.d.RateLimited
			dst.WrongTenant += krw.d.WrongTenant
			r.mu.Unlock()
			continue
		}
	}
	if firstErr != nil {
		metrics.CloudUsageFlushTotal.WithLabelValues("error").Inc()
	} else {
		metrics.CloudUsageFlushTotal.WithLabelValues("ok").Inc()
	}
	return firstErr
}
