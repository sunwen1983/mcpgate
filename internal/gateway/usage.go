package gateway

// Usage recording and quota enforcement for cloud mode (spec D3).
//
// One recorder per gateway, fed from the request path (handleMCP) and
// flushed to the Slice 1 store in the background:
//
//   - record() is called once per served MCP request (tools/call,
//     tools/list, and every other method the backend answers) with
//     the outcome and the elapsed time. Unknown methods are ignored:
//     they are not quota-relevant and their payloads are not counted.
//     tools/list increments listCalls but never the quota counter.
//   - checkQuota() answers from memory: the store total at month
//     start (base, seeded lazily per user per month) plus calls
//     recorded since (sinceSync). The store is read at most once per
//     user per month, never per request; a seed failure fails open
//     (logs, counts from 0) and retries on the next record/check.
//   - flush() writes the buffered rows to the store. It runs on a
//     ticker (10s), when 1,000 calls have buffered, and on Close.
//     A failed row is re-buffered (never double-counted, never lost);
//     a failed flush is logged, not fatal to any request.
//
// Quota state lives in the store, so a gateway restart re-seeds from
// the persisted totals. The recorder's month totals are keyed by the
// UTC calendar month of the request, matching the store's
// QuotaForUser month semantics.

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

// defaultUsageFlushInterval and defaultUsageFlushMaxCalls are the
// spec's flush triggers: every 10s or 1,000 buffered calls.
const (
	defaultUsageFlushInterval = 10 * time.Second
	defaultUsageFlushMaxCalls = 1000
)

// usageKey identifies one usage_daily row.
type usageKey struct {
	userID   string
	serverID string
	day      string // "2006-01-02", UTC
}

// usageCounters is the buffered delta for one usageKey.
type usageCounters struct {
	calls     int
	listCalls int
	errors    int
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
	return &usageRecorder{
		store:    store,
		logger:   logger,
		interval: interval,
		maxCalls: maxCalls,
		pending:  map[usageKey]*usageCounters{},
		months:   map[string]map[string]*monthTotal{},
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
		flushReq: make(chan struct{}, 1),
		loopOn:   loopOn,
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

// record counts one served MCP request. method must be the JSON-RPC
// method ("tools/call", "tools/list", ...); anything else is
// ignored. tools/list increments listCalls only and never the quota
// counter. at is the request time (UTC month/day are derived from
// it, so tests can fix the clock).
func (r *usageRecorder) record(userID, serverID, method string, isError bool, elapsed time.Duration, at time.Time) {
	var isCall, isList bool
	switch method {
	case "tools/call":
		isCall = true
	case "tools/list":
		isList = true
	default:
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	mt := r.monthTotalLocked(context.Background(), userID, at.UTC().Format("2006-01"))
	key := usageKey{userID: userID, serverID: serverID, day: at.UTC().Format("2006-01-02")}
	row, ok := r.pending[key]
	if !ok {
		row = &usageCounters{}
		r.pending[key] = row
	}
	if isCall {
		row.calls++
		r.pendingCalls++
		mt.sinceSync++
	}
	if isList {
		row.listCalls++
	}
	if isError {
		row.errors++
	}
	row.totalMS += elapsed.Milliseconds()
	if r.maxCalls > 0 && r.pendingCalls >= r.maxCalls {
		select {
		case r.flushReq <- struct{}{}:
		default: // a flush is already queued
		}
	}
}

// checkQuota reports whether userID has used up the free-tier
// monthly allowance at time at. A seed failure fails open (false)
// and logs inside monthTotalLocked.
func (r *usageRecorder) checkQuota(ctx context.Context, userID string, at time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	mt := r.monthTotalLocked(ctx, userID, at.UTC().Format("2006-01"))
	return mt.base+mt.sinceSync >= cloud.FreeTierMonthlyQuota
}

// flush writes every buffered row to the store. A row whose write
// fails is re-buffered (no double count, no loss); the first error
// is returned. Rows are snapshotted and the buffer cleared up front,
// so recording never blocks on the store.
func (r *usageRecorder) flush(ctx context.Context) error {
	r.mu.Lock()
	if len(r.pending) == 0 {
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
		if err := r.store.RecordUsage(ctx, rw.key.userID, rw.key.serverID, day, rw.c.calls, rw.c.listCalls, rw.c.errors, rw.c.totalMS); err != nil {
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
			dst.totalMS += rw.c.totalMS
			r.pendingCalls += rw.c.calls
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
	return firstErr
}
