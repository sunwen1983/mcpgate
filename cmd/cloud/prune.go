package main

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

const defaultPruneInterval = time.Hour

// usagePruner runs the daily 90-day usage_daily retention prune (spec OQ-18).
// It ticks on an interval (default 1h) and calls Store.PruneUsage at most once
// per UTC day. On startup lastPruneDay is unset, so the first run prunes
// immediately. Errors are logged without tenant secrets and retried on the
// next tick.
type usagePruner struct {
	store    cloud.Store
	logger   *slog.Logger
	now      func() time.Time
	interval time.Duration

	mu           sync.Mutex
	lastPruneDay string
}

func newUsagePruner(store cloud.Store, logger *slog.Logger, now func() time.Time, interval time.Duration) *usagePruner {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if now == nil {
		now = time.Now
	}
	if interval == 0 {
		interval = defaultPruneInterval
	}
	return &usagePruner{
		store:    store,
		logger:   logger,
		now:      now,
		interval: interval,
	}
}

// pruneOnce runs usage_daily pruning if it has not already succeeded on the
// UTC calendar day of now. It returns the number of deleted rows (0 when
// skipped for the current UTC day).
func (p *usagePruner) pruneOnce(ctx context.Context, now time.Time) (int64, error) {
	nowUTC := now.UTC()
	day := nowUTC.Format("2006-01-02")

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.lastPruneDay == day {
		return 0, nil
	}

	cutoff := nowUTC.AddDate(0, 0, -cloud.UsageRetentionDays)
	deleted, err := p.store.PruneUsage(ctx, cutoff)
	if err != nil {
		p.logger.Warn("usage prune failed", "error", err)
		return 0, err
	}

	p.lastPruneDay = day
	p.logger.Info("usage prune complete", "deleted", deleted, "cutoff", cutoff.Format("2006-01-02"))
	return deleted, nil
}

// start launches the background prune ticker until ctx or the returned stop
// function is invoked. The returned stop function cancels the loop and waits
// for the goroutine to exit; it is safe to call multiple times.
func (p *usagePruner) start(ctx context.Context) func() {
	if p.interval < 0 {
		return func() {}
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if runCtx.Err() != nil {
			return
		}
		_, _ = p.pruneOnce(runCtx, p.now())

		ticker := time.NewTicker(p.interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_, _ = p.pruneOnce(runCtx, p.now())
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// pruneOnce drives a single retention prune check at now. Exposed for tests
// using a fake clock without waiting on the ticker.
func (s *Server) pruneOnce(ctx context.Context, now time.Time) (int64, error) {
	return s.pruner.pruneOnce(ctx, now)
}

// StartPruner starts the background daily usage_daily prune loop. The returned
// function stops the loop and waits for it to exit.
func (s *Server) StartPruner(ctx context.Context) func() {
	return s.pruner.start(ctx)
}
