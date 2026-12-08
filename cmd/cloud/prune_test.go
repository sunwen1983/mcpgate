package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

type pruneTrackingStore struct {
	cloud.Store

	mu      sync.Mutex
	calls   int
	cutoffs []time.Time
	errs    []error
	onCall  func(callNum int)
}

func (s *pruneTrackingStore) PruneUsage(ctx context.Context, olderThan time.Time) (int64, error) {
	s.mu.Lock()
	s.calls++
	callNum := s.calls
	s.cutoffs = append(s.cutoffs, olderThan)
	var injectedErr error
	if len(s.errs) > 0 {
		injectedErr = s.errs[0]
		s.errs = s.errs[1:]
	}
	onCall := s.onCall
	s.mu.Unlock()

	if injectedErr != nil {
		if onCall != nil {
			onCall(callNum)
		}
		return 0, injectedErr
	}
	n, err := s.Store.PruneUsage(ctx, olderThan)
	if onCall != nil {
		onCall(callNum)
	}
	return n, err
}

func (s *pruneTrackingStore) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *pruneTrackingStore) recordedCutoffs() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]time.Time, len(s.cutoffs))
	copy(out, s.cutoffs)
	return out
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestPruneOnceDeletesDayMinus91AndKeepsDayMinus89(t *testing.T) {
	ctx := context.Background()
	mem := cloud.NewMemStore(testEncKey)
	u, err := mem.CreateUser(ctx, 1001, "alice", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srvA, err := mem.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv-a", URL: "https://a.example.com"})
	if err != nil {
		t.Fatalf("CreateServer A: %v", err)
	}
	srvB, err := mem.CreateServer(ctx, u.ID, &cloud.Server{Name: "srv-b", URL: "https://b.example.com"})
	if err != nil {
		t.Fatalf("CreateServer B: %v", err)
	}

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	dayMinus91 := now.AddDate(0, 0, -91)
	dayMinus89 := now.AddDate(0, 0, -89)

	if err := mem.RecordUsage(ctx, u.ID, srvA.ID, dayMinus91, 10, 1, 0, 100); err != nil {
		t.Fatalf("RecordUsage A -91: %v", err)
	}
	if err := mem.RecordUsage(ctx, u.ID, srvB.ID, dayMinus91, 20, 2, 0, 200); err != nil {
		t.Fatalf("RecordUsage B -91: %v", err)
	}
	if err := mem.RecordUsage(ctx, u.ID, srvA.ID, dayMinus89, 30, 3, 0, 300); err != nil {
		t.Fatalf("RecordUsage A -89: %v", err)
	}

	s := NewServer(mem, Options{
		Now: func() time.Time { return now },
	})

	deleted, err := s.pruneOnce(ctx, now)
	if err != nil {
		t.Fatalf("pruneOnce: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("pruneOnce deleted = %d, want 2", deleted)
	}

	if calls, _, _, _, err := mem.UsageDay(ctx, u.ID, srvA.ID, dayMinus91); err != nil || calls != 0 {
		t.Fatalf("day -91 srvA = (%d, %v), want (0, nil)", calls, err)
	}
	if calls, _, _, _, err := mem.UsageDay(ctx, u.ID, srvB.ID, dayMinus91); err != nil || calls != 0 {
		t.Fatalf("day -91 srvB = (%d, %v), want (0, nil)", calls, err)
	}
	if calls, _, _, _, err := mem.UsageDay(ctx, u.ID, srvA.ID, dayMinus89); err != nil || calls != 30 {
		t.Fatalf("day -89 srvA = (%d, %v), want (30, nil)", calls, err)
	}
}

func TestPruneOnceSkipsSecondTickSameUTCDay(t *testing.T) {
	ctx := context.Background()
	store := &pruneTrackingStore{Store: cloud.NewMemStore(testEncKey)}
	now := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)

	s := NewServer(store, Options{
		Now: func() time.Time { return now },
	})

	if _, err := s.pruneOnce(ctx, now); err != nil {
		t.Fatalf("first pruneOnce: %v", err)
	}
	if got := store.callCount(); got != 1 {
		t.Fatalf("after first tick PruneUsage calls = %d, want 1", got)
	}

	// Second tick later on the same UTC day must not call PruneUsage again.
	sameDayLater := time.Date(2026, 12, 8, 23, 59, 0, 0, time.UTC)
	if _, err := s.pruneOnce(ctx, sameDayLater); err != nil {
		t.Fatalf("second pruneOnce same day: %v", err)
	}
	if got := store.callCount(); got != 1 {
		t.Fatalf("after second tick same UTC day PruneUsage calls = %d, want 1", got)
	}

	// Next UTC day calls PruneUsage again.
	nextDay := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	if _, err := s.pruneOnce(ctx, nextDay); err != nil {
		t.Fatalf("pruneOnce next day: %v", err)
	}
	if got := store.callCount(); got != 2 {
		t.Fatalf("after next UTC day PruneUsage calls = %d, want 2", got)
	}
}

func TestPruneErrorLoggedAndTickerSurvives(t *testing.T) {
	ctx := context.Background()
	var logBuf syncBuffer
	retried := make(chan struct{})
	var closeOnce sync.Once

	store := &pruneTrackingStore{
		Store: cloud.NewMemStore(testEncKey),
		errs:  []error{errors.New("sqlite database is locked")},
		onCall: func(callNum int) {
			if callNum >= 2 {
				closeOnce.Do(func() { close(retried) })
			}
		},
	}

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	s := NewServer(store, Options{
		Logger:        slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:           func() time.Time { return now },
		PruneInterval: 5 * time.Millisecond,
	})

	stop := s.StartPruner(ctx)
	defer stop()

	select {
	case <-retried:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for pruner ticker to retry after error (calls=%d)", store.callCount())
	}

	stop()

	// Control plane HTTP handler keeps running normally.
	rr := doReq(s, http.MethodGet, "/healthz", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rr.Code)
	}

	if got := store.callCount(); got != 2 {
		t.Fatalf("PruneUsage calls = %d, want 2 (initial failure + successful retry, then deduped same day)", got)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "sqlite database is locked") {
		t.Fatalf("expected prune error to be logged, got logs: %s", logs)
	}
}

func TestPruneOnceUsesExact90DayCutoff(t *testing.T) {
	ctx := context.Background()
	store := &pruneTrackingStore{Store: cloud.NewMemStore(testEncKey)}
	now := time.Date(2026, 12, 8, 14, 30, 15, 0, time.UTC)

	s := NewServer(store, Options{
		Now: func() time.Time { return now },
	})

	if _, err := s.pruneOnce(ctx, now); err != nil {
		t.Fatalf("pruneOnce: %v", err)
	}

	cutoffs := store.recordedCutoffs()
	if len(cutoffs) != 1 {
		t.Fatalf("len(cutoffs) = %d, want 1", len(cutoffs))
	}
	want := now.AddDate(0, 0, -90)
	if !cutoffs[0].Equal(want) {
		t.Fatalf("PruneUsage cutoff = %v, want %v", cutoffs[0], want)
	}
}
