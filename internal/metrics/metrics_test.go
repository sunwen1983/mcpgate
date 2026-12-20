package metrics

import (
	"fmt"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// toolSeries returns the tool label values recorded for one backend.
func toolSeriesFor(t *testing.T, backend string) map[string]uint64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]uint64{}
	for _, fam := range families {
		if fam.GetName() != "mcpgate_tool_call_duration_seconds" {
			continue
		}
		for _, m := range fam.Metric {
			labels := map[string]string{}
			for _, l := range m.Label {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["backend"] == backend {
				out[labels["tool"]] = m.Histogram.GetSampleCount()
			}
		}
	}
	return out
}

func TestObserveToolCallRecordsPerTool(t *testing.T) {
	ObserveToolCall("backend-a", "echo", 0.01)
	ObserveToolCall("backend-a", "echo", 0.02)
	ObserveToolCall("backend-a", "search", 0.03)

	got := toolSeriesFor(t, "backend-a")
	if len(got) != 2 || got["echo"] != 2 || got["search"] != 1 {
		t.Fatalf("tool series = %v, want echo:2 search:1", got)
	}
}

// Tool names arrive from clients, so distinct label values must be
// capped: past the cap, new tools fold into "_other" instead of
// minting unbounded Prometheus series.
func TestObserveToolCallCapsCardinality(t *testing.T) {
	for i := 0; i < maxToolSeries+50; i++ {
		ObserveToolCall("backend-cap", fmt.Sprintf("tool-%d", i), 0.01)
	}
	got := toolSeriesFor(t, "backend-cap")
	if len(got) != maxToolSeries+1 {
		t.Fatalf("tool series = %d, want %d (cap + _other)", len(got), maxToolSeries+1)
	}
	if got["_other"] != 50 {
		t.Fatalf("_other samples = %d, want 50", got["_other"])
	}
}
