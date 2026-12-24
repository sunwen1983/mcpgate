package metrics

import (
	"fmt"
	"os"
	"regexp"
	"strings"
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

// Every metric defined in metrics.go must be documented where an
// operator would look: the README metrics table (self-hosted) or
// docs/cloud.md (cloud mode). The cloud metrics shipped undocumented
// once; this keeps the docs from drifting behind the code again.
// Names are read from the source because a CounterVec/GaugeVec with
// no label values yet exports nothing for Gather to see.
func TestEveryMetricIsDocumented(t *testing.T) {
	src, err := os.ReadFile("metrics.go")
	if err != nil {
		t.Fatal(err)
	}
	var docs strings.Builder
	for _, path := range []string{"../../README.md", "../../docs/cloud.md"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		docs.Write(data)
	}
	nameRe := regexp.MustCompile(`Name:\s+"(mcpgate_[a-z_]+)"`)
	names := nameRe.FindAllStringSubmatch(string(src), -1)
	if len(names) == 0 {
		t.Fatal("no metric names found in metrics.go; test is broken")
	}
	for _, m := range names {
		if !strings.Contains(docs.String(), m[1]) {
			t.Errorf("metric %s is not documented in README.md or docs/cloud.md", m[1])
		}
	}
}
