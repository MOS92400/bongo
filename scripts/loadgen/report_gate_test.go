package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestGateRule pins the minimum-sample rule and the latency floor: below
// either a figure is informational with its reason, at or above both it is
// gated, in both directions.
func TestGateRule(t *testing.T) {
	rule := defaultGateRule()
	fetch := func(p50, n float64) map[string]float64 {
		return map[string]float64{"fetch.small.p50_ms": p50, "fetch.small.count": n}
	}
	tests := []struct {
		name       string
		rule       gateRule
		base, cand map[string]float64
		// gated is whether the row stays in Measured; reason is a substring
		// of the informational reason otherwise.
		gated  bool
		agree  bool
		reason string
	}{
		{"well sampled 2x slower is gated", rule, fetch(2, 1000), fetch(4, 1000), true, false, ""},
		{"well sampled 2x faster is gated", rule, fetch(4, 1000), fetch(2, 1000), true, false, ""},
		{"exactly the minimum is gated", rule, fetch(2, 100), fetch(4, 100), true, false, ""},
		{"one below the minimum in the baseline", rule, fetch(2, 99), fetch(4, 1000), false, false, "not gated: 99 samples"},
		{"one below the minimum in the candidate", rule, fetch(2, 1000), fetch(4, 99), false, false, "not gated: 99 samples"},
		{"few samples that agree are still listed", rule, fetch(2, 5), fetch(2.1, 5), false, true, "not gated: 5 samples"},
		{"under the latency floor, slower", rule, fetch(0.093, 1000), fetch(0.129, 1000), false, false, "under the latency floor"},
		{"under the latency floor, faster", rule, fetch(0.129, 1000), fetch(0.093, 1000), false, false, "under the latency floor"},
		{"exactly the floor apart is gated", rule, fetch(0.2, 1000), fetch(0.3, 1000), true, false, ""},
		{"a zero floor gates a sub-millisecond difference", gateRule{MinSamples: 100}, fetch(0.093, 1000), fetch(0.129, 1000), true, false, ""},
		{"the floor applies to latencies only", rule,
			map[string]float64{"delivery.delivered_per_second": 0.1, "delivery.accepted_messages": 1000},
			map[string]float64{"delivery.delivered_per_second": 0.15, "delivery.accepted_messages": 1000}, true, false, ""},
		{"a bucket bound is informational", rule,
			map[string]float64{"server.wal_fsync_p99_upper_ms": 27.5, "server.wal_fsync_count": 2500},
			map[string]float64{"server.wal_fsync_p99_upper_ms": 51.2, "server.wal_fsync_count": 2500}, false, false, "bucket bound"},
		{"a bucket bound is gated when asked", gateRule{MinSamples: 100},
			map[string]float64{"server.wal_fsync_p99_upper_ms": 27.5, "server.wal_fsync_count": 2500},
			map[string]float64{"server.wal_fsync_p99_upper_ms": 51.2, "server.wal_fsync_count": 2500}, true, false, ""},
		{"a bucket bound that vanished stays gated", rule,
			map[string]float64{"server.wal_fsync_p99_upper_ms": 27.5, "server.wal_fsync_count": 2500},
			map[string]float64{}, true, false, ""},
		{"under the size floor", rule,
			map[string]float64{"disk.components.bleve_gal.allocated_bytes": 77824, "disk.messages": 502},
			map[string]float64{"disk.components.bleve_gal.allocated_bytes": 143360, "disk.messages": 502}, false, false, "under the size floor"},
		{"exactly the size floor apart is gated", rule,
			map[string]float64{"disk.components.bleve_gal.allocated_bytes": 1 << 20, "disk.messages": 502},
			map[string]float64{"disk.components.bleve_gal.allocated_bytes": 2 << 20, "disk.messages": 502}, true, false, ""},
		{"a per-message size has no floor", rule,
			map[string]float64{"disk.allocated_bytes_per_message": 100000, "disk.messages": 502},
			map[string]float64{"disk.allocated_bytes_per_message": 150000, "disk.messages": 502}, true, false, ""},
		{"a start time is one reading: informational", rule,
			map[string]float64{"startup.clean_ms": 1228, "startup.count": 1},
			map[string]float64{"startup.clean_ms": 2142, "startup.count": 1}, false, false, "not gated: 1 samples"},
		{"a minimum of 1 gates a start time", gateRule{MinSamples: 1, MinLatencyMs: 0.1},
			map[string]float64{"startup.clean_ms": 1228, "startup.count": 1},
			map[string]float64{"startup.clean_ms": 2142, "startup.count": 1}, true, false, ""},
		{"a count the report lacks stays gated", rule,
			map[string]float64{"startup.clean_ms": 1228}, map[string]float64{"startup.clean_ms": 2142}, true, false, ""},
		{"a figure vanished after one sample", rule,
			map[string]float64{"clients.ops.fetch_body.p50_ms": 0.2, "clients.ops.fetch_body.count": 1},
			map[string]float64{}, false, false, "in one report only"},
		{"a figure vanished after many samples stays gated", rule,
			fetch(2, 1000), map[string]float64{}, true, false, ""},
		{"a bench document's counts are found under figures.", rule,
			map[string]float64{"figures.clients.ops.dav_put.p99_ms": 180, "figures.clients.ops.dav_put.count": 5},
			map[string]float64{"figures.clients.ops.dav_put.p99_ms": 230, "figures.clients.ops.dav_put.count": 5}, false, false, "not gated: 5 samples"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := compareReportsRule(tt.base, tt.cand, 10, tt.rule)
			if len(c.Measured)+len(c.Informational) != 1 {
				t.Fatalf("measured %+v informational %+v", c.Measured, c.Informational)
			}
			if tt.gated {
				if len(c.Measured) != 1 {
					t.Fatalf("not gated: %+v", c.Informational)
				}
				if r := c.Measured[0]; r.Agree != tt.agree || r.Informational != "" {
					t.Errorf("row %+v, want agree %v", r, tt.agree)
				}
				if !tt.agree && c.BadMeasured != 1 {
					t.Errorf("bad measured %d, want 1", c.BadMeasured)
				}
				return
			}
			if len(c.Informational) != 1 {
				t.Fatalf("gated, want informational: %+v", c.Measured)
			}
			r := c.Informational[0]
			if r.Agree != tt.agree || !strings.Contains(r.Informational, tt.reason) {
				t.Errorf("agree %v reason %q, want %v and %q", r.Agree, r.Informational, tt.agree, tt.reason)
			}
			if c.BadMeasured != 0 || c.Regressions != 0 || c.Worse != 0 || c.Better != 0 {
				t.Errorf("an informational row was counted: %+v", c)
			}
		})
	}
}

// benchRunFlat is the shape of one run of the benchmark as measured on
// 2026-12-03: client operations with a handful of samples, sub-millisecond
// fetches over 1,000 samples, one start per run and a well-sampled SMTP p99.
func benchRunFlat(mod func(m map[string]float64)) map[string]float64 {
	m := map[string]float64{
		"smtp_latency.count": 999, "smtp_latency.p99_ms": 124.9,
		"clients.ops.dav_put.count": 5, "clients.ops.dav_put.p99_ms": 188,
		"fetch.small.count": 1000, "fetch.small.p50_ms": 0.129,
		"fetch.large.count": 1000, "fetch.large.p50_ms": 0.92,
		"startup.count": 1, "startup.clean_ms": 1228,
	}
	if mod != nil {
		mod(m)
	}
	return m
}

// TestCheckAgreementMinimumSamples is the agreement check under the default
// rule: the noise seen on 2026-12-03 is informational, while a genuine 2x
// regression in a well-sampled figure still makes the runs disagree.
func TestCheckAgreementMinimumSamples(t *testing.T) {
	noisy := benchRunFlat(func(m map[string]float64) {
		m["clients.ops.dav_put.p99_ms"] = 230 // 5 samples
		m["fetch.small.p50_ms"] = 0.093       // under the floor
		m["startup.clean_ms"] = 2142          // one reading
	})
	a := checkAgreement([]map[string]float64{benchRunFlat(nil), noisy}, 10, defaultGateRule())
	if !a.RunsAgree || len(a.Disagree) != 0 {
		t.Fatalf("noise below the rule made the runs disagree: %+v", a)
	}
	want := []string{"clients.ops.dav_put.p99_ms", "fetch.small.p50_ms", "startup.clean_ms"}
	var got []string
	for _, n := range a.Informational {
		got = append(got, n.Name)
		if n.Agree || n.Reason == "" {
			t.Errorf("%s: %+v", n.Name, n)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("informational %v, want %v", got, want)
	}
	if !strings.Contains(a.Summary, "3 figures not gated") || a.MinSamples != 100 || a.MinLatencyMs != 0.1 {
		t.Errorf("summary %q rule %v %v", a.Summary, a.MinSamples, a.MinLatencyMs)
	}

	slower := benchRunFlat(func(m map[string]float64) { m["fetch.large.p50_ms"] = 1.84 })
	a = checkAgreement([]map[string]float64{benchRunFlat(nil), slower}, 10, defaultGateRule())
	if a.RunsAgree || !reflect.DeepEqual(a.Disagree, []string{"fetch.large.p50_ms"}) {
		t.Fatalf("a 2x regression over 1,000 samples was not flagged: %+v", a)
	}
	// The same check with an enormous minimum must miss it: the assertion
	// above depends on the minimum, so raising the default would fail it.
	if a := checkAgreement([]map[string]float64{benchRunFlat(nil), slower}, 10, gateRule{MinSamples: 1e9, MinLatencyMs: 0.1}); !a.RunsAgree {
		t.Errorf("a huge minimum still gated: %+v", a)
	}

	// The overload burst's SMTP p99 rests on 999 samples: it stays gated.
	burst := benchRunFlat(func(m map[string]float64) { m["smtp_latency.p99_ms"] = 139 })
	a = checkAgreement([]map[string]float64{benchRunFlat(nil), burst}, 10, defaultGateRule())
	if a.RunsAgree || !reflect.DeepEqual(a.Disagree, []string{"smtp_latency.p99_ms"}) {
		t.Errorf("the SMTP p99 of 999 samples is not gated: %+v", a)
	}
}

// TestReportCompareInformationalSection runs report-compare with its default
// flags: the informational table is printed with its reasons and does not set
// exit 5, a 2x regression in a well-sampled figure does.
func TestReportCompareInformationalSection(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, flat map[string]float64) string {
		p := filepath.Join(dir, name)
		raw, _ := json.Marshal(map[string]any{"meta": map[string]any{"version": "x"}, "figures": nestFlat(flat)})
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := write("base.json", benchRunFlat(nil))
	noisy := write("noisy.json", benchRunFlat(func(m map[string]float64) {
		m["clients.ops.dav_put.p99_ms"] = 230
		m["fetch.small.p50_ms"] = 0.093
	}))
	slower := write("slower.json", benchRunFlat(func(m map[string]float64) { m["fetch.large.p50_ms"] = 1.84 }))
	run := func(cand string, args ...string) (int, string) {
		var cfg Config
		fs := newFlagSet("report-compare", &cfg, &bytes.Buffer{})
		if err := fs.Parse(append([]string{"--report-compare-baseline", base, "--report-compare-candidate", cand}, args...)); err != nil {
			t.Fatal(err)
		}
		var so, se bytes.Buffer
		code := runReportCompare(cfg, &so, &se)
		return code, so.String() + se.String()
	}
	code, out := run(noisy)
	if code != exitOK {
		t.Errorf("informational differences set exit %d:\n%s", code, out)
	}
	for _, want := range []string{"not gated (informational): 3 results", "not gated: 5 samples", "under the latency floor", "not gated: 1 samples", "1000 / 1000"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, gate := range []string{gateAgree, gateRegression} {
		if code, out := run(slower, "--report-compare-gate", gate); code != exitCompareDiffers {
			t.Errorf("gate %s: a 2x regression passed (exit %d):\n%s", gate, code, out)
		}
	}
	if code, out := run(noisy, "--gate-min-samples", "1", "--gate-min-latency-ms", "0"); code != exitCompareDiffers {
		t.Errorf("with the rule off the noise must differ again (exit %d):\n%s", code, out)
	}
	if code, _ := run(noisy, "--gate-min-samples", "-1"); code != exitRefuse {
		t.Errorf("a negative minimum: exit %d", code)
	}
}

func TestGateFlagDefaults(t *testing.T) {
	for _, sub := range []string{"bench", "report-compare"} {
		var cfg Config
		fs := newFlagSet(sub, &cfg, &bytes.Buffer{})
		if err := fs.Parse(nil); err != nil {
			t.Fatal(err)
		}
		got := cfg.Bench.Rule
		if sub == "report-compare" {
			got = cfg.Report.Compare.Rule
		}
		if got != defaultGateRule() || got.MinSamples != 100 || got.MinLatencyMs != 0.1 {
			t.Errorf("%s: rule %+v", sub, got)
		}
	}
}

// Every measured class names the count it rests on, and in a fully populated
// bench run that count is a key the run holds.
func TestEveryMeasuredFigureHasASampleCount(t *testing.T) {
	for _, c := range metricClasses {
		if c.kind != kindMeasured {
			continue
		}
		if _, ok := sampleCountKey(c.pattern); !ok {
			t.Errorf("measured class %q has no sample count", c.pattern)
		}
	}
	var d reportDoc
	fillAll(reflect.ValueOf(&d).Elem())
	var x benchExtras
	fillAll(reflect.ValueOf(&x).Elem())
	flat := map[string]float64{}
	for _, v := range []any{d, x} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		f, err := flattenMetrics(raw)
		if err != nil {
			t.Fatal(err)
		}
		for k, n := range f {
			flat[benchPrefix+k] = n
		}
	}
	for k := range flat {
		if kind, _ := classifyMetric(k); kind != kindMeasured {
			continue
		}
		if _, ok := sampleCountOf(k, flat); !ok {
			ck, _ := sampleCountKey(k)
			t.Errorf("%s rests on %q, which a full bench run does not hold", k, ck)
		}
	}
}

// A run records 1 as the count of its start times and idle readings.
func TestSingleReadingCounts(t *testing.T) {
	raw, err := json.Marshal(benchExtras{Startup: &startupFigures{Count: 1, CleanMs: ptr(5.0)}, Idle: &idleFigures{Count: 1}, Raft: &raftFigures{Messages: 999}})
	if err != nil {
		t.Fatal(err)
	}
	flat, _ := flattenMetrics(raw)
	for k, want := range map[string]float64{"startup.count": 1, "idle.count": 1, "raft.messages": 999} {
		if flat[k] != want {
			t.Errorf("%s = %v, want %v", k, flat[k], want)
		}
	}
	if n, ok := sampleCountOf("startup.clean_ms", flat); !ok || n != 1 {
		t.Errorf("startup.clean_ms rests on %v %v", n, ok)
	}
}

func TestBenchMarkdownInformational(t *testing.T) {
	noisy := benchRunFlat(func(m map[string]float64) { m["clients.ops.dav_put.p99_ms"] = 230 })
	doc := &benchDoc{
		Generated: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Meta:      benchMeta{Label: "v0.0.1", Runs: 2},
		Valid:     true,
		Figures:   nestFlat(benchRunFlat(nil)),
		Agreement: checkAgreement([]map[string]float64{benchRunFlat(nil), noisy}, 10, defaultGateRule()),
	}
	var b strings.Builder
	doc.writeMarkdown(&b)
	out := b.String()
	for _, want := range []string{"## Figures not gated (informational)", "at least 100 samples", "| `clients.ops.dav_put.p99_ms` | no | not gated: 5 samples |", "| `startup.clean_ms` | yes |"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "WARNING") {
		t.Errorf("informational differences raised a warning:\n%s", out)
	}
}
