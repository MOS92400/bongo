//go:build unix

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseScrapeReadsBenchSeries(t *testing.T) {
	body := `# TYPE bongo_queue_depth gauge
bongo_queue_depth 3
# TYPE bongo_search_index_backlog gauge
bongo_search_index_backlog 17
# TYPE bongo_raft_apply_seconds histogram
bongo_raft_apply_seconds_bucket{le="0.001"} 4
bongo_raft_apply_seconds_bucket{le="+Inf"} 9
bongo_raft_apply_seconds_sum 0.5
bongo_raft_apply_seconds_count 9
# TYPE bongo_raft_fsm_apply_seconds histogram
bongo_raft_fsm_apply_seconds_bucket{le="+Inf"} 7
bongo_raft_fsm_apply_seconds_sum 0.1
bongo_raft_fsm_apply_seconds_count 7
# TYPE bongo_blob_gc_pass_seconds histogram
bongo_blob_gc_pass_seconds_bucket{le="+Inf"} 2
bongo_blob_gc_pass_seconds_sum 3
bongo_blob_gc_pass_seconds_count 2
`
	var rec sampleRecord
	if err := parseScrape([]byte(body), &rec); err != nil {
		t.Fatal(err)
	}
	if *rec.QueueDepth != 3 || *rec.SearchBacklog != 17 || *rec.RaftApplyCount != 9 || *rec.FSMApplyCount != 7 || *rec.BlobGCPasses != 2 {
		t.Errorf("%+v", rec)
	}
	var none sampleRecord
	if err := parseScrape([]byte("# TYPE process_open_fds gauge\nprocess_open_fds 5\n"), &none); err != nil {
		t.Fatal(err)
	}
	if none.QueueDepth != nil || none.RaftApplyCount != nil || none.BlobGCPasses != nil {
		t.Errorf("a series the server did not expose must stay absent: %+v", none)
	}
}

func TestPendingSpool(t *testing.T) {
	dir := t.TempDir()
	touch := func(rel string) {
		p := filepath.Join(dir, "spool", rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := pendingSpool(dir); err != nil || n != 0 {
		t.Fatalf("no spool directory: %d, %v", n, err)
	}
	touch("incoming/a")
	touch("processing/b")
	touch("deliver/c")
	touch("deliver/.tmp-d")
	touch("quarantine/q")
	touch("error/e")
	if n, err := pendingSpool(dir); err != nil || n != 3 {
		t.Errorf("got %d, %v; want the three waiting messages and neither the quarantine, the error directory nor a temporary file", n, err)
	}
}

// metricsFake answers /metrics from a function of the request number.
func metricsFake(t *testing.T, state func(n int64) (queue, backlog int)) *benchProbe {
	t.Helper()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, b := state(n.Add(1))
		fmt.Fprintf(w, "# TYPE bongo_queue_depth gauge\nbongo_queue_depth %d\n# TYPE bongo_search_index_backlog gauge\nbongo_search_index_backlog %d\n", q, b)
	}))
	t.Cleanup(srv.Close)
	return &benchProbe{hc: srv.Client(), metrics: srv.URL + "/metrics"}
}

func TestWaitDrained(t *testing.T) {
	spoolWith := func(t *testing.T, files int) string {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "spool", "incoming"), 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range files {
			if err := os.WriteFile(filepath.Join(dir, "spool", "incoming", fmt.Sprint(i)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	t.Run("returns the first look of an empty streak", func(t *testing.T) {
		// The backlog falls to zero on the 4th scrape, rises once, then stays 0.
		pr := metricsFake(t, func(n int64) (int, int) {
			switch {
			case n < 4:
				return 0, int(5 - n)
			case n == 6:
				return 0, 1
			}
			return 0, 0
		})
		start := time.Now()
		at, timedOut, err := pr.waitDrained(context.Background(), spoolWith(t, 0), time.Millisecond, 3, 10*time.Second)
		if err != nil || timedOut {
			t.Fatalf("timed out %v, err %v", timedOut, err)
		}
		if at.Before(start) || time.Since(at) < 0 {
			t.Errorf("time %v", at)
		}
	})
	t.Run("a spool that never empties times out and says so", func(t *testing.T) {
		pr := metricsFake(t, func(int64) (int, int) { return 0, 0 })
		_, timedOut, err := pr.waitDrained(context.Background(), spoolWith(t, 2), time.Millisecond, 3, 30*time.Millisecond)
		if err != nil || !timedOut {
			t.Errorf("timed out %v, err %v", timedOut, err)
		}
	})
	t.Run("a queue that never empties times out", func(t *testing.T) {
		pr := metricsFake(t, func(int64) (int, int) { return 4, 0 })
		_, timedOut, _ := pr.waitDrained(context.Background(), spoolWith(t, 0), time.Millisecond, 3, 30*time.Millisecond)
		if !timedOut {
			t.Error("a queue of 4 counted as drained")
		}
	})
	t.Run("a failed scrape is an error, not a drained server", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 500) }))
		defer srv.Close()
		pr := &benchProbe{hc: srv.Client(), metrics: srv.URL}
		if _, _, err := pr.waitDrained(context.Background(), spoolWith(t, 0), time.Millisecond, 3, time.Second); err == nil {
			t.Error("a server that answers 500 was called drained")
		}
	})
}

func TestCopyTreeKeepsHardLinksAndModes(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(filepath.Join(src, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := filepath.Join(src, "a", "table")
	if err := os.WriteFile(orig, []byte("table bytes"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, filepath.Join(src, "a", "b", "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "plain"), []byte("p"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "dst")
	if err := copyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	a, _ := os.Stat(filepath.Join(dst, "a", "table"))
	b, _ := os.Stat(filepath.Join(dst, "a", "b", "linked"))
	if !os.SameFile(a, b) {
		t.Error("the hard link became two files")
	}
	if a.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", a.Mode())
	}
	got, _ := os.ReadFile(filepath.Join(dst, "a", "b", "linked"))
	if string(got) != "table bytes" {
		t.Errorf("content %q", got)
	}
	w, err := walkDataDir(dst)
	if err != nil {
		t.Fatal(err)
	}
	if w.Total.Files != 2 {
		t.Errorf("the walk counts the linked pair once: %d files", w.Total.Files)
	}
	if err := copyTree(src, dst); err == nil {
		t.Error("copying onto an existing tree succeeded")
	}
}

func fakeServerScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bongo")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestServerStop(t *testing.T) {
	t.Run("a server that handles SIGTERM stops cleanly", func(t *testing.T) {
		bin := fakeServerScript(t, "trap 'exit 0' TERM\nwhile :; do sleep 0.05; done\n")
		s, err := startServer(bin, "unused.hcl", "secret-value", filepath.Join(t.TempDir(), "log"))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
		if err := s.stop(5 * time.Second); err != nil {
			t.Fatal(err)
		}
		if !s.exited() {
			t.Error("still running")
		}
	})
	t.Run("one that ignores SIGTERM is killed and the stop is an error", func(t *testing.T) {
		bin := fakeServerScript(t, "trap '' TERM\nwhile :; do sleep 0.05; done\n")
		s, err := startServer(bin, "unused.hcl", "secret-value", filepath.Join(t.TempDir(), "log"))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
		err = s.stop(300 * time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "killed") {
			t.Errorf("got %v", err)
		}
		if !s.exited() {
			t.Error("still running after the kill")
		}
	})
	t.Run("the secret reaches the child by environment, never arguments", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "seen")
		bin := fakeServerScript(t, fmt.Sprintf("echo \"env=$BONGO_WEB_SESSION_SECRET args=$*\" > %s\n", out))
		s, err := startServer(bin, "cfg.hcl", "secret-value", filepath.Join(t.TempDir(), "log"))
		if err != nil {
			t.Fatal(err)
		}
		<-s.done
		got, _ := os.ReadFile(out)
		if !strings.Contains(string(got), "env=secret-value") || strings.Contains(strings.SplitN(string(got), "args=", 2)[1], "secret-value") {
			t.Errorf("%q", got)
		}
		if !strings.Contains(string(got), "args=serve --config cfg.hcl") {
			t.Errorf("arguments: %q", got)
		}
	})
}

func TestBenchFlagsAndHelp(t *testing.T) {
	var cfg Config
	var help bytes.Buffer
	fs := newFlagSet("bench", &cfg, &help)
	if cfg.Seed.Users != benchDefaultUsers || cfg.Seed.MessagesPerUser != benchDefaultMessages {
		t.Errorf("the quick plan is %d x %d, not %d x %d", cfg.Seed.Users, cfg.Seed.MessagesPerUser, benchDefaultUsers, benchDefaultMessages)
	}
	if err := fs.Parse([]string{"--bench-bongo-bin", "b", "--bench-dir", "d", "--bench-label", "v", "--bench-runs", "3", "--users", "7", "--bench-keep"}); err != nil {
		t.Fatal(err)
	}
	o := cfg.Bench
	if o.Bin != "b" || o.Dir != "d" || o.Label != "v" || o.Runs != 3 || !o.Keep || cfg.Seed.Users != 7 {
		t.Errorf("%+v", o)
	}
	if _, ok := commands["bench"]; !ok {
		t.Error("bench is not registered")
	}
	var h bytes.Buffer
	fs2 := newFlagSet("bench", &Config{}, &h)
	_ = fs2.Parse([]string{"-h"})
	for _, want := range []string{"--bench-bongo-bin", "runs do not agree on", "report-compare", "delivered messages a second", "-users", "default 20"} {
		if !strings.Contains(h.String(), want) {
			t.Errorf("help lacks %q", want)
		}
	}
}

func TestBenchRefusals(t *testing.T) {
	bin := fakeServerScript(t, "exit 0\n")
	scratch := func(t *testing.T) string { return filepath.Join(t.TempDir(), "scratch") }
	good := func(t *testing.T) Config {
		var c Config
		fs := newFlagSet("bench", &c, io.Discard)
		args := []string{"--target-allow", "127.0.0.1", "--test-domain", "bongo.test",
			"--bench-bongo-bin", bin, "--bench-dir", scratch(t), "--bench-label", "x"}
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return c
	}
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	full := t.TempDir()
	if err := os.WriteFile(filepath.Join(full, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		mod  func(c *Config)
		want string
	}{
		{"no binary", func(c *Config) { c.Bench.Bin = "" }, "--bench-bongo-bin is required"},
		{"binary is not executable", func(c *Config) { c.Bench.Bin = filepath.Join(full, "x") }, "not an executable"},
		{"no scratch directory", func(c *Config) { c.Bench.Dir = "" }, "--bench-dir is required"},
		{"no label", func(c *Config) { c.Bench.Label = "" }, "--bench-label is required"},
		{"scratch inside a repository", func(c *Config) { c.Bench.Dir = filepath.Join(repo, "scratch") }, "git repository"},
		{"scratch not empty", func(c *Config) { c.Bench.Dir = full }, "not empty"},
		{"no runs", func(c *Config) { c.Bench.Runs = 0 }, "--bench-runs"},
		{"too few users", func(c *Config) { c.Seed.Users = 3 }, "at least 4"},
		{"a folder mix needing IMAP", func(c *Config) { c.Seed.FolderMix = "INBOX:1,Sent:1" }, "INBOX only"},
		{"cost recipients below one", func(c *Config) { c.Bench.CostRecipients = 0 }, "--bench-cost-recipients"},
		{"negative cost messages", func(c *Config) { c.Bench.CostMessages = -1 }, "--bench-cost-messages"},
		{"cost recipients above the accounts", func(c *Config) { c.Bench.CostRecipients = c.Seed.Users - 1 }, "seeded accounts"},
		{"short duration", func(c *Config) { c.Bench.Duration = time.Second }, "--bench-duration"},
		{"no test domain", func(c *Config) { c.TestDomain = "" }, "--test-domain"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := good(t)
			tt.mod(&c)
			var errb bytes.Buffer
			doc, code := benchMain(context.Background(), c, io.Discard, &errb)
			if doc != nil || code != exitRefuse || !strings.Contains(errb.String(), tt.want) {
				t.Errorf("code %d doc %v stderr %q, want a refusal naming %q", code, doc != nil, errb.String(), tt.want)
			}
		})
	}
	// Nothing was created by a refusal.
	c := good(t)
	c.Bench.Runs = 0
	_, _ = benchMain(context.Background(), c, io.Discard, io.Discard)
	if _, err := os.Stat(c.Bench.Dir); err == nil {
		t.Error("a refused run created its scratch directory")
	}
}

func TestBenchMarkdown(t *testing.T) {
	doc := &benchDoc{
		Generated: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Meta:      benchMeta{Label: "v0.0.1", Runs: 2, Sources: map[string]string{"open_files": "ps"}, Aggregate: "the median of 2 run(s); with two runs, their mean"},
		Valid:     true,
		Figures:   nestFlat(map[string]float64{"delivery.delivered_per_second": 12.5, "disk.components.blobs.allocated_bytes": 4096, "disk.components.blobs.files": 3}),
		Agreement: checkAgreement([]map[string]float64{{"startup.clean_ms": 100}, {"startup.clean_ms": 200}}, 10, gateRule{}),
		NotMeas:   map[string]string{"raft.fsyncs_per_message": "the counter went backwards (the server restarted)"},
		Runs:      []benchRun{{Index: 1, Valid: true}, {Index: 2, Valid: false, Notes: []string{"drain timed out"}}},
	}
	var b strings.Builder
	doc.writeMarkdown(&b)
	out := b.String()
	for _, want := range []string{"WARNING: runs do not agree on: startup.clean_ms", "12.5", "not measured", "raft.fsyncs_per_message", "drain timed out", "| blobs | 4.0 KiB | 3 |"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
	doc.Agreement = checkAgreement([]map[string]float64{{"startup.clean_ms": 100}, {"startup.clean_ms": 101}}, 10, gateRule{})
	b.Reset()
	doc.writeMarkdown(&b)
	if strings.Contains(b.String(), "WARNING: runs do not agree") || !strings.Contains(b.String(), "agree within 10% on every gated figure") {
		t.Errorf("agreeing runs:\n%s", b.String())
	}
}

// A report written by bench compares with another through report-compare, and
// the run list inside it is not a figure.
func TestBenchReportRoundTripsThroughCompare(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, perSec float64) string {
		flats := []map[string]float64{{"delivery.delivered_per_second": perSec, "fetch.small.p99_ms": 1}, {"delivery.delivered_per_second": perSec, "fetch.small.p99_ms": 1}}
		med, _ := medianFlat(flats)
		doc := &benchDoc{Generated: time.Now(), Meta: benchMeta{Label: name}, Valid: true, Figures: nestFlat(med),
			Runs: []benchRun{{Index: 1, Figures: nestFlat(flats[0])}}, Agreement: checkAgreement(flats, 10, gateRule{})}
		p := filepath.Join(dir, name+".json")
		if err := writeBenchReport(p, doc); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, name+".md")); err != nil {
			t.Errorf("no summary written: %v", err)
		}
		return p
	}
	a, slow, fast := mk("a", 100), mk("slow", 80), mk("fast", 130)
	run := func(base, cand, gate string) int {
		cfg := Config{Report: reportConfig{Compare: compareOptions{Baseline: base, Candidate: cand, Threshold: 10, Gate: gate}}}
		var so, se bytes.Buffer
		code := runReportCompare(cfg, &so, &se)
		t.Logf("exit %d\n%s%s", code, so.String(), se.String())
		return code
	}
	if run(a, slow, gateRegression) != exitCompareDiffers {
		t.Error("a slower build passed the regression gate")
	}
	if run(a, fast, gateRegression) != exitOK {
		t.Error("a faster build failed the regression gate")
	}
	if run(a, fast, gateAgree) != exitCompareDiffers {
		t.Error("the agree gate must still flag any difference")
	}
}

func TestIndexLagAtEndAndCatchupDrain(t *testing.T) {
	var rec sampleRecord
	body := "# TYPE bongo_search_index_backlog gauge\nbongo_search_index_backlog 0\n" +
		"# TYPE bongo_search_index_oldest_pending_seconds gauge\nbongo_search_index_oldest_pending_seconds 12\n" +
		"# TYPE bongo_search_index_catchup_users gauge\nbongo_search_index_catchup_users 2\n"
	if err := parseScrape([]byte(body), &rec); err != nil {
		t.Fatal(err)
	}
	if got, want := indexLagOf(rec), "backlog=0 oldest_pending_seconds=12 catchup_users=2"; got != want {
		t.Errorf("indexLagOf = %q, want %q", got, want)
	}
	if got := indexLagOf(sampleRecord{}); got != "" {
		t.Errorf("a server without the gauges gave %q, want empty", got)
	}
	// A user awaiting a catch-up is not drained even with an empty backlog.
	if (drainState{Catchup: 2}).empty() {
		t.Error("two users awaiting a catch-up counted as drained")
	}
	if !(drainState{}).empty() {
		t.Error("an idle server not counted as drained")
	}
}
