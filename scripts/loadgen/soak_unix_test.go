//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseDiskMetrics(t *testing.T) {
	body := `# HELP bongo_disk_bytes x
bongo_disk_bytes{component="pebble"} 1.048576e+06
bongo_disk_bytes{component="raft_log"} 2048
bongo_raft_log_entries 77
bongo_disk_usage_sampled_timestamp_seconds 1.7e+09
bongo_other{component="x"} 1
`
	comps, entries, at, ok := parseDiskMetrics([]byte(body))
	if !ok || comps["pebble"] != 1048576 || comps["raft_log"] != 2048 || len(comps) != 2 {
		t.Fatalf("components = %v ok=%v", comps, ok)
	}
	if entries != 77 || !at.Equal(time.Unix(1700000000, 0)) {
		t.Errorf("entries %v, sampled %v", entries, at)
	}
	for name, in := range map[string]string{
		"empty":               "",
		"no sample yet":       "bongo_disk_usage_sampled_timestamp_seconds 0\nbongo_disk_bytes{component=\"pebble\"} 1\n",
		"timestamp, no bytes": "bongo_disk_usage_sampled_timestamp_seconds 1.7e+09\n",
		"garbage value":       "bongo_disk_bytes{component=\"pebble\"} abc\nbongo_disk_usage_sampled_timestamp_seconds 1.7e+09\n",
	} {
		if _, _, _, ok := parseDiskMetrics([]byte(in)); ok {
			t.Errorf("%s: reported a sample", name)
		}
	}
}

func TestSoakExtraConfig(t *testing.T) {
	base := benchHCL("/data", "c.pem", "k.pem", benchPorts{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	tests := []struct {
		name string
		o    soakOptions
		want []string
		not  []string
	}{
		{"small retention", soakOptions{RaftThreshold: 1024, RaftTrailing: 512, RaftInterval: 10 * time.Second},
			[]string{`blob_gc = "on"`, "snapshot_threshold = 1024", "trailing_logs = 512", `snapshot_interval = "10s"`}, nil},
		{"few open indexes", soakOptions{SearchOpen: 2}, []string{"max_open_search_indexes = 2"}, nil},
		{"defaults", soakOptions{}, []string{`blob_gc = "on"`}, []string{"snapshot_threshold", "trailing_logs", "snapshot_interval", "max_open_search_indexes"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := soakExtraConfig(base, tt.o)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("config lacks %q", w)
				}
			}
			for _, w := range tt.not {
				if strings.Contains(got, w) {
					t.Errorf("config has %q", w)
				}
			}
			// The result must still be a balanced file in the generated shape.
			if _, err := hclKeys(got); err != nil {
				t.Errorf("not well formed: %v", err)
			}
		})
	}
	if _, err := soakExtraConfig("server {\n}\n", soakOptions{}); err == nil {
		t.Error("an unexpected configuration shape was accepted")
	}
}

func TestSoakMessageIsUnique(t *testing.T) {
	seen := map[string]bool{}
	for r := 1; r <= 3; r++ {
		for s := 1; s <= 40; s++ {
			m := string(soakMessage("bongo.test", "u@bongo.test", r, 2, s))
			if seen[m] {
				t.Fatalf("round %d seq %d repeats an earlier message", r, s)
			}
			seen[m] = true
			if len(m) < 2048 {
				t.Errorf("message of %d bytes", len(m))
			}
		}
	}
}

func TestCountSnapshots(t *testing.T) {
	dir := t.TempDir()
	if n := countSnapshots(filepath.Join(dir, "missing")); n != 0 {
		t.Errorf("missing dir = %d", n)
	}
	for _, d := range []string{"1-5-100", "1-9-200", "2-9-300.tmp"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "stray"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if n := countSnapshots(dir); n != 2 {
		t.Errorf("snapshots = %d, want 2 (a .tmp directory and a file do not count)", n)
	}
}

func TestSoakMarkdown(t *testing.T) {
	s := samplesOf("pebble", 10<<20, 10<<20, 10<<20)
	v, err := soakVerdicts(s, soakRaftBounds{})
	if err != nil {
		t.Fatal(err)
	}
	d := &soakDoc{Meta: soakMeta{Label: "v0.0.0", Rounds: 3}, Samples: s, Verdicts: v, AllBound: true}
	md := d.markdown()
	for _, want := range []string{"# Soak report", "| pebble |", "## Verdict", "v0.0.0"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
}

func TestSoakRefusals(t *testing.T) {
	base := func() Config {
		var c Config
		c.Soak = soakOptions{Bin: "x", Dir: "y", Label: "v", Rounds: 5, GCTicks: 3, GCInterval: time.Second, GCMinAge: time.Second, DiskInterval: time.Second, RaftThreshold: 1024, RaftTrailing: 512}
		c.TestDomain = "bongo.test"
		return c
	}
	tests := []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"no binary", func(c *Config) { c.Soak.Bin = "" }, "--soak-bongo-bin"},
		{"two rounds", func(c *Config) { c.Soak.Rounds = 2 }, "--soak-rounds"},
		{"two ticks", func(c *Config) { c.Soak.GCTicks = 2 }, "--soak-gc-ticks"},
		{"trailing above threshold", func(c *Config) { c.Soak.RaftTrailing = 2048 }, "--soak-raft-trailing"},
		{"no label", func(c *Config) { c.Soak.Label = "" }, "--soak-label"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := base()
			tt.mod(&c)
			var out, errb strings.Builder
			if _, code := soakMain(t.Context(), c, &out, &errb); code != exitRefuse {
				t.Errorf("exit %d, want %d", code, exitRefuse)
			}
			if !strings.Contains(errb.String(), tt.want) {
				t.Errorf("stderr %q lacks %q", errb.String(), tt.want)
			}
		})
	}
}
