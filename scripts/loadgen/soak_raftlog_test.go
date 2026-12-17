package main

import (
	"strings"
	"testing"
)

// raftSamples builds samples that hold raft_log bytes and entries per round.
func raftSamples(bytes, entries []float64) []soakSample {
	out := make([]soakSample, len(bytes))
	for i := range bytes {
		out[i] = soakSample{Round: i + 1, Components: map[string]float64{"raft_log": bytes[i]}, RaftLogEntries: entries[i]}
	}
	return out
}

func TestSoakRaftLogJudgedOnEntries(t *testing.T) {
	const mb = 1 << 20
	tests := []struct {
		name    string
		bytes   []float64
		entries []float64
		bounds  soakRaftBounds
		bounded bool
		judged  string
		reason  string
	}{
		{
			// Bytes triple after round 1, which the byte test fails; the entries
			// stay within trailing + threshold.
			"entries within the bound, bytes above 1.10x",
			[]float64{10 * mb, 20 * mb, 30 * mb, 30 * mb},
			[]float64{500, 1200, 1500, 1500},
			soakRaftBounds{Threshold: 1024, Trailing: 512}, true, "entries", "",
		},
		{
			"entries over the bound",
			[]float64{10 * mb, 10 * mb, 10 * mb, 10 * mb},
			[]float64{500, 600, 700, 5000},
			soakRaftBounds{Threshold: 1024, Trailing: 512}, false, "entries", "raft log holds 5000 entries",
		},
		{
			// 10240 + 8192 = 18432, plus a largest step of 8000: 26432 is the limit.
			"default bounds when the manifest says 0",
			[]float64{10 * mb, 10 * mb, 10 * mb, 10 * mb},
			[]float64{2000, 10000, 18000, 18400},
			soakRaftBounds{}, true, "entries", "",
		},
		{
			"over the default bounds",
			[]float64{10 * mb, 10 * mb, 10 * mb, 10 * mb},
			[]float64{1, 1000, 2000, 30000},
			soakRaftBounds{}, false, "entries", "above trailing_logs 10240",
		},
		{
			"no entry counts falls back to the byte test (bounded)",
			[]float64{10 * mb, 10 * mb, 10 * mb, 10 * mb},
			[]float64{0, 0, 0, 0},
			soakRaftBounds{}, true, "", "",
		},
		{
			"no entry counts falls back to the byte test (growing)",
			[]float64{10 * mb, 20 * mb, 30 * mb, 40 * mb},
			[]float64{0, 0, 0, 0},
			soakRaftBounds{}, false, "", "final size is",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := soakVerdicts(raftSamples(tt.bytes, tt.entries), tt.bounds)
			if err != nil || len(got) != 1 {
				t.Fatalf("verdicts %v, err %v", got, err)
			}
			v := got[0]
			if v.Bounded != tt.bounded || v.JudgedOn != tt.judged {
				t.Errorf("bounded %v judged on %q (%s), want %v on %q", v.Bounded, v.JudgedOn, v.Reason, tt.bounded, tt.judged)
			}
			if !strings.Contains(v.Reason, tt.reason) {
				t.Errorf("reason %q lacks %q", v.Reason, tt.reason)
			}
			if v.First != tt.bytes[0] || v.Final != tt.bytes[len(tt.bytes)-1] {
				t.Errorf("byte figures lost: first %v final %v", v.First, v.Final)
			}
		})
	}
}
