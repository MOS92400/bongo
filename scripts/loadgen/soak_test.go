package main

import (
	"slices"
	"strings"
	"testing"
)

func samplesOf(component string, sizes ...float64) []soakSample {
	var out []soakSample
	for i, s := range sizes {
		out = append(out, soakSample{Round: i + 1, Components: map[string]float64{component: s}})
	}
	return out
}

func TestSoakVerdicts(t *testing.T) {
	const mb = 1 << 20
	tests := []struct {
		name    string
		sizes   []float64
		bounded bool
		reason  string
	}{
		{"flat", []float64{10 * mb, 10 * mb, 10 * mb, 10 * mb, 10 * mb}, true, ""},
		{"falls back to steady state", []float64{20 * mb, 14 * mb, 11 * mb, 10 * mb, 10 * mb}, true, ""},
		{"within the final ratio", []float64{10 * mb, 10.5 * mb, 10.8 * mb, 10.9 * mb, 10.95 * mb}, true, ""},
		{"grows without bound", []float64{10 * mb, 12 * mb, 14 * mb, 16 * mb, 18 * mb}, false, "final size is"},
		{"slow climb at the end", []float64{10 * mb, 10.2 * mb, 10.4 * mb, 10.1 * mb, 10.9 * mb}, false, "still growing"},
		{"too small for a ratio", []float64{1000, 9000, 2000, 30000, 4000}, true, "below"},
		{"zero baseline above the floor", []float64{0, 5 * mb, 5 * mb, 5 * mb, 5 * mb}, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := soakVerdicts(samplesOf("pebble", tt.sizes...), soakRaftBounds{})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 {
				t.Fatalf("%d verdicts", len(got))
			}
			if got[0].Bounded != tt.bounded {
				t.Errorf("bounded = %v (%s), want %v", got[0].Bounded, got[0].Reason, tt.bounded)
			}
			if !strings.Contains(got[0].Reason, tt.reason) {
				t.Errorf("reason %q lacks %q", got[0].Reason, tt.reason)
			}
		})
	}
}

func TestSoakVerdictFields(t *testing.T) {
	const mb = 1 << 20
	s := samplesOf("blobs", 10*mb, 30*mb, 12*mb, 10*mb)
	got, err := soakVerdicts(s, soakRaftBounds{})
	if err != nil {
		t.Fatal(err)
	}
	v := got[0]
	if v.Peak != 30*mb || v.First != 10*mb || v.Final != 10*mb {
		t.Errorf("peak/first/final = %v/%v/%v", v.Peak, v.First, v.Final)
	}
	if v.FinalRatio != 1 {
		t.Errorf("final ratio = %v, want 1", v.FinalRatio)
	}
}

func TestSoakVerdictMissingComponent(t *testing.T) {
	s := samplesOf("blobs", 1<<20, 1<<20, 1<<20)
	s[1].Components = map[string]float64{"pebble": 1 << 20}
	got, err := soakVerdicts(s, soakRaftBounds{})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range got {
		if v.Component == "blobs" && (v.Bounded || !strings.Contains(v.Reason, "not reported")) {
			t.Errorf("a component missing from a round must not pass: %+v", v)
		}
	}
}

func TestSoakVerdictsOrderAndErrors(t *testing.T) {
	s := samplesOf("search", 1, 1, 1)
	for i := range s {
		s[i].Components["pebble"] = 1
		s[i].Components["zzz"] = 1
	}
	got, err := soakVerdicts(s, soakRaftBounds{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range got {
		names = append(names, v.Component)
	}
	if want := []string{"pebble", "search", "zzz"}; !slices.Equal(names, want) {
		t.Errorf("order %v, want %v", names, want)
	}
	if _, err := soakVerdicts(samplesOf("pebble", 1, 2), soakRaftBounds{}); err == nil {
		t.Error("two rounds gave a verdict")
	}
}

func TestPlanSoakRounds(t *testing.T) {
	plan, err := planSoakRounds(20, 5, 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 5 {
		t.Fatalf("%d rounds", len(plan))
	}
	touched := map[int]int{}
	for i, r := range plan {
		if r.Round != i+1 {
			t.Errorf("round %d numbered %d", i+1, r.Round)
		}
		want := 10
		if r.Round == 1 {
			want = 20
		}
		if len(r.Accounts) != want {
			t.Errorf("round %d works on %d accounts, want %d", r.Round, len(r.Accounts), want)
		}
		if !slices.IsSorted(r.Accounts) || len(slices.Compact(slices.Clone(r.Accounts))) != len(r.Accounts) {
			t.Errorf("round %d accounts not unique and ordered: %v", r.Round, r.Accounts)
		}
		for _, a := range r.Accounts {
			if a < 0 || a >= 20 {
				t.Errorf("account %d out of range", a)
			}
			touched[a]++
		}
		if r.MoveEvery != 2 || r.ExpungeEvery != 4 || !r.RefillINBOX || !r.EmptyArchive || r.RefillArchive != 12 {
			t.Errorf("round %d does not move, expunge, empty and refill: %+v", r.Round, r)
		}
	}
	if len(touched) != 20 {
		t.Errorf("only %d of 20 accounts were ever worked on", len(touched))
	}
	// The rotation makes consecutive half rounds differ.
	if slices.Equal(plan[1].Accounts, plan[2].Accounts) {
		t.Error("rounds 2 and 3 work on the same accounts")
	}
}

func TestPlanSoakRoundsRefuses(t *testing.T) {
	tests := []struct{ accounts, rounds, per int }{{1, 5, 25}, {20, 2, 25}, {20, 5, 3}}
	for _, tt := range tests {
		if _, err := planSoakRounds(tt.accounts, tt.rounds, tt.per); err == nil {
			t.Errorf("%+v accepted", tt)
		}
	}
}

func TestSoakLevelled(t *testing.T) {
	const mb = 1 << 20
	tests := []struct {
		name  string
		sizes []float64
		want  bool
	}{
		{"fills then flat", []float64{1 * mb, 8 * mb, 11.5 * mb, 11.9 * mb, 11.6 * mb}, true},
		{"still climbing", []float64{1 * mb, 8 * mb, 10 * mb, 11.5 * mb, 12.9 * mb}, false},
		{"sawtooth wider than the band", []float64{5 * mb, 1.6 * mb, 1.3 * mb, 1.8 * mb}, false},
		{"tiny", []float64{100, 9000, 200}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := samplesOf("pebble", tt.sizes...)
			if got := levelled(s[len(s)-3:], "pebble"); got != tt.want {
				t.Errorf("levelled = %v, want %v", got, tt.want)
			}
		})
	}
	s := samplesOf("pebble", 1<<20, 1<<20, 1<<20)
	s[2].Components = map[string]float64{}
	if levelled(s, "pebble") {
		t.Error("a component missing from a round was levelled")
	}
}
