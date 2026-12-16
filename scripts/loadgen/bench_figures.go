package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// This file is the arithmetic of the baseline benchmark, kept free of I/O so
// the tests can pin it. A figure that cannot be computed (a division by zero,
// a counter that went backwards, a missing input) is nil with a reason, never
// NaN, Inf, a negative count or an invented zero.

// benchExtras are the figures the benchmark adds to the load sections of a
// report. Every number is a pointer: nil means "not measured", and the run
// says why in its not_measured map.
type benchExtras struct {
	Delivery *deliveryFigures         `json:"delivery,omitempty"`
	Fetch    map[string]*fetchFigures `json:"fetch,omitempty"`
	Startup  *startupFigures          `json:"startup,omitempty"`
	Idle     *idleFigures             `json:"idle,omitempty"`
	Raft     *raftFigures             `json:"raft,omitempty"`
	RaftCost *raftCostFigures         `json:"raft_cost,omitempty"`
	Disk     *diskFigures             `json:"disk,omitempty"`
}

// deliveryFigures describe delivery with the index keeping up: messages the
// server accepted over the time from the first send until its delivery queue
// and its search backlog were both empty.
type deliveryFigures struct {
	AcceptedMessages   int64    `json:"accepted_messages"`
	WindowSeconds      float64  `json:"window_seconds"`
	DeliveredPerSecond *float64 `json:"delivered_per_second,omitempty"`
	// DrainSeconds is the part of the window after the last message was
	// accepted: how long the server needed to catch up.
	DrainSeconds float64 `json:"drain_seconds"`
	// IndexLag is the search index lag read from /metrics right after the
	// drain wait, as text ("backlog=0 oldest_pending_seconds=0
	// catchup_users=0"): a reading to look at, not a figure to compare. Absent
	// when the server does not expose the gauges.
	IndexLag string `json:"index_lag_at_end,omitempty"`
}

// indexLagOf formats the search lag gauges of one scrape, or "" when the
// server does not expose them.
func indexLagOf(rec sampleRecord) string {
	if rec.SearchBacklog == nil && rec.SearchOldest == nil && rec.SearchCatchup == nil {
		return ""
	}
	v := func(p *float64) float64 {
		if p == nil {
			return 0
		}
		return *p
	}
	return fmt.Sprintf("backlog=%g oldest_pending_seconds=%g catchup_users=%g",
		v(rec.SearchBacklog), v(rec.SearchOldest), v(rec.SearchCatchup))
}

// fetchFigures are exact percentiles of repeated UID FETCH of one known
// message, from the raw samples (not a histogram).
type fetchFigures struct {
	Count int64    `json:"count"`
	P50Ms *float64 `json:"p50_ms,omitempty"`
	P99Ms *float64 `json:"p99_ms,omitempty"`
	MaxMs *float64 `json:"max_ms,omitempty"`
}

// startupFigures are one timed start of each kind per run, so Count is 1:
// the sample count the gate rule reads (report_gate.go).
type startupFigures struct {
	Count     int64    `json:"count"`
	CleanMs   *float64 `json:"clean_ms,omitempty"`
	RebuildMs *float64 `json:"rebuild_ms,omitempty"`
}

// idleFigures are read once a server is ready and has been left alone for the
// settle time: the unprefixed pair after the rebuild start, the clean pair
// after the clean start that precedes the load. Each is one reading per run,
// so Count is 1.
type idleFigures struct {
	Count                    int64    `json:"count"`
	ResidentMemoryBytes      *float64 `json:"resident_memory_bytes,omitempty"`
	OpenFDs                  *float64 `json:"open_fds,omitempty"`
	CleanResidentMemoryBytes *float64 `json:"clean_resident_memory_bytes,omitempty"`
	CleanOpenFDs             *float64 `json:"clean_open_fds,omitempty"`
}

// raftFigures are per accepted message of the load; Messages is that count.
type raftFigures struct {
	Messages             int64    `json:"messages"`
	WritesPerMessage     *float64 `json:"writes_per_message,omitempty"`
	FSMAppliesPerMessage *float64 `json:"fsm_applies_per_message,omitempty"`
	FsyncsPerMessage     *float64 `json:"fsyncs_per_message,omitempty"`
}

// raftCostFigures are the cost of one delivered message on a quiet server,
// from a pass that sends one message at a time after the main load has
// drained. Single is one recipient; Multi is Recipients distinct recipients.
type raftCostFigures struct {
	Single *costFigures `json:"single,omitempty"`
	Multi  *costFigures `json:"multi,omitempty"`
}

// costFigures are growths of cumulative counters over a pass, divided by the
// messages the server accepted in it. The SQLite figure counts
// UserIndex.IndexMail commits only (a delivery's header and preview writes are
// further commits, not counted); the Bleve figure counts Index calls, which
// scorch persists asynchronously and may batch. Neither is an fsync count.
type costFigures struct {
	Messages               int64    `json:"messages"`
	Recipients             int      `json:"recipients"`
	WritesPerMessage       *float64 `json:"writes_per_message,omitempty"`
	FSMAppliesPerMessage   *float64 `json:"fsm_applies_per_message,omitempty"`
	WALFsyncsPerMessage    *float64 `json:"wal_fsyncs_per_message,omitempty"`
	SQLiteCommitsPerMsg    *float64 `json:"sqlite_commits_per_message,omitempty"`
	BleveBatchesPerMessage *float64 `json:"bleve_batches_per_message,omitempty"`
	WritesPerRecipient     *float64 `json:"writes_per_recipient,omitempty"`
	WALFsyncsPerRecipient  *float64 `json:"wal_fsyncs_per_recipient,omitempty"`
}

// costFiguresOf is the arithmetic of one cost pass: the counters before and
// after, the messages accepted and the recipients on each. A counter that went
// backwards, a missing series or no accepted message give nil, and the reason
// is added to why under prefix.name.
func costFiguresOf(prefix string, s0, s1 sampleRecord, accepted int64, recipients int, why map[string]string) *costFigures {
	c := &costFigures{Messages: accepted, Recipients: recipients}
	note := func(name, reason string) {
		if reason != "" {
			why[prefix+"."+name] = reason
		}
	}
	var r string
	c.WritesPerMessage, r = perMessage(s0.RaftApplyCount, s1.RaftApplyCount, accepted)
	note("writes_per_message", r)
	c.FSMAppliesPerMessage, r = perMessage(s0.FSMApplyCount, s1.FSMApplyCount, accepted)
	note("fsm_applies_per_message", r)
	var f0, f1 *float64
	if s0.Fsync != nil {
		f0 = fp1(float64(s0.Fsync.Count))
	}
	if s1.Fsync != nil {
		f1 = fp1(float64(s1.Fsync.Count))
	}
	c.WALFsyncsPerMessage, r = perMessage(f0, f1, accepted)
	note("wal_fsyncs_per_message", r)
	c.SQLiteCommitsPerMsg, r = perMessage(s0.SQLiteCommits, s1.SQLiteCommits, accepted)
	note("sqlite_commits_per_message", r)
	c.BleveBatchesPerMessage, r = perMessage(s0.BleveBatches, s1.BleveBatches, accepted)
	note("bleve_batches_per_message", r)
	if recipients > 0 {
		c.WritesPerRecipient = dividedBy(c.WritesPerMessage, recipients)
		c.WALFsyncsPerRecipient = dividedBy(c.WALFsyncsPerMessage, recipients)
	}
	return c
}

func dividedBy(v *float64, n int) *float64 {
	if v == nil || n <= 0 {
		return nil
	}
	r := *v / float64(n)
	return &r
}

type diskComponent struct {
	AllocatedBytes int64 `json:"allocated_bytes"`
	Files          int64 `json:"files"`
}

// diskFigures are the walk of the benchmark's own data directory after a
// clean stop. They include the fixed cost of an empty node, which the shape
// study in docs/storage.md separates out.
type diskFigures struct {
	Messages             int64                     `json:"messages"`
	RawSeededBytes       int64                     `json:"raw_seeded_bytes"`
	TotalAllocatedBytes  int64                     `json:"total_allocated_bytes"`
	TotalApparentBytes   int64                     `json:"total_apparent_bytes"`
	Files                int64                     `json:"files"`
	Inodes               int64                     `json:"inodes"`
	AllocatedBytesPerMsg *float64                  `json:"allocated_bytes_per_message,omitempty"`
	ApparentBytesPerMsg  *float64                  `json:"apparent_bytes_per_message,omitempty"`
	RatioToRaw           *float64                  `json:"ratio_to_raw,omitempty"`
	Components           map[string]*diskComponent `json:"components,omitempty"`
}

// deliveredPerSecond is accepted messages over the window start to end. It is
// nil for a window that is not positive, and 0 only when nothing was accepted.
func deliveredPerSecond(accepted int64, start, end time.Time) *float64 {
	secs := end.Sub(start).Seconds()
	if accepted < 0 || secs <= 0 || math.IsNaN(secs) {
		return nil
	}
	v := float64(accepted) / secs
	return &v
}

// perMessage is the growth of a cumulative counter between two scrapes of one
// process, divided by the messages delivered in that window. A counter that
// went backwards (a restart reset it), a missing scrape or no delivered
// message give nil and the reason.
func perMessage(before, after *float64, delivered int64) (*float64, string) {
	switch {
	case before == nil || after == nil:
		return nil, "the series was not exposed"
	case *after < *before:
		return nil, "the counter went backwards (the server restarted)"
	case delivered <= 0:
		return nil, "no message was delivered in the window"
	}
	v := (*after - *before) / float64(delivered)
	return &v, ""
}

// medianOf is the median of v; with an even count it is the mean of the two
// middle values, so two runs give their mean. It is NaN for an empty slice,
// which callers never pass.
func medianOf(v []float64) float64 {
	if len(v) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if n := len(s); n%2 == 1 {
		return s[n/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// medianFlat returns the median of every key over the runs, and the keys that
// not every run holds. A key held by some runs only still gets a median of
// those, and is listed so the report can say so.
func medianFlat(runs []map[string]float64) (map[string]float64, []string) {
	vals := map[string][]float64{}
	for _, r := range runs {
		for k, v := range r {
			vals[k] = append(vals[k], v)
		}
	}
	out := make(map[string]float64, len(vals))
	var partial []string
	for k, v := range vals {
		out[k] = medianOf(v)
		if len(v) != len(runs) {
			partial = append(partial, k)
		}
	}
	sort.Strings(partial)
	return out, partial
}

// nestFlat turns dotted keys into the nested object they were flattened from.
func nestFlat(flat map[string]float64) map[string]any {
	root := map[string]any{}
	for k, v := range flat {
		parts := strings.Split(k, ".")
		m := root
		for _, p := range parts[:len(parts)-1] {
			next, ok := m[p].(map[string]any)
			if !ok {
				next = map[string]any{}
				m[p] = next
			}
			m = next
		}
		m[parts[len(parts)-1]] = v
	}
	return root
}

// benchAgreement is whether the runs of one benchmark agree.
type benchAgreement struct {
	RunsAgree        bool     `json:"runs_agree"`
	ThresholdPercent float64  `json:"threshold_percent"`
	MinSamples       float64  `json:"min_samples"`
	MinLatencyMs     float64  `json:"min_latency_ms"`
	Runs             int      `json:"runs"`
	Disagree         []string `json:"disagree,omitempty"`
	// Informational are the figures the gate rule does not gate in some pair
	// of runs, with the reason; they never make the runs disagree.
	Informational []agreementNote `json:"informational,omitempty"`
	Summary       string          `json:"summary"`
}

// agreementNote is one figure the agreement check did not gate.
type agreementNote struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
	// Agree is whether every pair of runs was within the threshold anyway.
	Agree bool `json:"agree"`
}

// checkAgreement compares every pair of runs with the compare rules (a figure
// agrees within threshold percent; 0 against 0 agrees; 0 against anything
// else, or a figure one run lacks, does not) and lists each gated figure that
// disagrees in some pair. Bookkeeping is not judged. A figure the gate rule
// does not gate (too few samples, or a latency difference under the floor)
// is listed as informational instead. One run cannot disagree with itself,
// but the summary says nothing was checked.
func checkAgreement(runs []map[string]float64, threshold float64, rule gateRule) benchAgreement {
	a := benchAgreement{RunsAgree: true, ThresholdPercent: threshold, MinSamples: rule.MinSamples, MinLatencyMs: rule.MinLatencyMs, Runs: len(runs)}
	if len(runs) < 2 {
		a.Summary = "one run: agreement was not checked"
		return a
	}
	bad := map[string]bool{}
	info := map[string]*agreementNote{}
	for i := range runs {
		for j := i + 1; j < len(runs); j++ {
			cmp := compareReportsRule(runs[i], runs[j], threshold, rule)
			for _, r := range cmp.Measured {
				if !r.Agree {
					bad[r.Name] = true
				}
			}
			for _, r := range cmp.Errors {
				if !r.Agree {
					bad[r.Name] = true
				}
			}
			for _, r := range cmp.Informational {
				n, ok := info[r.Name]
				if !ok {
					n = &agreementNote{Name: r.Name, Reason: r.Informational, Agree: true}
					info[r.Name] = n
				}
				if !r.Agree {
					n.Agree = false
					// The reason of a pair that differed says why it is not gated.
					n.Reason = r.Informational
				}
			}
		}
	}
	for k := range bad {
		a.Disagree = append(a.Disagree, k)
	}
	sort.Strings(a.Disagree)
	for k, n := range info {
		if !bad[k] {
			a.Informational = append(a.Informational, *n)
		}
	}
	sort.Slice(a.Informational, func(i, j int) bool { return a.Informational[i].Name < a.Informational[j].Name })
	a.RunsAgree = len(a.Disagree) == 0
	if a.RunsAgree {
		a.Summary = fmt.Sprintf("the %d runs agree within %.4g%% on every gated figure", len(runs), threshold)
	} else {
		a.Summary = fmt.Sprintf("runs do not agree on: %s", strings.Join(a.Disagree, ", "))
	}
	if len(a.Informational) > 0 {
		differ := 0
		for _, n := range a.Informational {
			if !n.Agree {
				differ++
			}
		}
		a.Summary += fmt.Sprintf("; %d figures not gated (%s), %d of them outside the threshold, listed as informational",
			len(a.Informational), rule, differ)
	}
	return a
}

// diskFiguresOf derives the disk section from a walk of the data directory.
func diskFiguresOf(w *walkResult, messages, rawBytes int64) *diskFigures {
	d := &diskFigures{
		Messages: messages, RawSeededBytes: rawBytes,
		TotalAllocatedBytes: w.Total.Allocated, TotalApparentBytes: w.Total.Apparent,
		Files: w.Total.Files, Inodes: w.Total.Inodes(),
		AllocatedBytesPerMsg: perItem(w.Total.Allocated, messages),
		ApparentBytesPerMsg:  perItem(w.Total.Apparent, messages),
		RatioToRaw:           ratio(w.Total.Allocated, rawBytes),
		Components:           map[string]*diskComponent{},
	}
	for _, cls := range storageClasses {
		m := w.class(cls)
		d.Components[cls] = &diskComponent{AllocatedBytes: m.Allocated, Files: m.Files}
	}
	return d
}

// blockPercentileFigures builds a fetch figure from latencies in milliseconds
// taken in blocks of equal size, in order: p50 and p99 are the median of the
// blocks' own p50 and p99, so one block disturbed by background work on the
// server (a compaction, a merge, a garbage collection) does not move the
// figure the way it moves a p99 over every sample. Count and max are over all
// samples. With one block, or fewer samples than blocks, it is
// percentileFigures.
func blockPercentileFigures(ms []float64, blocks int) *fetchFigures {
	if blocks <= 1 || len(ms) < blocks {
		return percentileFigures(ms)
	}
	size := len(ms) / blocks
	var p50s, p99s []float64
	for b := range blocks {
		f := percentileFigures(ms[b*size : (b+1)*size])
		p50s = append(p50s, *f.P50Ms)
		p99s = append(p99s, *f.P99Ms)
	}
	all := percentileFigures(ms)
	p50, _ := percentile(p50s, 0.50)
	p99, _ := percentile(p99s, 0.50)
	all.P50Ms, all.P99Ms = &p50, &p99
	return all
}

// percentileFigures builds a fetch figure from latencies in milliseconds.
func percentileFigures(ms []float64) *fetchFigures {
	f := &fetchFigures{Count: int64(len(ms))}
	if v, ok := percentile(ms, 0.50); ok {
		f.P50Ms = &v
	}
	if v, ok := percentile(ms, 0.99); ok {
		f.P99Ms = &v
	}
	if len(ms) > 0 {
		m := ms[0]
		for _, v := range ms {
			m = math.Max(m, v)
		}
		f.MaxMs = &m
	}
	return f
}
