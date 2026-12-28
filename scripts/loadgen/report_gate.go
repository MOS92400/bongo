package main

import (
	"flag"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// The minimum-sample rule of the agreement check and of report-compare. A
// percentile of 5 samples is the largest sample, and a difference of a few
// hundredths of a millisecond is which cores the scheduler gave a process, so
// a figure is gated only when it rests on enough samples in both reports and,
// for a latency, when the two values are at least a floor apart. The others
// are listed as informational, never dropped.

// Defaults of --gate-min-samples, --gate-min-latency-ms and --gate-min-bytes.
const (
	defaultGateMinSamples   = 100
	defaultGateMinLatencyMs = 0.1
	defaultGateMinBytes     = 1 << 20
)

// gateRule says which measured figures may fail a comparison. The zero rule
// gates every figure, which was the rule before the minimum existed.
type gateRule struct {
	// MinSamples is the count a figure needs in both reports to be gated.
	MinSamples float64
	// MinLatencyMs is the absolute difference a latency figure (a key ending
	// in _ms) outside the threshold needs to be gated.
	MinLatencyMs float64
	// MinBytes is the same floor for a total in bytes (a key ending in
	// _bytes). Per-message figures have no floor: a small one is a real
	// change multiplied by every message.
	MinBytes float64
	// SkipBucketEdges leaves bucket-edge figures out of the gate. Such a
	// figure can only take the value of a histogram's bucket bounds, which
	// are more than any useful threshold apart, so two runs either match
	// exactly or differ by a whole bucket.
	SkipBucketEdges bool
}

func defaultGateRule() gateRule {
	return gateRule{MinSamples: defaultGateMinSamples, MinLatencyMs: defaultGateMinLatencyMs,
		MinBytes: defaultGateMinBytes, SkipBucketEdges: true}
}

// addGateFlags registers the rule's flags on a subcommand's flag set.
func addGateFlags(fs *flag.FlagSet, r *gateRule, sub string) {
	*r = defaultGateRule()
	fs.Float64Var(&r.MinSamples, "gate-min-samples", defaultGateMinSamples,
		sub+": samples a figure needs in both reports (or runs) to be gated; a figure with fewer is reported as informational. Single-run figures (start times, idle memory and open files) have 1, so 1 gates them too")
	fs.Float64Var(&r.MinLatencyMs, "gate-min-latency-ms", defaultGateMinLatencyMs,
		sub+": absolute difference in milliseconds a latency figure outside the threshold needs to be gated; a smaller one is reported as informational (0 gates every difference)")
	fs.Float64Var(&r.MinBytes, "gate-min-bytes", defaultGateMinBytes,
		sub+": absolute difference in bytes a total in bytes outside the threshold needs to be gated; a smaller one is reported as informational (0 gates every difference)")
	fs.BoolVar(&r.SkipBucketEdges, "gate-skip-bucket-edges", true,
		sub+": report figures that are a histogram's bucket bound (the fsync p99) as informational; false gates them")
}

// check refuses a rule that cannot be applied.
func (r gateRule) check() error {
	for _, v := range []struct {
		name string
		val  float64
	}{{"--gate-min-samples", r.MinSamples}, {"--gate-min-latency-ms", r.MinLatencyMs}, {"--gate-min-bytes", r.MinBytes}} {
		if v.val < 0 || math.IsNaN(v.val) || math.IsInf(v.val, 0) {
			return fmt.Errorf("%s must be a non-negative number", v.name)
		}
	}
	return nil
}

func (r gateRule) String() string {
	s := fmt.Sprintf("a figure is gated with at least %s samples in both and, for a latency, a difference of at least %s ms, for a total in bytes at least %s bytes",
		fmtCount(r.MinSamples), fmtCount(r.MinLatencyMs), fmtCount(r.MinBytes))
	if r.SkipBucketEdges {
		s += "; a histogram's bucket bound is not gated"
	}
	return s
}

// sampleCounts names, for each measured figure, the key of the count it rests
// on, in the same report: a latency percentile its samples, a per-message
// figure its messages, a figure read from the sampler its samples. A "*" in
// the count takes the key's segment at the same place. The first pattern that
// matches wins. Start times and idle readings are one reading per run, so
// their count is 1. A disk figure is a total over the stored messages and
// rests on them. A test checks that every measured class has an entry.
var sampleCounts = []struct{ pattern, count string }{
	{"throughput.accepted_per_second", "throughput.accepted_messages"},
	{"smtp_latency.*", "smtp_latency.count"},
	{"delivery_delay.*", "delivery_delay.count"},
	{"search_lag.*", "search_lag.count"},
	{"clients.ops.*.*", "clients.ops.*.count"},
	{"server.wal_fsync_p50_upper_ms", "server.wal_fsync_count"},
	{"server.wal_fsync_p95_upper_ms", "server.wal_fsync_count"},
	{"server.wal_fsync_p99_upper_ms", "server.wal_fsync_count"},
	{"server.wal_fsync_p50_over_ms", "server.wal_fsync_count"},
	{"server.wal_fsync_p95_over_ms", "server.wal_fsync_count"},
	{"server.wal_fsync_p99_over_ms", "server.wal_fsync_count"},
	// The worst interval is a maximum over the sampler's intervals.
	{"server.wal_fsync_interval_p99_max_upper_ms", "server.samples"},
	{"server.wal_fsync_interval_p99_max_over_ms", "server.samples"},
	{"server.blob_bytes_growth", "throughput.accepted_messages"},
	{"server.blobs_growth", "throughput.accepted_messages"},
	{"server.*", "server.samples"},
	{"server.*.*", "server.samples"},
	{"delivery.*", "delivery.accepted_messages"},
	{"fetch.*.*", "fetch.*.count"},
	{"startup.*", "startup.count"},
	{"idle.*", "idle.count"},
	{"raft.*", "raft.messages"},
	{"raft_cost.*.*", "raft_cost.*.messages"},
	{"disk.*", "disk.messages"},
	{"disk.components.*.*", "disk.messages"},
}

// sampleCountKey returns the key of the count a measured key rests on, with
// the key's own prefix (a bench document's "figures."), or false when the
// table names none.
func sampleCountKey(key string) (string, bool) {
	prefix := ""
	if strings.HasPrefix(key, benchPrefix) {
		prefix, key = benchPrefix, strings.TrimPrefix(key, benchPrefix)
	}
	ks := strings.Split(key, ".")
	for _, s := range sampleCounts {
		if !patternMatches(s.pattern, key) {
			continue
		}
		cs := strings.Split(s.count, ".")
		for i, seg := range cs {
			if seg == "*" && i < len(ks) {
				cs[i] = ks[i]
			}
		}
		return prefix + strings.Join(cs, "."), true
	}
	return "", false
}

// sampleCountOf returns the count a key rests on in flat, or false when the
// report does not hold it (an older report): such a figure stays gated.
func sampleCountOf(key string, flat map[string]float64) (float64, bool) {
	ck, ok := sampleCountKey(key)
	if !ok {
		return 0, false
	}
	n, ok := flat[ck]
	return n, ok
}

// isLatencyKey says whether a key is a latency in milliseconds.
func isLatencyKey(key string) bool { return strings.HasSuffix(key, "_ms") }

// isBytesKey says whether a key is a total in bytes.
func isBytesKey(key string) bool { return strings.HasSuffix(key, "_bytes") }

// isBucketEdgeKey says whether a key is the upper bound of a histogram bucket.
func isBucketEdgeKey(key string) bool { return strings.HasSuffix(key, "_upper_ms") }

// informational returns why a measured row is not gated, or "" when it is.
// A count either report lacks keeps the figure gated, so an older report
// fails safe. A figure one report lacks stays gated (as missing) unless the
// report that has it holds fewer than the minimum: a figure that vanished
// after resting on many samples is a regression, one that rested on a single
// sample is not evidence of one.
func (g gateRule) informational(r metricRow) string {
	switch {
	case r.Base == nil && r.Cand == nil:
		return ""
	case r.Base == nil || r.Cand == nil:
		n := r.BaseN
		if r.Base == nil {
			n = r.CandN
		}
		if n != nil && *n < g.MinSamples {
			return fmt.Sprintf("not gated: %s samples, in one report only", fmtCount(*n))
		}
		return ""
	}
	if r.BaseN != nil && r.CandN != nil {
		if n := math.Min(*r.BaseN, *r.CandN); n < g.MinSamples {
			return fmt.Sprintf("not gated: %s samples", fmtCount(n))
		}
	}
	if g.SkipBucketEdges && isBucketEdgeKey(r.Name) {
		return "not gated: a histogram bucket bound"
	}
	if !r.Agree && isBytesKey(r.Name) {
		if d := math.Abs(*r.Cand - *r.Base); d < g.MinBytes {
			return fmt.Sprintf("under the size floor: %s bytes apart, floor %s bytes", fmtCount(d), fmtCount(g.MinBytes))
		}
	}
	if !r.Agree && isLatencyKey(r.Name) {
		// 1e-9 ms keeps 0.3 - 0.2 (0.09999...) at the floor, not under it.
		if d := math.Abs(*r.Cand - *r.Base); d+1e-9 < g.MinLatencyMs {
			return fmt.Sprintf("under the latency floor: %s ms apart, floor %s ms",
				strconv.FormatFloat(d, 'g', 3, 64), strconv.FormatFloat(g.MinLatencyMs, 'f', -1, 64))
		}
	}
	return ""
}

func fmtCount(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }

// fmtSamples shows both counts of a row.
func fmtSamples(r metricRow) string {
	return fmtVal(r.BaseN) + " / " + fmtVal(r.CandN)
}
