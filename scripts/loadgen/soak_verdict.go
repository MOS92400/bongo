package main

import (
	"fmt"
	"slices"
	"sort"
)

// The soak's components, in report order. They are the component labels of
// the server's bongo_disk_bytes.
var soakComponents = []string{"pebble", "blobs", "sqlite", "search", "raft_log", "raft_snapshots", "spool"}

// Verdict limits. All are ratios: a wall-clock or absolute bound would hold on
// one machine and fail on another.
const (
	// soakMaxFinalRatio is how far the final size may stand above the size
	// after the first round.
	soakMaxFinalRatio = 1.10
	// soakMaxLastGrowth is how far the final size may stand above the one
	// before it. A component still climbing at the end is not at steady state
	// even if the climb is small.
	soakMaxLastGrowth = 1.05
	// soakLevelBand is how far apart the largest and smallest of the last
	// three rounds may be for a component to count as levelled.
	soakLevelBand = 1.10
	// soakFloorBytes is the size below which a component is too small for a
	// ratio to mean anything (a few filesystem blocks).
	soakFloorBytes = 64 << 10
)

// soakSample is one round's figures, per component, in bytes.
type soakSample struct {
	Round      int                `json:"round"`
	Components map[string]float64 `json:"components"`
	// External is the same figures from a walk of the data directory, for the
	// cross-check. Components the walk cannot tell apart are absent.
	External map[string]float64 `json:"external,omitempty"`
	// RaftLogEntries is the number of Raft log entries on the node.
	RaftLogEntries float64 `json:"raft_log_entries"`
	// SnapshotsOnDisk is the number of finished Raft snapshots in the data directory.
	SnapshotsOnDisk int `json:"snapshots_on_disk"`
	// PebbleParts is the whole data Pebble (Raft log included) split by part,
	// from bongo_pebble_disk_bytes in the same scrape: tables, tables_obsolete,
	// wal, wal_obsolete and other. Absent from a server that predates it.
	PebbleParts map[string]float64 `json:"pebble_parts,omitempty"`
	// PebbleWALFiles is bongo_pebble_wal_files: live and obsolete log files.
	PebbleWALFiles map[string]float64 `json:"pebble_wal_files,omitempty"`
	// PebbleFlushes is bongo_pebble_flushes_total: memtable flushes since the
	// server started.
	PebbleFlushes *float64 `json:"pebble_flushes,omitempty"`
	// SnapshotParts is the finished snapshots' contents by kind (tables, wal,
	// other), in bytes as the tar headers give them, read by the soak itself.
	SnapshotParts map[string]float64 `json:"snapshot_parts,omitempty"`
}

// soakVerdict is the outcome for one component.
type soakVerdict struct {
	Component string  `json:"component"`
	First     float64 `json:"after_round_1_bytes"`
	Final     float64 `json:"final_bytes"`
	Peak      float64 `json:"peak_bytes"`
	// FinalRatio is final over after-round-1; LastGrowth is final over the
	// round before it. Both are 0 when the component is below the floor.
	FinalRatio float64 `json:"final_over_round_1"`
	LastGrowth float64 `json:"final_over_previous"`
	Bounded    bool    `json:"bounded"`
	// Levelled says the last three rounds lie within soakLevelBand of each
	// other. A component that fills to a flush or a compaction and then falls
	// back is levelled and can still fail the round-1 test when round 1 was
	// taken while it was filling; the report shows both so the reader can tell.
	Levelled bool   `json:"levelled_last_3_rounds"`
	Reason   string `json:"reason,omitempty"`

	// JudgedOn is "parts" when pebble or raft_snapshots was judged on its
	// parts (soakPebbleVerdict): FinalRatio, LastGrowth and Levelled are then
	// about the data, from BaselineRound, LastGrowth is over the largest
	// earlier round from BaselineRound rather than the one before, and First
	// and Final stay the totals.
	JudgedOn      string  `json:"judged_on,omitempty"`
	BaselineRound int     `json:"baseline_round,omitempty"`
	DataFirst     float64 `json:"data_after_baseline_bytes,omitempty"`
	DataFinal     float64 `json:"data_final_bytes,omitempty"`
	WALPeak       float64 `json:"wal_peak_bytes,omitempty"`
}

// The server's Raft log defaults, used when the manifest records 0 for a
// bound (the server's own default was in force).
const (
	// soakDefaultSnapshotThreshold is cluster.raft.snapshot_threshold's
	// default (internal/config).
	soakDefaultSnapshotThreshold = 8192
	// soakDefaultTrailingLogs is hashicorp/raft's default TrailingLogs, which
	// the server keeps when cluster.raft.trailing_logs is 0.
	soakDefaultTrailingLogs = 10240
)

// soakRaftBounds are the Raft settings the server ran with. A zero field
// means the server default.
type soakRaftBounds struct {
	Threshold, Trailing int
}

// soakVerdicts judges every component that appears in the samples. It needs
// at least three rounds: a round-1 figure, a previous one and a final one.
func soakVerdicts(samples []soakSample, raft soakRaftBounds) ([]soakVerdict, error) {
	if len(samples) < 3 {
		return nil, fmt.Errorf("a verdict needs at least 3 rounds, got %d", len(samples))
	}
	seen := map[string]bool{}
	for _, s := range samples {
		for c := range s.Components {
			seen[c] = true
		}
	}
	var names []string
	for _, c := range soakComponents {
		if seen[c] {
			names = append(names, c)
			delete(seen, c)
		}
	}
	rest := make([]string, 0, len(seen))
	for c := range seen {
		rest = append(rest, c)
	}
	sort.Strings(rest)
	names = append(names, rest...)

	out := make([]soakVerdict, 0, len(names))
	for _, c := range names {
		if v, ok := soakPebbleVerdict(samples, c); ok {
			out = append(out, v)
			continue
		}
		if v, ok := soakRaftLogVerdict(samples, raft); ok && c == "raft_log" {
			out = append(out, v)
			continue
		}
		v := soakVerdict{Component: c}
		first, okFirst := samples[0].Components[c]
		prev, okPrev := samples[len(samples)-2].Components[c]
		final, okFinal := samples[len(samples)-1].Components[c]
		for _, s := range samples {
			v.Peak = max(v.Peak, s.Components[c])
		}
		v.First, v.Final = first, final
		v.Levelled = levelled(samples[len(samples)-3:], c)
		switch {
		case !okFirst || !okPrev || !okFinal:
			v.Reason = "not reported in every round"
		case max(first, prev, final) < soakFloorBytes:
			v.Bounded = true
			v.Reason = "below the size at which a ratio means anything"
		default:
			v.FinalRatio = soakRatio(final, first)
			v.LastGrowth = soakRatio(final, prev)
			switch {
			case v.FinalRatio > soakMaxFinalRatio:
				v.Reason = fmt.Sprintf("final size is %.2fx the size after round 1 (limit %.2fx)", v.FinalRatio, soakMaxFinalRatio)
			case v.LastGrowth > soakMaxLastGrowth:
				v.Reason = fmt.Sprintf("still growing: final size is %.2fx the round before (limit %.2fx)", v.LastGrowth, soakMaxLastGrowth)
			default:
				v.Bounded = true
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// soakRaftLogVerdict judges raft_log on its entry count, not its bytes. A
// snapshot trims the log to trailing_logs entries, and the log then grows by
// the writes that arrive before the next snapshot, so the entry count is
// bounded by trailing + threshold plus the writes of one snapshot interval. The
// bytes are no test of that: the log's size after round 1 depends on where in
// that cycle round 1 ended, so a plain byte ratio fails a bounded log.
//
// The soak cannot see the writes per snapshot interval, so the slack is the
// largest rise in the entry count between two consecutive rounds other than
// the round being judged, which is data-derived (a round spans at least one
// interval of writes). ok is false when there are no entry counts in any round (a server
// that predates the metric); the caller then applies the byte test.
func soakRaftLogVerdict(samples []soakSample, raft soakRaftBounds) (soakVerdict, bool) {
	haveEntries := false
	for _, s := range samples {
		if s.RaftLogEntries > 0 {
			haveEntries = true
		}
	}
	if !haveEntries {
		return soakVerdict{}, false
	}
	threshold, trailing := raft.Threshold, raft.Trailing
	if threshold <= 0 {
		threshold = soakDefaultSnapshotThreshold
	}
	if trailing <= 0 {
		trailing = soakDefaultTrailingLogs
	}
	v := soakVerdict{Component: "raft_log", JudgedOn: "entries"}
	steps := make([]float64, len(samples))
	for i, s := range samples {
		v.Peak = max(v.Peak, s.Components["raft_log"])
		if i > 0 {
			steps[i] = s.RaftLogEntries - samples[i-1].RaftLogEntries
		}
	}
	v.First, v.Final = samples[0].Components["raft_log"], samples[len(samples)-1].Components["raft_log"]
	v.Levelled = levelled(samples[len(samples)-3:], "raft_log")
	for i, s := range samples {
		// A round's own rise is left out of its slack: a log that jumps in one
		// round must not excuse itself.
		slack := 0.0
		for j := 1; j < len(steps); j++ {
			if j != i {
				slack = max(slack, steps[j])
			}
		}
		if s.RaftLogEntries > float64(trailing+threshold)+slack {
			v.Reason = fmt.Sprintf("round %d: raft log holds %.0f entries, above trailing_logs %d + snapshot_threshold %d + one round's writes %.0f",
				s.Round, s.RaftLogEntries, trailing, threshold, slack)
			return v, true
		}
	}
	v.Bounded = true
	return v, true
}

// levelled reports whether the component is present in every given round and
// its largest figure is within soakLevelBand of its smallest. Figures below the
// floor count as levelled.
func levelled(rounds []soakSample, c string) bool {
	vals := make([]float64, 0, len(rounds))
	for _, s := range rounds {
		v, ok := s.Components[c]
		if !ok {
			return false
		}
		vals = append(vals, v)
	}
	return levelledValues(vals)
}

// Pebble's write-ahead log is bounded by its configuration, not by the data:
// a memtable rotates to a new log when it reaches MemTableSize, at most
// MemTableStopWritesThreshold memtables wait for a flush before writes stall,
// and a flushed log is kept for reuse (up to MemTableStopWritesThreshold+1 of
// them, Pebble's log recycler) or deleted. Bongo sets neither option, so these
// are Pebble v1's defaults (4 MiB, 2).
const (
	pebbleMemTableSize        = 4 << 20
	pebbleStopWritesThreshold = 2
	// soakMaxWALFiles is the live logs (one per memtable, the mutable one and
	// those waiting for a flush) plus the recycled ones.
	soakMaxWALFiles = 2 * (pebbleStopWritesThreshold + 1)
	// soakMaxWALBytes allows each of those files a memtable plus 10% for
	// record framing.
	soakMaxWALBytes = soakMaxWALFiles * pebbleMemTableSize * 11 / 10
	// soakMaxSnapshots is what raft's file snapshot store retains.
	soakMaxSnapshots = 2
)

// soakPebbleVerdict judges pebble and raft_snapshots by their parts when the
// server published them in every round; ok is false otherwise and the caller
// applies the plain test.
//
// The plain test compares a total with its size after round 1. For Pebble that
// total holds the write-ahead log, live and kept for reuse, which climbs with
// every write until a memtable flush and then does not fall, because the
// closed log is kept for reuse. A round 1 taken before a flush is therefore no
// baseline. The parts split the two:
//   - the log (wal + wal_obsolete) must stay within soakMaxWALFiles files and
//     soakMaxWALBytes in every round, the bound its configuration sets;
//   - the data (tables + tables_obsolete + other, less the Raft log, which is
//     bounded by its entry count) takes the plain ratio test, with the first
//     round that has more flushes than round 1 as the baseline, when what the
//     soak wrote has reached the tables. A run with no such flush, or fewer
//     than three rounds from that baseline, is not judged and does not pass.
//
// raft_snapshots is a tarred checkpoint of the same Pebble: tables, the live
// logs (copied) and the manifest. It is judged the same way per snapshot from
// the tar headers: its log against soakMaxWALBytes, tables and the rest by the
// ratio test from the same baseline, and at most soakMaxSnapshots on disk.
func soakPebbleVerdict(samples []soakSample, c string) (soakVerdict, bool) {
	if c != "pebble" && c != "raft_snapshots" {
		return soakVerdict{}, false
	}
	for _, s := range samples {
		if s.PebbleParts == nil || s.PebbleFlushes == nil || (c == "raft_snapshots" && s.SnapshotParts == nil) {
			return soakVerdict{}, false
		}
	}
	v := soakVerdict{Component: c, JudgedOn: "parts"}
	data := make([]float64, len(samples))
	for i, s := range samples {
		v.Peak = max(v.Peak, s.Components[c])
		switch c {
		case "pebble":
			p := s.PebbleParts
			data[i] = max(p["tables"]+p["tables_obsolete"]+p["other"]-s.Components["raft_log"], 0)
			wal := p["wal"] + p["wal_obsolete"]
			files := s.PebbleWALFiles["live"] + s.PebbleWALFiles["obsolete"]
			v.WALPeak = max(v.WALPeak, wal)
			if v.Reason == "" && (wal > soakMaxWALBytes || files > soakMaxWALFiles) {
				v.Reason = fmt.Sprintf("round %d: write-ahead log %.2f MiB in %.0f files, above its bound of %.1f MiB in %d files",
					s.Round, wal/(1<<20), files, float64(soakMaxWALBytes)/(1<<20), soakMaxWALFiles)
			}
		case "raft_snapshots":
			n := float64(max(s.SnapshotsOnDisk, 1))
			p := s.SnapshotParts
			data[i] = (p["tables"] + p["other"]) / n
			v.WALPeak = max(v.WALPeak, p["wal"]/n)
			if v.Reason == "" && (p["wal"]/n > soakMaxWALBytes || s.SnapshotsOnDisk > soakMaxSnapshots) {
				v.Reason = fmt.Sprintf("round %d: %d snapshots with %.2f MiB of log each, above %d snapshots or %.1f MiB",
					s.Round, s.SnapshotsOnDisk, p["wal"]/n/(1<<20), soakMaxSnapshots, float64(soakMaxWALBytes)/(1<<20))
			}
		}
	}
	v.First, v.Final = samples[0].Components[c], samples[len(samples)-1].Components[c]
	if v.Reason != "" {
		return v, true
	}

	// The baseline is the first round with more flushes than round 1: what
	// the soak wrote has then reached the tables. A flush during round 1 does
	// not count, since the log may still hold most of that round's writes.
	start := *samples[0].PebbleFlushes
	base := -1
	for i, s := range samples {
		if *s.PebbleFlushes > start {
			base = i
			break
		}
	}
	switch {
	case base < 0:
		v.Reason = "not judged: Pebble did not flush after round 1, so the soak's writes are still in the log; run more rounds"
		return v, true
	case len(samples)-base < 3:
		v.Reason = fmt.Sprintf("not judged: Pebble first flushed after round 1 in round %d, leaving fewer than 3 rounds to judge; run more rounds", samples[base].Round)
		return v, true
	}
	v.BaselineRound = samples[base].Round
	v.DataFirst, v.DataFinal = data[base], data[len(data)-1]
	// The data moves in steps, not smoothly: a flush adds a level 0 table and
	// a later compaction folds it away, and the Raft log taken out is itself
	// an estimate that steps. So "still growing" asks whether the final round
	// is a new high, above every round from the baseline on by more than
	// soakMaxLastGrowth, rather than above the round before: a fall and the
	// next flush's rise is not growth, while a climb makes each round a new
	// high and is caught as before.
	prev := slices.Max(data[base : len(data)-1])
	v.Levelled = levelledValues(data[len(data)-3:])
	if max(v.DataFirst, prev, v.DataFinal) < soakFloorBytes {
		v.Bounded = true
		v.Reason = "below the size at which a ratio means anything"
		return v, true
	}
	v.FinalRatio = soakRatio(v.DataFinal, v.DataFirst)
	v.LastGrowth = soakRatio(v.DataFinal, prev)
	switch {
	case v.FinalRatio > soakMaxFinalRatio:
		v.Reason = fmt.Sprintf("data (tables, less the Raft log) is %.2fx its size after round %d, the first after a flush (limit %.2fx)", v.FinalRatio, v.BaselineRound, soakMaxFinalRatio)
	case v.LastGrowth > soakMaxLastGrowth:
		v.Reason = fmt.Sprintf("data still growing: final is %.2fx the largest earlier round from round %d (limit %.2fx)", v.LastGrowth, v.BaselineRound, soakMaxLastGrowth)
	default:
		v.Bounded = true
	}
	return v, true
}

// levelledValues is levelled over plain figures.
func levelledValues(vals []float64) bool {
	lo, hi := -1.0, 0.0
	for _, v := range vals {
		if lo < 0 || v < lo {
			lo = v
		}
		hi = max(hi, v)
	}
	if hi < soakFloorBytes {
		return true
	}
	return lo > 0 && hi/lo <= soakLevelBand
}

func soakRatio(a, b float64) float64 {
	if b <= 0 {
		return 0
	}
	return a / b
}

// soakRound is what one round does. Accounts index the seeded accounts.
type soakRound struct {
	Round int
	// Accounts are the accounts the round touches: all of them in round 1, then
	// half, rotating, so every account is worked on in some rounds and left
	// alone in others.
	Accounts []int
	// MoveEvery moves every MoveEvery-th message of INBOX (2 is half) to the
	// archive folder.
	MoveEvery int
	// ExpungeEvery marks every ExpungeEvery-th message of INBOX deleted and
	// expunges it.
	ExpungeEvery int
	// RefillINBOX appends fresh messages until INBOX holds its original count
	// again, so each round removes and re-adds the same amount of mail.
	RefillINBOX bool
	// EmptyArchive removes every message of the archive folder, then
	// RefillArchive appends this many fresh ones.
	EmptyArchive  bool
	RefillArchive int
}

// planSoakRounds is the plan: rounds rounds over accounts accounts. Round 1
// works on every account, so the mail the seed wrote is replaced by the soak's
// own and round 1 is a fair baseline; every later round works on half of the
// accounts, starting one account further on. perAccount is the seeded INBOX
// size.
func planSoakRounds(accounts, rounds, perAccount int) ([]soakRound, error) {
	switch {
	case accounts < 2:
		return nil, fmt.Errorf("need at least 2 accounts, got %d", accounts)
	case rounds < 3:
		return nil, fmt.Errorf("need at least 3 rounds for a verdict, got %d", rounds)
	case perAccount < 4:
		return nil, fmt.Errorf("need at least 4 messages per account, got %d", perAccount)
	}
	half := (accounts + 1) / 2
	plan := make([]soakRound, 0, rounds)
	for r := 1; r <= rounds; r++ {
		idx := make([]int, 0, accounts)
		if r == 1 {
			for i := range accounts {
				idx = append(idx, i)
			}
		} else {
			for i := range half {
				idx = append(idx, ((r-2)*half/2+i)%accounts)
			}
			sort.Ints(idx)
		}
		plan = append(plan, soakRound{
			Round: r, Accounts: idx,
			MoveEvery: 2, ExpungeEvery: 4, RefillINBOX: true,
			EmptyArchive: true, RefillArchive: perAccount / 2,
		})
	}
	return plan, nil
}
