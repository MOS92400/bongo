package main

import (
	"archive/tar"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/raft"
)

func TestParsePebbleParts(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		wantParts map[string]float64
		wantFiles map[string]float64
		flushes   float64 // -1: absent
	}{
		{"absent", "bongo_disk_bytes{component=\"pebble\"} 5\n", nil, nil, -1},
		{"every part", `# HELP bongo_pebble_disk_bytes x
bongo_pebble_disk_bytes{part="tables"} 3.145728e+06
bongo_pebble_disk_bytes{part="tables_obsolete"} 0
bongo_pebble_disk_bytes{part="wal"} 4096
bongo_pebble_disk_bytes{part="wal_obsolete"} 8192
bongo_pebble_disk_bytes{part="other"} 1234
bongo_pebble_wal_files{state="live"} 1
bongo_pebble_wal_files{state="obsolete"} 2
bongo_pebble_flushes_total 3
bongo_disk_bytes{component="pebble"} 9
`,
			map[string]float64{"tables": 3145728, "tables_obsolete": 0, "wal": 4096, "wal_obsolete": 8192, "other": 1234},
			map[string]float64{"live": 1, "obsolete": 2}, 3},
		{"garbage value skipped", "bongo_pebble_disk_bytes{part=\"tables\"} abc\nbongo_pebble_disk_bytes{part=\"wal\"} 7\n",
			map[string]float64{"wal": 7}, nil, -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parts, files, flushes := parsePebbleParts([]byte(tt.body))
			switch {
			case tt.flushes < 0 && flushes != nil:
				t.Errorf("flushes = %v, want absent", *flushes)
			case tt.flushes >= 0 && (flushes == nil || *flushes != tt.flushes):
				t.Errorf("flushes = %v, want %v", flushes, tt.flushes)
			}
			if !sameFloats(parts, tt.wantParts) {
				t.Errorf("parts = %v, want %v", parts, tt.wantParts)
			}
			if !sameFloats(files, tt.wantFiles) {
				t.Errorf("files = %v, want %v", files, tt.wantFiles)
			}
		})
	}
}

func sameFloats(a, b map[string]float64) bool {
	if (a == nil) != (b == nil) || len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// writeSnapshotTar writes a state.bin holding files of the given sizes.
func writeSnapshotTar(t *testing.T, dir string, files map[string]int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "state.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	if err := tw.WriteHeader(&tar.Header{Name: "sub", Typeflag: tar.TypeDir, Mode: 0o700}); err != nil {
		t.Fatal(err)
	}
	for name, size := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(size)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotParts(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  map[string]float64
	}{
		{"missing directory", func(*testing.T, string) {}, nil},
		{"one snapshot", func(t *testing.T, dir string) {
			writeSnapshotTar(t, filepath.Join(dir, "2-100-1"), map[string]int{
				"000005.sst": 3000, "000007.sst": 1000, "000009.log": 500, "MANIFEST-000001": 40, "OPTIONS-000003": 10,
			})
		}, map[string]float64{"tables": 4000, "wal": 500, "other": 50}},
		{"two snapshots add up, a .tmp one is ignored", func(t *testing.T, dir string) {
			writeSnapshotTar(t, filepath.Join(dir, "2-100-1"), map[string]int{"a.sst": 100, "b.log": 10})
			writeSnapshotTar(t, filepath.Join(dir, "2-200-2"), map[string]int{"a.sst": 200, "b.log": 20})
			writeSnapshotTar(t, filepath.Join(dir, "2-300-3.tmp"), map[string]int{"a.sst": 9999})
		}, map[string]float64{"tables": 300, "wal": 30, "other": 0}},
		{"an unreadable snapshot gives nothing", func(t *testing.T, dir string) {
			if err := os.MkdirAll(filepath.Join(dir, "2-100-1"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "raft-snapshots")
			tt.setup(t, dir)
			if got := snapshotParts(dir); !sameFloats(got, tt.want) {
				t.Errorf("parts = %v, want %v", got, tt.want)
			}
		})
	}
}

// pebbleRound is one round's Pebble figures for the verdict tests, in MiB.
type pebbleRound struct {
	tables, wal, walObsolete, other, raftLog float64
	walFiles, flushes                        float64
	snapTables, snapWAL                      float64
	snapshots                                int
}

func pebbleSamples(rounds ...pebbleRound) []soakSample {
	const mb = 1 << 20
	out := make([]soakSample, 0, len(rounds))
	for i, r := range rounds {
		flushes := r.flushes
		files := r.walFiles
		if files == 0 {
			files = 2
		}
		snaps := r.snapshots
		if snaps == 0 {
			snaps = 1
		}
		total := (r.tables + r.wal + r.walObsolete + r.other) * mb
		out = append(out, soakSample{
			Round: i + 1,
			Components: map[string]float64{
				"pebble": total - r.raftLog*mb, "raft_log": r.raftLog * mb,
				"raft_snapshots": (r.snapTables + r.snapWAL) * mb * float64(snaps),
			},
			PebbleParts: map[string]float64{
				"tables": r.tables * mb, "tables_obsolete": 0, "wal": r.wal * mb,
				"wal_obsolete": r.walObsolete * mb, "other": r.other * mb,
			},
			PebbleWALFiles:  map[string]float64{"live": 1, "obsolete": files - 1},
			PebbleFlushes:   &flushes,
			SnapshotsOnDisk: snaps,
			SnapshotParts: map[string]float64{
				"tables": r.snapTables * mb * float64(snaps), "wal": r.snapWAL * mb * float64(snaps), "other": 0,
			},
		})
	}
	return out
}

func verdictOf(t *testing.T, s []soakSample, c string) soakVerdict {
	t.Helper()
	got, err := soakVerdicts(s, soakRaftBounds{})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range got {
		if v.Component == c {
			return v
		}
	}
	t.Fatalf("no verdict for %s", c)
	return soakVerdict{}
}

func TestSoakPebbleVerdict(t *testing.T) {
	// The quick soak's shape: the log fills to a flush in round 4 and the
	// closed log is kept, so the total never falls; the data is flat.
	walFills := []pebbleRound{
		{tables: 0.3, wal: 0.9, flushes: 0}, {tables: 0.3, wal: 1.4, flushes: 0}, {tables: 0.3, wal: 2.0, flushes: 0},
		{tables: 0.5, wal: 0.5, walObsolete: 2.0, flushes: 1}, {tables: 0.5, wal: 1.0, walObsolete: 2.0, flushes: 1},
		{tables: 0.5, wal: 1.5, walObsolete: 2.0, flushes: 1}, {tables: 0.5, wal: 2.0, walObsolete: 2.0, flushes: 1},
	}
	// Real growth: the data keeps climbing after the flush.
	grows := []pebbleRound{
		{tables: 1, wal: 1, flushes: 0}, {tables: 2, wal: 1, flushes: 1}, {tables: 2.4, wal: 1, flushes: 2},
		{tables: 2.8, wal: 1, flushes: 3}, {tables: 3.2, wal: 1, flushes: 4},
	}
	tests := []struct {
		name    string
		rounds  []pebbleRound
		bounded bool
		reason  string
	}{
		{"log fills to a flush, data flat", walFills, true, ""},
		{"data grows after the flush", grows, false, "data (tables, less the Raft log) is"},
		{"no flush after round 1", walFills[:3], false, "did not flush"},
		{"flush too late to judge", walFills[:5], false, "fewer than 3 rounds"},
		{"log above its file bound", []pebbleRound{
			{tables: 1, wal: 1, flushes: 1}, {tables: 1, wal: 1, walFiles: 7, flushes: 2}, {tables: 1, wal: 1, flushes: 3},
		}, false, "above its bound"},
		{"log above its byte bound", []pebbleRound{
			{tables: 1, wal: 1, flushes: 1}, {tables: 1, wal: 4, walObsolete: 23, flushes: 2}, {tables: 1, wal: 1, flushes: 3},
		}, false, "above its bound"},
		{"raft log taken out of the data", []pebbleRound{
			{tables: 2, raftLog: 0.5, flushes: 0}, {tables: 2, raftLog: 0.5, flushes: 1},
			{tables: 3.5, raftLog: 2, flushes: 2}, {tables: 2.5, raftLog: 1, flushes: 3},
		}, true, ""},
		{"data at a new high at the end", []pebbleRound{
			{tables: 10, flushes: 0}, {tables: 10, flushes: 1}, {tables: 10, flushes: 2}, {tables: 9.6, flushes: 3}, {tables: 10.6, flushes: 4},
		}, false, "still growing"},
		// The medium soak's shape (MiB, tables and the Raft log estimate per
		// round): a flush and a compaction make the data saw, which is not
		// growth.
		{"data saws between flushes and compactions", []pebbleRound{
			{tables: 2.57, raftLog: 1.61, flushes: 2}, {tables: 3.51, raftLog: 2.20, flushes: 3}, {tables: 2.97, raftLog: 1.69, flushes: 5},
			{tables: 3.48, raftLog: 2.24, flushes: 6}, {tables: 2.79, raftLog: 1.90, flushes: 7}, {tables: 3.65, raftLog: 2.44, flushes: 8},
		}, true, ""},
		{"a slow climb past the earlier high", []pebbleRound{
			{tables: 10, flushes: 0}, {tables: 10, flushes: 1}, {tables: 10.4, flushes: 2}, {tables: 10.8, flushes: 3}, {tables: 11.2, flushes: 4},
		}, false, "data (tables, less the Raft log) is"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := verdictOf(t, pebbleSamples(tt.rounds...), "pebble")
			if v.JudgedOn != "parts" {
				t.Fatalf("judged on %q, want parts", v.JudgedOn)
			}
			if v.Bounded != tt.bounded {
				t.Errorf("bounded = %v (%s), want %v", v.Bounded, v.Reason, tt.bounded)
			}
			if !strings.Contains(v.Reason, tt.reason) {
				t.Errorf("reason %q lacks %q", v.Reason, tt.reason)
			}
		})
	}
	// The same quick-soak shape fails the plain test on the total: the parts
	// verdict is what lets it pass, not a looser bound.
	plain := pebbleSamples(walFills...)
	for i := range plain {
		plain[i].PebbleParts = nil
	}
	if v := verdictOf(t, plain, "pebble"); v.Bounded || v.JudgedOn != "" {
		t.Errorf("plain test on the total passed: %+v", v)
	}
}

func TestSoakSnapshotVerdict(t *testing.T) {
	steady := func(snapTables, snapWAL float64, snaps int) []pebbleRound {
		var out []pebbleRound
		for i := range 5 {
			out = append(out, pebbleRound{tables: 1, wal: 1, flushes: float64(i), snapTables: snapTables, snapWAL: snapWAL, snapshots: snaps})
		}
		return out
	}
	growing := steady(1, 1, 1)
	for i := range growing {
		growing[i].snapTables = 1 + 0.5*float64(i)
	}
	tests := []struct {
		name    string
		rounds  []pebbleRound
		bounded bool
		reason  string
	}{
		{"steady, log varies", func() []pebbleRound {
			r := steady(1, 1, 1)
			r[4].snapWAL = 3
			return r
		}(), true, ""},
		{"two snapshots judged per snapshot", steady(1, 1, 2), true, ""},
		{"three snapshots on disk", steady(1, 1, 3), false, "snapshots"},
		{"snapshot tables grow", growing, false, "data (tables"},
		{"snapshot log above the bound", steady(1, 30, 1), false, "MiB of log"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := verdictOf(t, pebbleSamples(tt.rounds...), "raft_snapshots")
			if v.Bounded != tt.bounded {
				t.Errorf("bounded = %v (%s), want %v", v.Bounded, v.Reason, tt.bounded)
			}
			if !strings.Contains(v.Reason, tt.reason) {
				t.Errorf("reason %q lacks %q", v.Reason, tt.reason)
			}
		})
	}
}

func TestSoakMarkdownPebbleParts(t *testing.T) {
	s := pebbleSamples(
		pebbleRound{tables: 1, wal: 1, flushes: 0, snapTables: 1, snapWAL: 0.5},
		pebbleRound{tables: 1, wal: 1, flushes: 1, snapTables: 1, snapWAL: 0.5},
		pebbleRound{tables: 1, wal: 1, flushes: 2, snapTables: 1, snapWAL: 0.5},
		pebbleRound{tables: 1, wal: 1, flushes: 3, snapTables: 1, snapWAL: 0.5},
	)
	v, err := soakVerdicts(s, soakRaftBounds{})
	if err != nil {
		t.Fatal(err)
	}
	md := (&soakDoc{Samples: s, Verdicts: v}).markdown()
	for _, want := range []string{"## Pebble by part, MiB", "| 2 | 1.00 | 0.00 | 1.00 | 0.00 | 0.00 | 1 / 1 | 1 | 1.00 | 0.50 |", "judged on its parts", "after round 2"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	plain := samplesOf("pebble", 1<<20, 1<<20, 1<<20)
	if md := (&soakDoc{Samples: plain}).markdown(); strings.Contains(md, "Pebble by part") {
		t.Error("the Pebble table appears without parts")
	}
}

// TestSnapshotStoreLayout writes a snapshot with raft's own file store, as the
// server does under {data}/raft-snapshots, and checks the soak finds it. The
// soak once counted the store's "snapshots" directory itself, so it read one
// snapshot on disk whatever was there.
func TestSnapshotStoreLayout(t *testing.T) {
	dataDir := t.TempDir()
	if n := countSnapshots(snapshotStoreDir(dataDir)); n != 0 {
		t.Fatalf("no store yet: %d snapshots", n)
	}
	store, err := raft.NewFileSnapshotStore(filepath.Join(dataDir, "raft-snapshots"), 2, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if n := countSnapshots(snapshotStoreDir(dataDir)); n != 0 {
		t.Fatalf("empty store: %d snapshots, want 0", n)
	}
	for i := range 3 {
		sink, err := store.Create(raft.SnapshotVersionMax, uint64(10*(i+1)), 1, raft.Configuration{}, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		tw := tar.NewWriter(sink)
		for name, size := range map[string]int{"000004.sst": 3000, "000005.log": 700, "MANIFEST-000001": 50} {
			if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(size)}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(make([]byte, size)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
	}
	// The store keeps two of the three.
	if n := countSnapshots(snapshotStoreDir(dataDir)); n != 2 {
		t.Errorf("snapshots = %d, want 2", n)
	}
	want := map[string]float64{"tables": 6000, "wal": 1400, "other": 100}
	if got := snapshotParts(snapshotStoreDir(dataDir)); !sameFloats(got, want) {
		t.Errorf("parts = %v, want %v", got, want)
	}
}
