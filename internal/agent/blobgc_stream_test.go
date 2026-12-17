package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unsafe"
	"weak"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

func sha256Of(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// plantLegacyBlob writes data at the one-level path the layout mover reads,
// backdated, and returns its hash. It uses the blob store only for the hash
// and root, so the file really sits where an old install kept it.
func plantLegacyBlob(t *testing.T, a *Agent, data []byte, mtime time.Time) string {
	t.Helper()
	sum := sha256Of(data)
	p := filepath.Join(a.dataDir, "blobs", sum[:2], sum)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	return sum
}

// TestPlanBlobCandidateMatchesPlanBlobSweep keeps the per-blob form the GC
// streams with equal to the map form the older tests use.
func TestPlanBlobCandidateMatchesPlanBlobSweep(t *testing.T) {
	now := time.Now()
	cutoff := now.Add(-time.Hour)
	referenced := map[string]bool{"ref": true}
	blobs := map[string]time.Time{
		"ref":   now.Add(-2 * time.Hour),
		"old":   now.Add(-2 * time.Hour),
		"young": now.Add(-time.Minute),
	}
	prev := map[string]bool{"old": true, "ref": true}
	wantCur, wantDel := planBlobSweep(referenced, blobs, prev, cutoff)

	cur := map[string]bool{}
	var del []string
	for h, mt := range blobs {
		del = planBlobCandidate(h, mt, referenced, prev, cutoff, cur, del)
	}
	if len(cur) != len(wantCur) || len(del) != len(wantDel) {
		t.Fatalf("per-blob form = %v %v, map form = %v %v", cur, del, wantCur, wantDel)
	}
	// A hash met twice (a walk can see a blob at both paths while it moves)
	// is planned for deletion once.
	del = planBlobCandidate("old", blobs["old"], referenced, prev, cutoff, cur, del)
	if len(del) != 1 {
		t.Fatalf("a repeated hash was listed twice: %v", del)
	}
}

// TestSweepOrphanedBlobsFollowsBothLayouts drives the real pass over blobs at
// the legacy and the current path: an old unreferenced blob in either place is
// deleted after two passes, a referenced one survives, and the candidate set
// never holds more than the orphans.
func TestSweepOrphanedBlobsFollowsBothLayouts(t *testing.T) {
	a := blobGCLeaderTestAgent(t)
	// The layout worker may move legacy blobs while this runs; the walk and
	// the delete follow a blob either way, which is part of what is tested.
	old := time.Now().Add(-365 * 24 * time.Hour)

	legacyOrphan := plantLegacyBlob(t, a, bytes.Repeat([]byte("L"), 700), old)
	legacyRef := plantLegacyBlob(t, a, bytes.Repeat([]byte("R"), 800), old)
	curOrphanHash, err := a.Blobs.Put(bytes.Repeat([]byte("C"), 900))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(blobFilePath(a.dataDir, curOrphanHash), old, old); err != nil {
		// The worker may have just moved nothing here; a current-layout blob
		// is always at the new path.
		t.Fatal(err)
	}
	young, err := a.Blobs.Put(bytes.Repeat([]byte("Y"), 1000))
	if err != nil {
		t.Fatal(err)
	}

	meta, err := proto.Marshal(&bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: legacyRef}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Store.Set([]byte("/user/u-stream/mail/g1"), meta); err != nil {
		t.Fatal(err)
	}

	prev := a.sweepOrphanedBlobs(context.Background(), map[string]bool{}, time.Hour, false)
	if !prev[legacyOrphan] || !prev[curOrphanHash] {
		t.Fatalf("both old orphans must be candidates, got %v", prev)
	}
	if prev[legacyRef] || prev[young] {
		t.Fatalf("a referenced or young blob became a candidate: %v", prev)
	}
	if len(prev) != 2 {
		t.Fatalf("the candidate set holds %d hashes, want only the 2 orphans", len(prev))
	}
	if !a.Blobs.Exists(legacyOrphan) || !a.Blobs.Exists(curOrphanHash) {
		t.Fatal("nothing may be deleted on the first sighting")
	}

	a.sweepOrphanedBlobs(context.Background(), prev, time.Hour, false)
	if a.Blobs.Exists(legacyOrphan) {
		t.Fatal("legacy-placed orphan not deleted after two passes")
	}
	if a.Blobs.Exists(curOrphanHash) {
		t.Fatal("current-layout orphan not deleted after two passes")
	}
	if !a.Blobs.Exists(legacyRef) {
		t.Fatal("referenced legacy blob was deleted")
	}
	if !a.Blobs.Exists(young) {
		t.Fatal("young blob was deleted")
	}
	// The pass re-seeded the counters from its own walk.
	if _, _, known := a.Blobs.Stats(); !known {
		t.Fatal("a GC pass must seed the blob counters")
	}
}

// TestSweepOrphanedBlobsHoldsNoFullHashSet is the structural memory bound of
// the GC pass itself, as TestBlobWalkIsBounded is for the walk: while the pass
// walks the store, the hash strings the walk handed it must become garbage once
// their directory batch is done, unless the pass kept them as orphan
// candidates. A pass that collects every stored hash into a map (and plans
// after the walk) keeps them all reachable, and fails here however much memory
// the machine has.
//
// Each walked hash is tracked by a weak pointer to its string data, never by
// the string, so the test itself retains nothing. At checkpoints inside the
// walk a full collection runs and the hashes still reachable are counted.
// Every planted blob is young, so none is a candidate and the bound is the
// walk's batches alone.
func TestSweepOrphanedBlobsHoldsNoFullHashSet(t *testing.T) {
	a := blobGCLeaderTestAgent(t)
	const (
		n          = 4000
		checkEvery = 250
		// One batch of the walk is at most 1024 entries; a leaf directory of
		// the two-level layout holds far fewer here. Generous on purpose: the
		// regression this guards against holds up to n.
		maxHeld = 1024
	)
	for i := range n {
		data := []byte(fmt.Sprintf("gc-bound-%d", i))
		h := sha256Of(data)
		p := blobFilePath(a.dataDir, h)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var (
		tracked []weak.Pointer[byte]
		peak    int
		visited int
	)
	countHeld := func() int {
		runtime.GC()
		held := 0
		for _, w := range tracked {
			if w.Value() != nil {
				held++
			}
		}
		return held
	}
	a.blobGCWalkVisit = func(b store.BlobInfo) {
		tracked = append(tracked, weak.Make(unsafe.StringData(b.Hash)))
		visited++
		if visited%checkEvery == 0 {
			peak = max(peak, countHeld())
		}
	}
	t.Cleanup(func() { a.blobGCWalkVisit = nil })

	if cur := a.sweepOrphanedBlobs(context.Background(), map[string]bool{}, time.Hour, false); len(cur) != 0 {
		t.Fatalf("young blobs became candidates: %d", len(cur))
	}
	if visited < n {
		t.Fatalf("the pass walked %d blobs, want at least %d", visited, n)
	}
	if peak > maxHeld {
		t.Fatalf("the GC pass held %d walked hashes at once (of %d walked); it must hold only the walk's batches and the candidates, at most %d",
			peak, visited, maxHeld)
	}
	t.Logf("peak walked hashes held by the pass: %d of %d", peak, visited)
}
