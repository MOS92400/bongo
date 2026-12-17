package agent

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/store"
)

// plantTwoPassOrphans plants old unreferenced blobs and runs one pass so they
// are candidates. A pass that deleted on a cancelled context would remove them
// on the next one.
func plantTwoPassOrphans(t *testing.T, a *Agent, n int) (hashes []string, prev map[string]bool) {
	t.Helper()
	old := time.Now().Add(-365 * 24 * time.Hour)
	for i := range n {
		hashes = append(hashes, plantLegacyBlob(t, a, bytes.Repeat([]byte{byte('a' + i)}, 700+i), old))
	}
	prev = a.sweepOrphanedBlobs(context.Background(), map[string]bool{}, time.Hour, false)
	if len(prev) != n {
		t.Fatalf("first pass found %d candidates, want %d (positive control)", len(prev), n)
	}
	return hashes, prev
}

func assertAllExist(t *testing.T, a *Agent, hashes []string) {
	t.Helper()
	for _, h := range hashes {
		if !a.Blobs.Exists(h) {
			t.Errorf("blob %s was deleted by a cancelled pass", h)
		}
	}
}

func TestSweepOrphanedBlobsCancelDeletesNothing(t *testing.T) {
	tests := []struct {
		name string
		arm  func(a *Agent, cancel context.CancelFunc)
	}{
		{"cancelled before the mark", func(_ *Agent, cancel context.CancelFunc) { cancel() }},
		{"cancelled during the walk", func(a *Agent, cancel context.CancelFunc) {
			a.blobGCWalkVisit = func(store.BlobInfo) { cancel() }
		}},
		{"cancelled just before the delete", func(a *Agent, cancel context.CancelFunc) { a.blobSweepBeforeDelete = cancel }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := blobGCLeaderTestAgent(t)
			hashes, prev := plantTwoPassOrphans(t, a, 3)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tt.arm(a, cancel)
			t.Cleanup(func() { a.blobGCWalkVisit, a.blobSweepBeforeDelete = nil, nil })

			done := make(chan map[string]bool, 1)
			go func() { done <- a.sweepOrphanedBlobs(ctx, prev, time.Hour, false) }()
			select {
			case cur := <-done:
				if len(cur) != 0 {
					t.Errorf("a cancelled pass returned %d candidates, want none", len(cur))
				}
			case <-time.After(10 * time.Second):
				t.Fatal("a cancelled pass did not return promptly")
			}
			assertAllExist(t, a, hashes)
		})
	}
}

func TestCollectReferencedBlobsCancelled(t *testing.T) {
	a := blobGCLeaderTestAgent(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ref, err := collectReferencedBlobs(ctx, a.Store, a.Spool)
	if err == nil || ref != nil {
		t.Fatalf("cancelled mark returned (%v, %v), want an error and no set", ref, err)
	}
	if _, err := collectReferencedBlobs(context.Background(), a.Store, a.Spool); err != nil {
		t.Fatalf("positive control: %v", err)
	}
}

func TestDeleteSweptBlobsStopsWhenCancelled(t *testing.T) {
	a := blobGCLeaderTestAgent(t)
	hashes, _ := plantTwoPassOrphans(t, a, 2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	deleted, _, err := a.deleteSweptBlobs(ctx, hashes, time.Now().Add(-time.Hour), false)
	if err == nil && deleted != 0 {
		t.Errorf("deleted %d on a cancelled context", deleted)
	}
	assertAllExist(t, a, hashes)
}
