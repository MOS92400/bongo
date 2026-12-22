package store

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blevesearch/bleve/v2"
)

const (
	mergeBatches = 20
	// mergeRewriteBound is how many times the seeded index the merges of the
	// small batches may write in total. A plan that rewrites the index for
	// every batch wrote 8 to 9 times it.
	mergeRewriteBound = 3
)

func mergeDocs(t *testing.T, idx bleve.Index, from, n int) {
	t.Helper()
	b := idx.NewBatch()
	for i := from; i < from+n; i++ {
		doc := MailDocument{Subject: fmt.Sprintf("subject %d", i), From: "a@bongo.test", Date: int64(i),
			Body: fmt.Sprintf("message %d alpha%d beta%d gamma%d delta%d", i, i%11, i%101, i%503, i*7)}
		if err := b.Index(fmt.Sprintf("guid-%d", i), doc); err != nil {
			t.Fatalf("add document: %v", err)
		}
	}
	if err := idx.Batch(b); err != nil {
		t.Fatalf("write batch: %v", err)
	}
	waitMergerIdle(t, idx)
}

// waitMergerIdle polls until scorch's merger and persister have caught up. It
// is valid only for an index written to since it was opened.
func waitMergerIdle(t *testing.T, idx bleve.Index) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		if active, ok := scorchStats(t, idx)["index_bgthreads_active"].(bool); ok && !active {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the merger did not go idle")
		}
		time.Sleep(time.Millisecond)
	}
}

func scorchStats(t *testing.T, idx bleve.Index) map[string]interface{} {
	t.Helper()
	in, ok := idx.StatsMap()["index"].(map[string]interface{})
	if !ok {
		t.Fatal("no scorch statistics")
	}
	return in
}

func mergeWritten(t *testing.T, idx bleve.Index) uint64 {
	t.Helper()
	v, ok := scorchStats(t, idx)["TotFileMergeWrittenBytes"].(uint64)
	if !ok {
		t.Fatal("no TotFileMergeWrittenBytes statistic")
	}
	return v
}

// Adding small batches to a small mailbox's index must not rewrite the index
// each time (the merge floor), for a new index and for one created before the
// floor was set. The small mailbox is the one a higher floor misses: below the
// floor every batch is merged with the whole index.
func TestUserIndexSmallBatchesDoNotRewriteIndex(t *testing.T) {
	// The runtime config of per-user indexes before the merge floor.
	before := func() map[string]interface{} {
		cfg := userIndexConfig()
		delete(cfg, "scorchMergePlanOptions")
		return cfg
	}
	fixed := func(cfg map[string]interface{}) func(*testing.T, string) (bleve.Index, error) {
		return func(_ *testing.T, dir string) (bleve.Index, error) {
			return openOrCreateIndex(dir, mailIndexMapping(), cfg)
		}
	}
	const large, small = 1200, 60 // documents before the batches
	tests := []struct {
		name    string
		seed    int
		batch   int
		open    func(t *testing.T, dir string) (bleve.Index, error)
		rewrite bool
	}{
		{"new index", large, 5, func(_ *testing.T, dir string) (bleve.Index, error) { return OpenOrCreateUserIndex(dir) }, false},
		{"new index of a small mailbox", small, 1, func(_ *testing.T, dir string) (bleve.Index, error) { return OpenOrCreateUserIndex(dir) }, false},
		{"index created without the floor", large, 5, func(t *testing.T, dir string) (bleve.Index, error) {
			old, err := openOrCreateIndex(dir, mailIndexMapping(), before())
			if err != nil {
				return nil, err
			}
			if err := old.Close(); err != nil {
				return nil, err
			}
			// bleve saves the creation config and overlays the runtime
			// one, so only an index without the key proves Open passes it.
			meta, err := os.ReadFile(filepath.Join(dir, "index_meta.json"))
			if err != nil {
				return nil, err
			}
			if strings.Contains(string(meta), "scorchMergePlanOptions") {
				t.Fatalf("the old index saved a merge plan: %s", meta)
			}
			return OpenOrCreateUserIndex(dir)
		}, false},
		// The controls: with a floor above its size the same load rewrites
		// the index, so the cases above cannot pass vacuously.
		{"control with scorch's default floor", large, 5, fixed(before()), true},
		{"control with a floor above the small mailbox", small, 1, fixed(userIndexConfigWithFloor(100)), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "index")
			idx, err := tt.open(t, dir)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() {
				if err := idx.Close(); err != nil {
					t.Errorf("close: %v", err)
				}
			}()
			mergeDocs(t, idx, 0, tt.seed)
			seed, ok := scorchStats(t, idx)["num_bytes_used_disk_by_root"].(uint64)
			if !ok || seed == 0 {
				t.Fatalf("size of the seeded index = %v", seed)
			}
			start := mergeWritten(t, idx)
			for i := range mergeBatches {
				mergeDocs(t, idx, tt.seed+i*tt.batch, tt.batch)
			}
			got := mergeWritten(t, idx) - start
			t.Logf("seeded index %d bytes, merges of %d batches wrote %d bytes (%.1f times)", seed, mergeBatches, got, float64(got)/float64(seed))
			if rewrote := got > mergeRewriteBound*seed; rewrote != tt.rewrite {
				t.Errorf("merges wrote %d bytes for a %d byte index, want more than %d times it: %v", got, seed, mergeRewriteBound, tt.rewrite)
			}
			n, err := idx.DocCount()
			if err != nil || n != uint64(tt.seed+mergeBatches*tt.batch) {
				t.Errorf("DocCount = %d, %v", n, err)
			}
		})
	}
}
