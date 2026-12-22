package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// blobScrape is one scrape of the blob figures. gauges < 0 leaves both gauges
// out, passes < 0 leaves the pass count out, as an older samples file does.
func blobScrape(sec int, bytes, blobs, passes float64) sampleRecord {
	r := sampleRecord{Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(sec) * time.Second), OK: true}
	if bytes >= 0 {
		r.BlobBytes, r.Blobs = &bytes, &blobs
	}
	if passes >= 0 {
		r.BlobGCPasses = &passes
	}
	return r
}

// TestAnalyseSamplesBlobGrowth: the server's blob gauges read 0 until its first
// blob GC pass, so growth runs from the first to the last pass seen, and a
// figure that cannot be measured says why instead of printing the total.
func TestAnalyseSamplesBlobGrowth(t *testing.T) {
	unset := func(sec int) sampleRecord { return blobScrape(sec, 0, 0, 0) }
	old := func(sec int, bytes, blobs float64) sampleRecord { return blobScrape(sec, bytes, blobs, -1) }
	tests := []struct {
		name         string
		recs         []sampleRecord
		bytes, blobs float64
		reason       string // empty: measured
	}{
		{name: "set once and constant", recs: []sampleRecord{unset(0), blobScrape(10, 5000, 5, 1), blobScrape(20, 5000, 5, 1)},
			reason: "only one blob GC pass"},
		{name: "growth runs between the set readings", recs: []sampleRecord{unset(0), blobScrape(10, 5000, 5, 1), blobScrape(20, 5000, 5, 1), blobScrape(30, 8000, 7, 2)},
			bytes: 3000, blobs: 2},
		{name: "set from the start and growing", recs: []sampleRecord{blobScrape(0, 100, 1, 4), blobScrape(10, 400, 3, 5), blobScrape(20, 900, 6, 6)},
			bytes: 800, blobs: 5},
		{name: "shrinking keeps the sign", recs: []sampleRecord{blobScrape(0, 900, 6, 4), blobScrape(10, 100, 1, 5)},
			bytes: -800, blobs: -5},
		{name: "a later pass with equal values is zero growth", recs: []sampleRecord{blobScrape(0, 100, 1, 1), blobScrape(10, 100, 1, 2)}},
		{name: "a gauge that moved before its pass was observed", recs: []sampleRecord{blobScrape(0, 100, 1, 1), blobScrape(10, 300, 2, 1)},
			bytes: 200, blobs: 1},
		{name: "first pass still running", recs: []sampleRecord{unset(0), blobScrape(10, 100, 1, 0), blobScrape(20, 400, 3, 2)},
			bytes: 300, blobs: 2},
		{name: "between the two gauge sets of the first pass", recs: []sampleRecord{blobScrape(0, 0, 1, 0), blobScrape(10, 100, 1, 1), blobScrape(20, 400, 3, 2)},
			bytes: 300, blobs: 2},
		{name: "never set", recs: []sampleRecord{unset(0), unset(10)}, reason: "first runs 15 minutes after start"},
		{name: "empty store, pass count advancing", recs: []sampleRecord{unset(0), blobScrape(10, 0, 0, 1), blobScrape(20, 0, 0, 2)}},
		{name: "empty store then growth", recs: []sampleRecord{blobScrape(0, 0, 0, 1), blobScrape(10, 70, 1, 2)}, bytes: 70, blobs: 1},
		{name: "empty store, one pass", recs: []sampleRecord{blobScrape(0, 0, 0, 1), blobScrape(10, 0, 0, 1)}, reason: "only one blob GC pass"},
		{name: "old file, set once", recs: []sampleRecord{old(0, 0, 0), old(10, 5000, 5), old(20, 5000, 5)}, reason: "only one blob GC pass"},
		{name: "old file, growing", recs: []sampleRecord{old(0, 0, 0), old(10, 5000, 5), old(20, 6000, 6)}, bytes: 1000, blobs: 1},
		{name: "old file, only zeros", recs: []sampleRecord{old(0, 0, 0), old(10, 0, 0)}, reason: "0 cannot be told from not set"},
		{name: "restart, same values after the next pass", recs: []sampleRecord{blobScrape(0, 100, 1, 1), unset(10), blobScrape(20, 100, 1, 1)}},
		{name: "restart with no pass after it", recs: []sampleRecord{blobScrape(0, 100, 1, 3), unset(10), unset(20)}, reason: "only one blob GC pass"},
		{name: "restart, then a different store", recs: []sampleRecord{blobScrape(0, 100, 1, 3), unset(10), blobScrape(20, 250, 2, 1)}, bytes: 150, blobs: 1},
		{name: "gauges absent", recs: []sampleRecord{blobScrape(0, -1, -1, -1), blobScrape(10, -1, -1, -1)}, reason: "did not expose"},
		{name: "no successful scrape", recs: []sampleRecord{{Error: "timeout"}}, reason: "no scrape succeeded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := analyseSamples(tt.recs)
			js, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			md := renderMarkdown(&reportDoc{Server: s})
			if tt.reason == "" {
				if s.BlobBytesGrowth == nil || s.BlobsGrowth == nil || s.BlobGrowthNotMeasured != "" {
					t.Fatalf("not measured: %q", s.BlobGrowthNotMeasured)
				}
				if *s.BlobBytesGrowth != tt.bytes || *s.BlobsGrowth != tt.blobs {
					t.Errorf("growth %v bytes, %v blobs, want %v and %v", *s.BlobBytesGrowth, *s.BlobsGrowth, tt.bytes, tt.blobs)
				}
				for _, key := range []string{`"blob_bytes_growth":`, `"blobs_growth":`} {
					if !strings.Contains(string(js), key) {
						t.Errorf("JSON lacks %s: %s", key, js)
					}
				}
				if strings.Contains(string(js), "blob_growth_not_measured") || !strings.Contains(md, "| Blobs grown | "+num(tt.blobs)+" |") {
					t.Errorf("a measured growth reads wrongly:\n%s\n%s", js, md)
				}
				return
			}
			if s.BlobBytesGrowth != nil || s.BlobsGrowth != nil {
				t.Fatalf("growth %s / %s reported, want not measured", num(s.BlobBytesGrowth), num(s.BlobsGrowth))
			}
			if !strings.Contains(s.BlobGrowthNotMeasured, tt.reason) {
				t.Errorf("reason %q, want it to mention %q", s.BlobGrowthNotMeasured, tt.reason)
			}
			if strings.Contains(string(js), "_growth\":") || !strings.Contains(string(js), `"blob_growth_not_measured":`) {
				t.Errorf("JSON: %s", js)
			}
			cell := "not measured (" + s.BlobGrowthNotMeasured + ")"
			for _, row := range []string{"| Blob bytes grown | ", "| Blobs grown | "} {
				if !strings.Contains(md, row+cell+" |") {
					t.Errorf("markdown row %q does not say %q:\n%s", row, cell, md)
				}
			}
		})
	}
}
