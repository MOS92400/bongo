package store

import (
	"path/filepath"
	"testing"
)

// TestSQLiteCachePragmas reads back the effective per-connection memory
// pragmas. cache_size is the bound that docs/performance.md multiplies by
// storage.max_open_user_dbs; the driver's page cache is outside the Go heap,
// so nothing else would notice it drifting.
func TestSQLiteCachePragmas(t *testing.T) {
	db, err := openSQLiteDB(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatalf("openSQLiteDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	tests := []struct {
		pragma string
		want   int64
	}{
		{"cache_size", -sqliteCacheSizeKiB},
		{"mmap_size", 0},
	}
	for _, tt := range tests {
		t.Run(tt.pragma, func(t *testing.T) {
			var got int64
			if err := db.QueryRow("PRAGMA " + tt.pragma).Scan(&got); err != nil {
				t.Fatalf("PRAGMA %s: %v", tt.pragma, err)
			}
			if got != tt.want {
				t.Errorf("PRAGMA %s = %d, want %d", tt.pragma, got, tt.want)
			}
		})
	}
}
