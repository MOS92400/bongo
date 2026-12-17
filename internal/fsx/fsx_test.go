package fsx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSyncDir(t *testing.T) {
	if err := SyncDir(t.TempDir()); err != nil {
		t.Fatalf("SyncDir: %v", err)
	}
	if err := SyncDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("SyncDir of a missing directory succeeded")
	}
}

func TestSyncDirReportsSyncFailure(t *testing.T) {
	orig := SyncFile
	t.Cleanup(func() { SyncFile = orig })
	boom := errors.New("boom")
	SyncFile = func(*os.File) error { return boom }
	if err := SyncDir(t.TempDir()); !errors.Is(err, boom) {
		t.Fatalf("SyncDir error = %v, want boom", err)
	}
}
