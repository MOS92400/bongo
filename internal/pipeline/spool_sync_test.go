package pipeline

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bongo-project/bongo/internal/fsx"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// WriteEnvelope flushes the file and then the directory, and a failed flush
// fails the write without leaving the envelope or a temp file behind.
func TestWriteEnvelopeSyncs(t *testing.T) {
	spool := newTestSpool(t)
	env := &bongov1.QueueEnvelope{Id: "sync-1", Sender: "a@example.com", BlobHash: "deadbeef"}

	orig := fsx.SyncFile
	t.Cleanup(func() { fsx.SyncFile = orig })

	var synced []string
	fsx.SyncFile = func(f *os.File) error {
		synced = append(synced, filepath.Base(f.Name()))
		return orig(f)
	}
	if err := spool.WriteEnvelope("incoming", env); err != nil {
		t.Fatalf("WriteEnvelope: %v", err)
	}
	if len(synced) != 2 || synced[1] != "incoming" {
		t.Fatalf("synced %v, want the temp file then the incoming directory", synced)
	}

	boom := errors.New("disk on fire")
	fsx.SyncFile = func(*os.File) error { return boom }
	env.Id = "sync-2"
	if err := spool.WriteEnvelope("incoming", env); !errors.Is(err, boom) {
		t.Fatalf("WriteEnvelope error = %v, want the sync error", err)
	}
	entries, _ := os.ReadDir(filepath.Join(spool.baseDir, "incoming"))
	for _, e := range entries {
		if e.Name() == "sync-2"+envSuffix || filepath.Ext(e.Name()) == tmpSuffix {
			t.Errorf("left behind %s after a failed sync", e.Name())
		}
	}
}

// A failed directory sync after the rename fails the write and removes the
// envelope again, so an SMTP client that resends after the 4xx does not get
// the message delivered twice.
func TestWriteEnvelopeDirSyncFailureRemovesEnvelope(t *testing.T) {
	spool := newTestSpool(t)
	orig := fsx.SyncFile
	t.Cleanup(func() { fsx.SyncFile = orig })
	fsx.SyncFile = func(f *os.File) error {
		if fi, err := f.Stat(); err == nil && fi.IsDir() {
			return errors.New("dir sync failed")
		}
		return orig(f)
	}
	env := &bongov1.QueueEnvelope{Id: "dirsync-1", Sender: "a@example.com", BlobHash: "deadbeef"}
	if err := spool.WriteEnvelope("incoming", env); err == nil {
		t.Fatal("WriteEnvelope succeeded although the directory sync failed")
	}
	if fileExistsIn(t, spool, "incoming", "dirsync-1") {
		t.Error("envelope left in incoming/ after a failed write")
	}
}

// An overwrite in processing/ or quarantine/ is the envelope's only copy: a
// failed directory sync must report the error and keep the file.
func TestWriteEnvelopeDirSyncFailureKeepsOverwrittenEnvelope(t *testing.T) {
	for _, dir := range []string{"processing", "quarantine"} {
		t.Run(dir, func(t *testing.T) {
			spool := newTestSpool(t)
			env := &bongov1.QueueEnvelope{Id: "keep-" + dir, Sender: "a@example.com", BlobHash: "deadbeef"}
			if err := spool.WriteEnvelope(dir, env); err != nil {
				t.Fatalf("first write: %v", err)
			}
			orig := fsx.SyncFile
			t.Cleanup(func() { fsx.SyncFile = orig })
			fsx.SyncFile = func(f *os.File) error {
				if fi, err := f.Stat(); err == nil && fi.IsDir() {
					return errors.New("dir sync failed")
				}
				return orig(f)
			}
			env.CurrentStage = "deliver"
			if err := spool.WriteEnvelope(dir, env); err == nil {
				t.Fatal("WriteEnvelope succeeded although the directory sync failed")
			}
			if !fileExistsIn(t, spool, dir, env.Id) {
				t.Fatalf("envelope removed from %s/ after a failed directory sync", dir)
			}
		})
	}
}
