package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bongo-project/bongo/internal/fsx"
)

func tmpEmpty(t *testing.T, bs *BlobStore) {
	t.Helper()
	entries, err := os.ReadDir(bs.tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("temp dir holds %d leftover files", len(entries))
	}
}

// Every blob write path flushes the file and the directory it lands in, and a
// failed flush fails the write, leaves no blob and no temp file.
func TestBlobWritesSync(t *testing.T) {
	writers := map[string]func(*BlobStore, []byte) error{
		"Put":       func(bs *BlobStore, d []byte) error { _, err := bs.Put(d); return err },
		"PutReader": func(bs *BlobStore, d []byte) error { _, _, err := bs.PutReader(bytes.NewReader(d)); return err },
	}
	for name, write := range writers {
		for _, compress := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/compress=%v", name, compress), func(t *testing.T) {
				orig := fsx.SyncFile
				t.Cleanup(func() { fsx.SyncFile = orig })
				bs, err := NewBlobStore(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				bs.SetCompress(compress)
				data := append([]byte(name), compressibleText(8<<10)...)

				var synced []string
				fsx.SyncFile = func(f *os.File) error {
					fi, _ := f.Stat()
					synced = append(synced, filepath.Base(f.Name())+map[bool]string{true: "/", false: ""}[fi.IsDir()])
					return orig(f)
				}
				if err := write(bs, data); err != nil {
					t.Fatalf("write: %v", err)
				}
				dirs, files := 0, 0
				for _, s := range synced {
					if s[len(s)-1] == '/' {
						dirs++
					} else {
						files++
					}
				}
				if files < 1 || dirs < 1 {
					t.Fatalf("synced %v, want at least one file and one directory", synced)
				}

				fsx.SyncFile = func(*os.File) error { return errors.New("disk on fire") }
				data2 := append([]byte("other"+name), compressibleText(8<<10)...)
				if err := write(bs, data2); err == nil {
					t.Fatal("write succeeded although the sync failed")
				}
				if bs.Exists(sha256Hex(data2)) {
					t.Error("blob exists after failed sync")
				}
				tmpEmpty(t, bs)

				// The file flush succeeds and only the directory flush after
				// the rename fails: the write must still report the error.
				fsx.SyncFile = func(f *os.File) error {
					if fi, err := f.Stat(); err == nil && fi.IsDir() {
						return errors.New("dir sync failed")
					}
					return orig(f)
				}
				data3 := append([]byte("third"+name), compressibleText(8<<10)...)
				if err := write(bs, data3); err == nil {
					t.Fatal("write succeeded although the directory sync failed")
				}
			})
		}
	}
}

// SetDurable(false) skips the per-blob flush; SetDurable(true) restores it.
func TestBlobSetDurableFalseSkipsSync(t *testing.T) {
	orig := fsx.SyncFile
	t.Cleanup(func() { fsx.SyncFile = orig })
	bs, err := NewBlobStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	fsx.SyncFile = func(f *os.File) error { calls++; return orig(f) }

	bs.SetDurable(false)
	for _, d := range []string{"one", "two", "three"} {
		if _, err := bs.Put([]byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 0 {
		t.Fatalf("%d syncs with durability off, want 0", calls)
	}

	// Positive control: durable again, a write syncs.
	bs.SetDurable(true)
	calls = 0
	if _, err := bs.Put([]byte("four")); err != nil {
		t.Fatal(err)
	}
	if calls == 0 {
		t.Error("no sync after SetDurable(true)")
	}
}

// Data that compression does not shrink is stored raw; that file is the one
// renamed into place, so it must be flushed too.
func TestBlobIncompressibleRawIsSynced(t *testing.T) {
	orig := fsx.SyncFile
	t.Cleanup(func() { fsx.SyncFile = orig })
	bs, err := NewBlobStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bs.SetCompress(true)
	data := make([]byte, 16<<10)
	x := uint64(88172645463325252)
	for i := range data {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		data[i] = byte(x)
	}
	fsx.SyncFile = func(*os.File) error { return errors.New("disk on fire") }
	if _, _, err := bs.PutReader(bytes.NewReader(data)); err == nil {
		t.Fatal("write succeeded although the sync failed")
	}
	tmpEmpty(t, bs)
}
