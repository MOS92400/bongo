package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/blevesearch/bleve/v2"
	bolt "go.etcd.io/bbolt"
)

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return -1
	}
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return fi.Size()
}

func sqlitePageSize(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow("PRAGMA page_size").Scan(&n); err != nil {
		t.Fatalf("page_size: %v", err)
	}
	return n
}

func TestEmptyAccountCreatesNoPerUserFiles(t *testing.T) {
	dir := t.TempDir()
	mm, err := NewMetadataManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	sm, err := NewSearchManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	const uid = "0123456789abcdef0123456789abcdef"

	reads := map[string]func() error{
		"metadata QueryByType": func() error { _, err := mm.QueryByType(uid, DocTypeMail); return err },
		"metadata QueryByTag":  func() error { _, err := mm.QueryByTag(uid, "x"); return err },
		"metadata MailPreviews": func() error {
			got, err := mm.MailPreviews(uid, []string{"a"})
			if err == nil && len(got) != 0 {
				err = fmt.Errorf("previews of an empty account: %v", got)
			}
			return err
		},
		"metadata PendingPreviews": func() error { _, err := mm.PendingPreviews(uid, "", 10); return err },
		"metadata PendingHeaders":  func() error { _, err := mm.PendingHeaders(uid, "", 10); return err },
		"metadata QueryToMe":       func() error { _, err := mm.QueryToMe(uid); return err },
		"metadata QueryByParticipants": func() error {
			_, err := mm.QueryByParticipants(uid, []string{"a@b.test"})
			return err
		},
		"metadata QueryByListID": func() error { _, err := mm.QueryByListID(uid, "l"); return err },
		"metadata QueryBySenders": func() error {
			_, err := mm.QueryBySenders(uid, map[string]bool{"a@b.test": true})
			return err
		},
		"metadata ListGroups": func() error { _, err := mm.ListGroups(uid); return err },
		"metadata BorrowRead": func() error {
			idx, release, err := mm.BorrowRead(uid)
			if err == nil && idx != nil {
				err = fmt.Errorf("BorrowRead of an account with no file returned an index")
			}
			if release != nil {
				release()
			}
			return err
		},
		"search Search":         func() error { _, err := sm.Search(uid, "hello", 10); return err },
		"search SearchContacts": func() error { _, err := sm.SearchContacts(uid, "hello", 10); return err },
		"search SearchEvents":   func() error { _, err := sm.SearchEvents(uid, "hello", 10); return err },
		"search SearchWithRequest": func() error {
			res, err := sm.SearchWithRequest(uid, bleve.NewSearchRequest(bleve.NewMatchAllQuery()))
			if err == nil && len(res.Hits) != 0 {
				err = fmt.Errorf("hits for an empty account")
			}
			return err
		},
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			if err := read(); err != nil {
				t.Fatalf("read of an account with no mail: %v", err)
			}
		})
	}

	for _, glob := range []string{
		filepath.Join(dir, "metadata", "users", "*"),
		filepath.Join(dir, "search", "users", "*"),
	} {
		got, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Errorf("reads created per-user files: %v", got)
		}
	}
	if mm.OpenedTotal() != 0 || sm.OpenedTotal() != 0 {
		t.Errorf("reads opened databases: metadata %d, search %d", mm.OpenedTotal(), sm.OpenedTotal())
	}

	// The first write is what creates them.
	if err := mm.IndexMail(uid, "g1", "s", "a@b.test", 1, 10); err != nil {
		t.Fatal(err)
	}
	if err := sm.IndexMail(uid, "g1", "s", "a@b.test", nil, "body", 1, false, nil); err != nil {
		t.Fatal(err)
	}
	if fileSize(t, filepath.Join(dir, "metadata", "users", UserBucket(uid), uid+".db")) < 0 {
		t.Error("first message created no SQLite file")
	}
	if fileSize(t, filepath.Join(dir, "search", "users", UserBucket(uid), uid, "store", "root.bolt")) < 0 {
		t.Error("first message created no Bleve index")
	}
	if err := errJoin(mm.Close(), sm.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestNewUserDatabasePageSize(t *testing.T) {
	dir := t.TempDir()
	mm, err := NewMetadataManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mm.Close()
	const uid = "11111111111111111111111111111111"
	idx, release, err := mm.acquire(uid, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := sqlitePageSize(t, idx.db); got != 1024 {
		t.Errorf("new database page size = %d, want 1024", got)
	}
	var fresh int64
	if err := idx.db.QueryRow("SELECT page_count FROM pragma_page_count").Scan(&fresh); err != nil {
		t.Fatal(err)
	}
	if fresh*1024 > 40*1024 {
		t.Errorf("schema alone is %d KiB, want at most 40 KiB", fresh)
	}
	release()
	if err := mm.CloseUser(uid); err != nil {
		t.Fatal(err)
	}

	// An existing database keeps the page size it was created with.
	old := filepath.Join(dir, "metadata", "users", "old.db")
	raw, err := sql.Open("sqlite", old+"?_pragma=page_size(4096)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("CREATE TABLE t (x)"); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := openSQLiteDB(old)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := sqlitePageSize(t, db); got != 4096 {
		t.Errorf("existing database page size = %d, want 4096", got)
	}
}

// walSize reports the size of the database's -wal file, -1 when absent.
func walSize(t *testing.T, dir, uid string) int64 {
	return fileSize(t, filepath.Join(dir, "metadata", "users", UserBucket(uid), uid+".db-wal"))
}

func writeMessages(t *testing.T, mm *MetadataManager, uid string, n int) {
	t.Helper()
	for i := range n {
		if err := mm.IndexMail(uid, fmt.Sprintf("guid-%d", i), "subject", "a@b.test", int64(i), 1000); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWALEmptyAfterClose(t *testing.T) {
	const a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	tests := []struct {
		name string
		do   func(t *testing.T, mm *MetadataManager)
	}{
		{"eviction", func(t *testing.T, mm *MetadataManager) {
			// maxOpen is 1: opening b evicts a.
			writeMessages(t, mm, b, 1)
		}},
		{"CloseUser", func(t *testing.T, mm *MetadataManager) {
			if err := mm.CloseUser(a); err != nil {
				t.Fatal(err)
			}
		}},
		{"Close", func(t *testing.T, mm *MetadataManager) {
			if err := mm.Close(); err != nil {
				t.Fatal(err)
			}
		}},
		{"cold Borrow release", func(t *testing.T, mm *MetadataManager) {
			if err := mm.CloseUser(a); err != nil {
				t.Fatal(err)
			}
			_, release, err := mm.Borrow(a)
			if err != nil {
				t.Fatal(err)
			}
			release()
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mm, err := NewMetadataManager(dir, WithMaxOpen(1))
			if err != nil {
				t.Fatal(err)
			}
			defer mm.Close()
			writeMessages(t, mm, a, 20)
			// A second connection to the file stops SQLite deleting the WAL
			// when the manager's last connection closes, so only the explicit
			// TRUNCATE checkpoint can leave it empty.
			held, err := sql.Open("sqlite", filepath.Join(dir, "metadata", "users", UserBucket(a), a+".db"))
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			if err := held.Ping(); err != nil {
				t.Fatal(err)
			}
			if got := walSize(t, dir, a); got <= 0 {
				t.Fatalf("wal before close = %d, want a non-empty log to truncate", got)
			}
			tc.do(t, mm)
			if got := walSize(t, dir, a); got > 0 {
				t.Errorf("wal after close = %d bytes, want none", got)
			}
		})
	}
}

// walBoundWhileOpen is the most the WAL of a new per-user database may reach
// while it is open and no reader holds an old snapshot. A checkpoint at 200
// pages of 1 KiB (1048-byte frames) keeps it near 210 KiB plus the frames of
// the commit that crosses the threshold; SQLite's default of 1000 pages takes
// it past 1 MiB. The bound is a literal, not derived from the constant, so
// raising the constant back towards the default fails this test too.
const walBoundWhileOpen = 400 << 10

func TestWALBoundedWhileOpen(t *testing.T) {
	dir := t.TempDir()
	mm, err := NewMetadataManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mm.Close()
	const uid = "cccccccccccccccccccccccccccccccc"
	// No reader is open: a long-lived reader pins the log whatever the
	// settings, which is a known limit and kept out of this test. Sampled
	// after every commit, so a peak between samples cannot be missed.
	var peak int64
	for i := range 3000 {
		if err := mm.IndexMail(uid, fmt.Sprintf("guid-%d", i), "a subject line", "someone@example.test", int64(i), 2000); err != nil {
			t.Fatal(err)
		}
		peak = max(peak, walSize(t, dir, uid))
	}
	// 3000 commits are enough to fill a 1000-page log (with SQLite's default
	// the log passes 1 MiB here). The floor checks the log at least reached
	// the configured checkpoint size, so the test measures a log that
	// checkpoints rather than one that never filled.
	if peak < 150<<10 {
		t.Fatalf("peak wal = %d bytes: the log never reached a checkpoint, so the test measures nothing", peak)
	}
	if peak > walBoundWhileOpen {
		t.Errorf("peak wal = %d bytes while open, want at most %d", peak, walBoundWhileOpen)
	}
}

// Every connection in the per-user pool carries the WAL settings, not just the
// one that happened to run a statement.
func TestWALSettingsOnEveryConnection(t *testing.T) {
	dir := t.TempDir()
	mm, err := NewMetadataManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mm.Close()
	const uid = "ffffffffffffffffffffffffffffffff"
	idx, release, err := mm.acquire(uid, false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx := t.Context()
	for i := range 3 {
		conn, err := idx.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Held open so the next iteration gets a different connection.
		defer conn.Close()
		var limit, autockpt int64
		if err := conn.QueryRowContext(ctx, "PRAGMA journal_size_limit").Scan(&limit); err != nil {
			t.Fatal(err)
		}
		if err := conn.QueryRowContext(ctx, "PRAGMA wal_autocheckpoint").Scan(&autockpt); err != nil {
			t.Fatal(err)
		}
		if limit != 1<<20 {
			t.Errorf("connection %d: journal_size_limit = %d, want %d", i, limit, 1<<20)
		}
		if autockpt != 200 {
			t.Errorf("connection %d: wal_autocheckpoint = %d, want 200", i, autockpt)
		}
	}
}

// A reader holding an old snapshot lets the WAL grow past the checkpoint size.
// Once it lets go, the next checkpoint resets the log and journal_size_limit
// truncates the file back; without the limit the file keeps its peak size for
// as long as the database stays open.
func TestWALTruncatedAfterReaderReleases(t *testing.T) {
	dir := t.TempDir()
	mm, err := NewMetadataManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mm.Close()
	const uid = "9999999999999999999999999999999a"
	writeMessages(t, mm, uid, 1)

	reader, err := sql.Open("sqlite", filepath.Join(dir, "metadata", "users", UserBucket(uid), uid+".db"))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	tx, err := reader.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	// The first read in a transaction takes the snapshot the checkpoint
	// cannot pass.
	if err := tx.QueryRow("SELECT count(*) FROM sqlite_master").Scan(&n); err != nil {
		t.Fatal(err)
	}

	const grown = 2 << 20
	i := 1
	for ; walSize(t, dir, uid) <= grown; i++ {
		if i > 20000 {
			t.Fatalf("wal still %d bytes after %d writes with a reader pinning it", walSize(t, dir, uid), i)
		}
		if err := mm.IndexMail(uid, fmt.Sprintf("guid-%d", i), "a subject line", "someone@example.test", int64(i), 2000); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// The next commits checkpoint the whole log (nothing pins it now) and
	// then start it again from the beginning, which is when it is cut back.
	start := i
	for ; walSize(t, dir, uid) > 1<<20; i++ {
		if i-start > 2000 {
			t.Fatalf("wal still %d bytes %d writes after the reader let go, want at most %d", walSize(t, dir, uid), i-start, 1<<20)
		}
		if err := mm.IndexMail(uid, fmt.Sprintf("guid-%d", i), "a subject line", "someone@example.test", int64(i), 2000); err != nil {
			t.Fatal(err)
		}
	}
}

// BenchmarkUserDatabaseEviction measures a write that has to evict another
// user's database first (maxOpen 1, two users alternating), which includes the
// closing checkpoint run under the manager's lock.
func BenchmarkUserDatabaseEviction(b *testing.B) {
	mm, err := NewMetadataManager(b.TempDir(), WithMaxOpen(1))
	if err != nil {
		b.Fatal(err)
	}
	defer mm.Close()
	users := []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	for _, u := range users {
		for i := range 20 {
			if err := mm.IndexMail(u, fmt.Sprintf("guid-%d", i), "subject", "a@b.test", int64(i), 1000); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.ResetTimer()
	for i := range b.N {
		if err := mm.IndexMail(users[i%2], "extra", "subject", "a@b.test", 1, 1000); err != nil {
			b.Fatal(err)
		}
	}
}

func TestUserIndexConfigPinned(t *testing.T) {
	want := map[string]interface{}{
		"scorchPersisterOptions": map[string]interface{}{
			"NumPersisterWorkers": 1,
		},
		"scorchMergePlanOptions": map[string]interface{}{
			"FloorSegmentSize": 20,
		},
	}
	if got := userIndexConfig(); !reflect.DeepEqual(got, want) {
		t.Errorf("userIndexConfig() = %v, want %v", got, want)
	}
}

func boltPageSize(t *testing.T, path string) int {
	t.Helper()
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer db.Close()
	return db.Info().PageSize
}

func TestNewUserIndexBoltPageSize(t *testing.T) {
	dir := t.TempDir()
	sm, err := NewSearchManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	const uid = "dddddddddddddddddddddddddddddddd"
	if err := sm.IndexMail(uid, "g1", "subject", "a@b.test", nil, "body", 1, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := sm.Close(); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"user": filepath.Join(dir, "search", "users", UserBucket(uid), uid, "store", "root.bolt"),
		"gal":  filepath.Join(dir, "search", "gal", "store", "root.bolt"),
	} {
		if got := boltPageSize(t, path); got != IndexBoltPageSize {
			t.Errorf("%s index bolt page size = %d, want %d", name, got, IndexBoltPageSize)
		}
	}
}

// An index made before the page size and config changed (16 KiB pages) opens,
// searches and takes new documents, and keeps its page size.
func TestOldBoltPageSizeIndexReopens(t *testing.T) {
	dir := t.TempDir()
	sm, err := NewSearchManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	const uid = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	if err := sm.IndexMail(uid, "g1", "quarterly report", "a@b.test", nil, "numbers", 1, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := sm.Close(); err != nil {
		t.Fatal(err)
	}

	// Rewrite root.bolt with 16 KiB pages, as Apple Silicon bbolt made it.
	rootPath := filepath.Join(dir, "search", "users", UserBucket(uid), uid, "store", "root.bolt")
	srcPath := rootPath + ".old"
	if err := os.Rename(rootPath, srcPath); err != nil {
		t.Fatal(err)
	}
	src, err := bolt.Open(srcPath, 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	dst, err := bolt.Open(rootPath, 0o600, &bolt.Options{PageSize: 16384})
	if err != nil {
		t.Fatal(err)
	}
	if err := bolt.Compact(dst, src, 64*1024); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(srcPath); err != nil {
		t.Fatal(err)
	}
	if got := boltPageSize(t, rootPath); got != 16384 {
		t.Fatalf("test setup: page size = %d, want 16384", got)
	}

	sm, err = NewSearchManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := sm.Search(uid, "quarterly", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].GUID != "g1" {
		t.Fatalf("search of the old index = %v, want g1", res)
	}
	if err := sm.IndexMail(uid, "g2", "annual report", "a@b.test", nil, "more numbers", 2, false, nil); err != nil {
		t.Fatal(err)
	}
	if res, err = sm.Search(uid, "annual", 10); err != nil || len(res) != 1 {
		t.Fatalf("search after indexing into the old index = %v, %v", res, err)
	}
	if err := sm.Close(); err != nil {
		t.Fatal(err)
	}
	if got := boltPageSize(t, rootPath); got != 16384 {
		t.Errorf("old index page size = %d after reopen, want it kept at 16384", got)
	}
}
