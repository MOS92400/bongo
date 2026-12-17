package cluster

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"

	"github.com/bongo-project/bongo/internal/store"
)

func userDBFiles(t *testing.T, dir, userID string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(filepath.Join(dir, "metadata", "users"), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && filepath.Base(p) == userID+".db" {
			found = append(found, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// A user with only contacts and events indexes through Bleve alone, so the
// rebuild must not create an empty SQLite database for them. u2 has mail and
// is the positive control: its database is created.
func TestRebuildCreatesNoSQLiteForUserWithoutMail(t *testing.T) {
	env := newFSMTestEnv(t)
	sm, err := store.NewSearchManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sm.Close() })

	put := func(key string, m proto.Message) {
		t.Helper()
		v, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := env.pebble.Set([]byte(key), v); err != nil {
			t.Fatal(err)
		}
	}
	put("/user/u1/contact/c1", &bongov1.Contact{Guid: "c1", DisplayName: "Alice Example", Email: "alice@example.test"})
	put("/user/u1/event/e1", &bongov1.Event{Guid: "e1", Title: "Planning meeting"})
	put("/user/u2/mail/m1", &bongov1.MailMeta{Guid: "m1", Subject: "Hello", From: "a@example.com", ReceivedAt: 1700000000})

	if err := rebuildDerivedIndexes(env.pebble, env.blobs, env.metadata, sm, testLogger()); err != nil {
		t.Fatal(err)
	}

	if cs, err := sm.SearchContacts("u1", "alice", 10); err != nil || len(cs) != 1 {
		t.Errorf("contact not in bleve: %+v, %v", cs, err)
	}
	if es, err := sm.SearchEvents("u1", "planning", 10); err != nil || len(es) != 1 {
		t.Errorf("event not in bleve: %+v, %v", es, err)
	}
	if got := userDBFiles(t, env.dir, "u1"); len(got) != 0 {
		t.Errorf("SQLite files created for a user with no mail: %v", got)
	}
	if got := userDBFiles(t, env.dir, "u2"); len(got) != 1 {
		t.Errorf("u2 (with mail) has %d SQLite files, want 1", len(got))
	}
}

// A user whose mail is all gone from Pebble but whose database still holds
// rows must have them cleared by the catch-up: laziness must not skip it.
func TestRebuildUserMailClearsStaleRowsWithoutMail(t *testing.T) {
	env := newFSMTestEnv(t)
	profile, _ := proto.Marshal(&bongov1.UserProfile{Email: "u1@example.com"})
	if err := env.pebble.Set([]byte("/user/u1/profile"), profile); err != nil {
		t.Fatal(err)
	}
	idx, release, err := env.metadata.Borrow("u1")
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.IndexMail("stale", "s", "a@example.com", 1, 10); err != nil {
		t.Fatal(err)
	}
	release()
	if got := sqliteGUIDs(t, env, "u1"); !slices.Equal(got, []string{"stale"}) {
		t.Fatalf("setup: rows = %v", got)
	}

	if _, err := rebuildUserMail(env.pebble, env.blobs, env.metadata, nil, "u1", testLogger()); err != nil {
		t.Fatal(err)
	}
	if got := sqliteGUIDs(t, env, "u1"); len(got) != 0 {
		t.Errorf("stale rows survived: %v", got)
	}
}
