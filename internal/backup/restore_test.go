package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// rApplier applies Raft commands straight to Pebble, as the FSM does: the
// composite mailbox commands are expanded (a literal key would make every
// duplicate and interrupt test pass vacuously), and serialised.
type rApplier struct {
	mu    sync.Mutex
	ps    *store.PebbleStore
	log   []string // key prefixes of every applied command, in order
	hook  func(cmd *bongov1.RaftCommand) error
	hooks int
}

func (a *rApplier) ApplyCommand(cmd *bongov1.RaftCommand, _ time.Duration) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hook != nil {
		if err := a.hook(cmd); err != nil {
			return err
		}
	}
	key := string(cmd.Key)
	if i := strings.Index(key[1:], "/"); i > 0 && strings.HasPrefix(key, "/__") {
		a.log = append(a.log, key[:i+2])
	} else {
		a.log = append(a.log, "put")
	}
	if cmd.Op == bongov1.Op_OP_PUT && store.IsMailboxSyntheticCommand(cmd.Key) {
		_, err := store.ApplyMailboxCommand(a.ps, cmd)
		return err
	}
	switch cmd.Op {
	case bongov1.Op_OP_PUT:
		return a.ps.Set(cmd.Key, cmd.Value)
	case bongov1.Op_OP_DELETE:
		return a.ps.Delete(cmd.Key)
	}
	return nil
}

type rEnv struct {
	ps      *store.PebbleStore
	blobs   *store.BlobStore
	app     *rApplier
	ms      *store.MailboxStore
	tags    *store.TagStore
	runner  *Runner
	rs      *Restorer
	dir     string
	user    string
	address string
	leader  bool
	tick    time.Time
	raw     map[string]string // source guid -> raw message
	n       int
}

const rUser = "11111111-1111-1111-1111-111111111111"

func newREnv(t *testing.T) *rEnv {
	t.Helper()
	ps, err := store.NewPebbleStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ps.Close() })
	data := t.TempDir()
	bs, err := store.NewBlobStore(data)
	if err != nil {
		t.Fatal(err)
	}
	app := &rApplier{ps: ps}
	e := &rEnv{ps: ps, blobs: bs, app: app, user: rUser, address: "alice@example.com", leader: true,
		dir: filepath.Join(t.TempDir(), "bk"), tick: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC), raw: map[string]string{}}
	e.ms = store.NewMailboxStore(ps, app)
	e.tags = store.NewTagStore(ps, app)
	e.runner = NewRunner(func() (Snapshot, func() error) {
		s := ps.NewSnapshot()
		return s, s.Close
	}, bs, []string{data}, nil)
	e.runner.now = func() time.Time { e.tick = e.tick.Add(time.Second); return e.tick }
	e.rs = &Restorer{
		Runner: e.runner, Mailboxes: e.ms, Blobs: bs, Tags: e.tags, Quota: store.NewDomainQuotaStore(ps, app),
		Resolve:  func(who string) (string, string, error) { return Resolve(ps, who) },
		IsLeader: func() bool { return e.leader },
	}
	set := func(key string, m proto.Message) {
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := ps.Set([]byte(key), b); err != nil {
			t.Fatal(err)
		}
	}
	set("/user/"+rUser+"/profile", &bongov1.UserProfile{Email: e.address})
	set("/system/address/"+e.address, &bongov1.AddressRecord{UserId: rUser, Kind: "primary", Domain: "example.com"})
	for _, mb := range []string{"INBOX", "Archive/2026"} {
		if err := e.ms.CreateMailbox(rUser, mb); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *rEnv) guid(i int) string { return fmt.Sprintf("00000000-0000-0000-0000-%012d", i) }

// deliver adds a message with a fixed Message-ID and a unique body.
func (e *rEnv) deliver(t *testing.T, mailbox string, flags uint32, tags ...string) string {
	t.Helper()
	e.n++
	g := e.guid(e.n)
	raw := fmt.Sprintf("Message-ID: <m%d@example.com>\r\nSubject: s%d\r\n\r\nbody %d\r\n", e.n, e.n, e.n)
	h, err := e.blobs.Put([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	e.raw[g] = raw
	meta := &bongov1.MailMeta{Guid: g, MessageId: fmt.Sprintf("<m%d@example.com>", e.n), Subject: fmt.Sprintf("s%d", e.n),
		From: "bob@example.com", ReceivedAt: 1700000000 + int64(e.n), RawMessage: &bongov1.BlobRef{Hash: h}, Tags: tags}
	if _, err := e.ms.DeliverMessage(rUser, mailbox, meta, flags); err != nil {
		t.Fatal(err)
	}
	return g
}

func (e *rEnv) backup(t *testing.T) *Manifest {
	t.Helper()
	m, err := e.runner.Run(context.Background(), e.dir, e.address)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (e *rEnv) restore(t *testing.T, req RestoreRequest) (*RestoreResult, error) {
	t.Helper()
	req.Dir, req.Address = e.dir, e.address
	return e.rs.Restore(context.Background(), req)
}

// messages returns mail guid -> raw bytes of a live folder, read through the
// MailMeta blob, with the flags.
func (e *rEnv) messages(t *testing.T, mailbox string) map[string]string {
	t.Helper()
	msgs, err := e.ms.ListMessages(rUser, mailbox)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, mm := range msgs {
		raw, err := e.ps.Get([]byte("/user/" + rUser + "/mail/" + mm.MailGuid))
		if err != nil {
			t.Fatalf("mail meta of a listed message: %v", err)
		}
		var meta bongov1.MailMeta
		if err := proto.Unmarshal(raw, &meta); err != nil {
			t.Fatal(err)
		}
		rc, err := e.blobs.Get(meta.RawMessage.Hash)
		if err != nil {
			t.Fatalf("dangling blob ref in %s: %v", mailbox, err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		out[mm.MailGuid] = string(b)
	}
	return out
}

func rawsOf(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

func (e *rEnv) wipe(t *testing.T) {
	t.Helper()
	for _, mb := range []string{"INBOX", "Archive/2026"} {
		msgs, _ := e.ms.ListMessages(rUser, mb)
		for _, mm := range msgs {
			if err := e.ms.AddFlags(rUser, mb, mm.Uid, store.FlagDeleted); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := e.ms.Expunge(rUser, mb); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.ms.DeleteMailbox(rUser, "Archive/2026"); err != nil {
		t.Fatal(err)
	}
}

func TestDerivedGUID(t *testing.T) {
	base := DerivedGUID("u1", "run1", "g1")
	if len(base) != 32 || strings.ToLower(base) != base {
		t.Fatalf("derived guid %q is not 32 lower-case hex", base)
	}
	if DerivedGUID("u1", "run1", "g1") != base {
		t.Error("not stable")
	}
	for name, other := range map[string]string{
		"target": DerivedGUID("u2", "run1", "g1"),
		"run":    DerivedGUID("u1", "run2", "g1"),
		"source": DerivedGUID("u1", "run1", "g2"),
	} {
		if other == base {
			t.Errorf("guid does not depend on the %s", name)
		}
	}
}

func TestRestoredNameAndRequestParsing(t *testing.T) {
	m := &Manifest{CreatedAt: "2026-11-01T10:00:01.5Z"}
	got, err := RestoredName(m, "Archive/2026")
	if err != nil || got != "Restored 2026-11-01 10:00:01/Archive/2026" {
		t.Fatalf("RestoredName = %q, %v", got, err)
	}
	if _, err := RestoredName(&Manifest{CreatedAt: "garbage"}, "x"); err == nil {
		t.Error("bad created_at accepted")
	}

	long := make([]string, MaxRestoreMessages+1)
	for i := range long {
		long[i] = fmt.Sprintf("%032x", i)
	}
	tests := []struct {
		name    string
		in      string
		want    int
		wantErr bool
	}{
		{"empty", "", 0, false},
		{"two", "1700000000000000000-abcdef12, 00000000-0000-0000-0000-000000000001", 2, false},
		{"duplicate", "draft-1-abcdef12,draft-1-abcdef12", 1, false},
		{"slash", "a/b", 0, true},
		{"space inside", "a b", 0, true},
		{"empty element", strings.Repeat("a", 32) + ",," + strings.Repeat("b", 32), 0, true},
		{"too many", strings.Join(long, ","), 0, true},
		{"just under the cap", strings.Join(long[:MaxRestoreMessages], ","), MaxRestoreMessages, false},
		{"loose shape no longer accepted", "abc-1", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseMessages(tt.in)
			if (err != nil) != tt.wantErr || (err != nil && !errors.Is(err, ErrInvalidRequest)) || len(got) != tt.want {
				t.Errorf("ParseMessages(%q) = %v, %v", tt.in, got, err)
			}
		})
	}

	for _, at := range []string{"", "20261101T100001.000000000Z", "2026-11-01T10:00:01Z"} {
		if _, err := parseAt(at); err != nil {
			t.Errorf("parseAt(%q): %v", at, err)
		}
	}
	if _, err := parseAt("yesterday"); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("parseAt(yesterday) = %v", err)
	}
}

func TestRestoreWholeAccountIntoRestoredFolders(t *testing.T) {
	e := newREnv(t)
	if _, err := e.tags.CreateTag(rUser, "work"); err != nil {
		t.Fatal(err)
	}
	g1 := e.deliver(t, "INBOX", store.FlagSeen|store.FlagFlagged, "work", "gone")
	e.deliver(t, "INBOX", store.FlagDeleted|store.FlagRecent)
	e.deliver(t, "Archive/2026", 0)
	wantInbox := rawsOf(e.messages(t, "INBOX"))
	wantArchive := rawsOf(e.messages(t, "Archive/2026"))
	m := e.backup(t)

	e.wipe(t)
	if err := e.ps.Delete([]byte("/user/" + rUser + "/tag/work")); err != nil {
		t.Fatal(err)
	}
	res, err := e.restore(t, RestoreRequest{})
	if err != nil || !res.Complete {
		t.Fatalf("restore: %+v, %v", res, err)
	}
	stamp, _ := runStamp(m)
	if res.Run != stamp {
		t.Errorf("run = %q, want %q", res.Run, stamp)
	}
	parent := "Restored 2026-11-01 10:00:01"
	if got := rawsOf(e.messages(t, parent+"/INBOX")); !slices.Equal(got, wantInbox) {
		t.Errorf("INBOX copy = %q, want %q", got, wantInbox)
	}
	if got := rawsOf(e.messages(t, parent+"/Archive/2026")); !slices.Equal(got, wantArchive) {
		t.Errorf("Archive copy = %q, want %q", got, wantArchive)
	}
	if _, err := e.ms.GetMailbox(rUser, parent); err != nil {
		t.Errorf("parent folder missing: %v", err)
	}
	// Flags: \Seen and \Flagged kept, \Deleted and \Recent cleared.
	msgs, _ := e.ms.ListMessages(rUser, parent+"/INBOX")
	for _, mm := range msgs {
		if mm.Flags&(store.FlagDeleted|store.FlagRecent) != 0 {
			t.Errorf("restored flags %d keep \\Deleted or \\Recent", mm.Flags)
		}
		if mm.MailGuid == DerivedGUID(rUser, stamp, g1) && mm.Flags != store.FlagSeen|store.FlagFlagged {
			t.Errorf("flags = %d, want seen+flagged", mm.Flags)
		}
	}
	// Tag: the definition that exists again keeps its tag; the one with no
	// definition is dropped.
	raw, err := e.ps.Get([]byte("/user/" + rUser + "/mail/" + DerivedGUID(rUser, stamp, g1)))
	if err != nil {
		t.Fatal(err)
	}
	var meta bongov1.MailMeta
	_ = proto.Unmarshal(raw, &meta)
	if !slices.Equal(meta.Tags, []string{"work"}) {
		t.Errorf("tags = %v, want [work]", meta.Tags)
	}
	if res.TagsCreated != 1 {
		t.Errorf("tags created = %d, want 1", res.TagsCreated)
	}
	// The original folders were not touched by a restored-mode restore.
	if _, err := e.ms.GetMailbox(rUser, "Archive/2026"); err == nil {
		t.Error("restored mode re-created the original folder")
	}
	// A new folder carries a fresh UIDVALIDITY, not 1.
	mb, _ := e.ms.GetMailbox(rUser, parent+"/INBOX")
	if mb.UidValidity <= 1 {
		t.Errorf("UidValidity = %d", mb.UidValidity)
	}
}

func TestRestoreOneMailboxAndSelectedMessages(t *testing.T) {
	e := newREnv(t)
	g1 := e.deliver(t, "INBOX", 0)
	e.deliver(t, "INBOX", 0)
	e.deliver(t, "Archive/2026", 0)
	e.backup(t)

	res, err := e.restore(t, RestoreRequest{Mailbox: "Archive/2026"})
	if err != nil || len(res.Mailboxes) != 1 || res.Mailboxes[0].Source != "Archive/2026" || res.Mailboxes[0].Restored != 1 {
		t.Fatalf("mailbox restore: %+v, %v", res, err)
	}
	if _, err := e.restore(t, RestoreRequest{Mailbox: "Nope"}); !errors.Is(err, ErrMailboxNotFound) {
		t.Errorf("unknown mailbox: %v", err)
	}

	res, err = e.restore(t, RestoreRequest{Messages: []string{g1, e.guid(99)}})
	if err != nil || len(res.Mailboxes) != 1 || res.Mailboxes[0].Restored != 1 || !slices.Equal(res.NotFound, []string{e.guid(99)}) {
		t.Fatalf("messages restore: %+v, %v", res, err)
	}
	if _, err := e.restore(t, RestoreRequest{Messages: []string{e.guid(98)}}); !errors.Is(err, ErrNoBackup) {
		t.Errorf("no listed message in the run: %v", err)
	}
}

// A blob the backup directory holds under the wrong content, a size over the
// bound or as a symlink is never restored, no message references it, and the
// other messages come through.
func TestRestoreRefusesTamperedBlobs(t *testing.T) {
	for _, kind := range []string{"content", "oversize", "symlink", "missing"} {
		t.Run(kind, func(t *testing.T) {
			e := newREnv(t)
			bad := e.deliver(t, "INBOX", 0)
			e.deliver(t, "INBOX", 0)
			e.backup(t)

			raw, _ := e.ps.Get([]byte("/user/" + rUser + "/mail/" + bad))
			var meta bongov1.MailMeta
			_ = proto.Unmarshal(raw, &meta)
			hash := meta.RawMessage.Hash
			path := filepath.Join(e.dir, BlobPath(hash))
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "content":
				if err := os.WriteFile(path, []byte("planted"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				e.rs.MaxBlobBytes = 8
				if err := os.WriteFile(path, []byte(e.raw[bad]), 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				other := filepath.Join(t.TempDir(), "x")
				if err := os.WriteFile(other, []byte(e.raw[bad]), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, path); err != nil {
					t.Fatal(err)
				}
			}
			// A leftover store copy must not mask the check: drop it.
			e.wipe(t)
			if err := e.blobs.Delete(hash); err != nil {
				t.Fatal(err)
			}

			res, err := e.restore(t, RestoreRequest{})
			if err != nil || !res.Complete {
				t.Fatalf("restore: %+v, %v", res, err)
			}
			var skipped, restored int
			for _, mb := range res.Mailboxes {
				if kind == "missing" {
					skipped += mb.SkippedNoBody
				} else {
					skipped += mb.SkippedCorrupt
				}
				restored += mb.Restored
			}
			if kind == "oversize" {
				// Every blob is over the 8 byte bound here.
				if restored != 0 || res.Skipped() != 2 {
					t.Fatalf("oversize: restored=%d skipped=%d", restored, res.Skipped())
				}
				return
			}
			if skipped != 1 || restored != 1 {
				t.Fatalf("skipped=%d restored=%d, want 1 and 1: %+v", skipped, restored, res)
			}
			// No MailMeta of the account references the refused blob, and
			// the store holds no object under that name.
			it, err := e.ps.PrefixScan([]byte("/user/" + rUser + "/mail/"))
			if err != nil {
				t.Fatal(err)
			}
			defer it.Close()
			for it.Next() {
				v, _ := it.Value()
				var m bongov1.MailMeta
				_ = proto.Unmarshal(v, &m)
				if m.Guid != bad && m.RawMessage.GetHash() == hash {
					t.Errorf("a restored MailMeta references the tampered blob")
				}
			}
			if e.blobs.Exists(hash) {
				t.Errorf("tampered bytes reached the blob store under %s", hash)
			}
		})
	}
}

func TestRestoreInterruptedThenRerunHasNoDuplicates(t *testing.T) {
	e := newREnv(t)
	for range 5 {
		e.deliver(t, "INBOX", 0)
	}
	for range 3 {
		e.deliver(t, "Archive/2026", 0)
	}
	e.backup(t)
	e.wipe(t)

	boom := errors.New("simulated failure")
	e.rs.afterDeliver = func(n int) error {
		if n == 4 {
			return boom
		}
		return nil
	}
	res, err := e.restore(t, RestoreRequest{})
	if !errors.Is(err, boom) || res == nil || res.Complete {
		t.Fatalf("interrupted restore: %+v, %v", res, err)
	}
	first := 0
	for _, mb := range res.Mailboxes {
		first += mb.Restored
	}
	if first != 4 {
		t.Fatalf("first run restored %d, want 4", first)
	}

	e.rs.afterDeliver = nil
	res, err = e.restore(t, RestoreRequest{Dir: e.dir, At: res.Run})
	if err != nil || !res.Complete {
		t.Fatalf("rerun: %+v, %v", res, err)
	}
	var restored, present int
	for _, mb := range res.Mailboxes {
		restored += mb.Restored
		present += mb.AlreadyPresent
	}
	if restored != 4 || present != first {
		t.Errorf("rerun restored=%d already_present=%d, want 4 and %d", restored, present, first)
	}
	parent := "Restored 2026-11-01 10:00:01"
	inbox, archive := e.messages(t, parent+"/INBOX"), e.messages(t, parent+"/Archive/2026")
	if len(inbox) != 5 || len(archive) != 3 {
		t.Fatalf("counts after rerun: inbox %d archive %d", len(inbox), len(archive))
	}
	ids := map[string]bool{}
	for _, raw := range append(rawsOf(inbox), rawsOf(archive)...) {
		id, _, _ := strings.Cut(raw, "\r\n")
		if ids[id] {
			t.Errorf("duplicate %s", id)
		}
		ids[id] = true
	}
	// A third run changes nothing.
	res, err = e.restore(t, RestoreRequest{At: res.Run})
	if err != nil {
		t.Fatal(err)
	}
	for _, mb := range res.Mailboxes {
		if mb.Restored != 0 {
			t.Errorf("third run restored %d in %s", mb.Restored, mb.Source)
		}
	}
}

func TestRestoreReplaceSavesFirstAndRemovesOnlyAfterDelivery(t *testing.T) {
	e := newREnv(t)
	kept := e.deliver(t, "INBOX", 0)
	lost := e.deliver(t, "INBOX", 0)
	userDeleted := e.deliver(t, "INBOX", 0)
	e.backup(t)

	// After the backup: one message is deleted, one arrives, and the user
	// flags a backed-up message \Deleted without expunging it.
	msgs, _ := e.ms.ListMessages(rUser, "INBOX")
	byGUID := map[string]uint32{}
	for _, mm := range msgs {
		byGUID[mm.MailGuid] = mm.Uid
	}
	if err := e.ms.ExpungeUIDs(rUser, "INBOX", []uint32{byGUID[lost]}); err != nil {
		t.Fatal(err)
	}
	if err := e.ms.AddFlags(rUser, "INBOX", byGUID[userDeleted], store.FlagDeleted); err != nil {
		t.Fatal(err)
	}
	extra := e.deliver(t, "INBOX", 0)

	manifestsBefore := countManifests(t, e.dir)
	var order []string
	e.app.hook = func(cmd *bongov1.RaftCommand) error {
		key := string(cmd.Key)
		switch {
		case strings.HasPrefix(key, "/__mailbox_deliver__/"):
			order = append(order, "deliver")
		case strings.HasPrefix(key, "/__mailbox_expunge__/") || strings.HasPrefix(key, "/__mailbox_expunge_uids__/"):
			order = append(order, "expunge")
		}
		return nil
	}
	var sawSafetyManifest bool
	e.rs.beforeWrite = func() { sawSafetyManifest = countManifests(t, e.dir) == manifestsBefore+1 }

	res, err := e.restore(t, RestoreRequest{Mode: ModeReplace})
	if err != nil || !res.Complete {
		t.Fatalf("replace: %+v, %v", res, err)
	}
	if !sawSafetyManifest || res.SafetyBackup == "" {
		t.Errorf("no safety backup before the first write (manifest seen: %v, stamp %q)", sawSafetyManifest, res.SafetyBackup)
	}
	// Every delivery comes before the first expunge.
	firstExpunge := slices.Index(order, "expunge")
	if firstExpunge < 0 || slices.Contains(order[firstExpunge:], "deliver") {
		t.Errorf("order = %v, want every deliver before the first expunge", order)
	}
	got := e.messages(t, "INBOX")
	if _, ok := got[kept]; !ok {
		t.Error("an unchanged backed-up message was replaced")
	}
	if _, ok := got[userDeleted]; !ok {
		t.Error("a backed-up message the user flagged \\Deleted was removed")
	}
	// The message deleted after the backup is back, as a derived copy.
	stamp := res.Run
	if _, ok := got[DerivedGUID(rUser, stamp, lost)]; !ok {
		t.Error("the deleted message was not restored")
	}
	if _, ok := got[extra]; ok {
		t.Error("a message that is not in the backup survived the rollback")
	}
	if len(got) != 3 {
		t.Errorf("folder has %d messages, want 3", len(got))
	}
	if boxRes(res, "INBOX").Expunged != 1 {
		t.Errorf("expunged = %d, want 1", res.Mailboxes[0].Expunged)
	}
	// The safety run holds the pre-rollback state, including the extra message.
	ms, _, err := listBackups(mustTree(t, e.dir), rUser)
	if err != nil || len(ms) != 2 {
		t.Fatalf("manifests: %d, %v", len(ms), err)
	}
}

func TestRestoreReplaceFailureLeavesExtrasNotLosses(t *testing.T) {
	e := newREnv(t)
	for range 3 {
		e.deliver(t, "INBOX", 0)
	}
	e.backup(t)
	extra := e.deliver(t, "INBOX", 0)
	msgs, _ := e.ms.ListMessages(rUser, "INBOX")
	var firstUID uint32
	for _, mm := range msgs {
		if firstUID == 0 || mm.Uid < firstUID {
			firstUID = mm.Uid
		}
	}
	if err := e.ms.ExpungeUIDs(rUser, "INBOX", []uint32{firstUID}); err != nil {
		t.Fatal(err)
	}
	e.rs.afterDeliver = func(int) error { return errors.New("stop") }
	res, err := e.restore(t, RestoreRequest{Mode: ModeReplace})
	if err == nil || res == nil || res.Complete {
		t.Fatalf("expected a partial result: %+v, %v", res, err)
	}
	if _, ok := e.messages(t, "INBOX")[extra]; !ok {
		t.Error("a failed rollback removed a live message")
	}
}

func TestRestoreReplaceWithMessagesRemovesNothing(t *testing.T) {
	e := newREnv(t)
	g := e.deliver(t, "INBOX", 0)
	e.backup(t)
	extra := e.deliver(t, "INBOX", 0)
	msgs, _ := e.ms.ListMessages(rUser, "INBOX")
	for _, mm := range msgs {
		if mm.MailGuid == g {
			_ = e.ms.ExpungeUIDs(rUser, "INBOX", []uint32{mm.Uid})
		}
	}
	res, err := e.restore(t, RestoreRequest{Mode: ModeReplace, Messages: []string{g}})
	if err != nil || res.Mailboxes[0].Restored != 1 || res.Mailboxes[0].Expunged != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	got := e.messages(t, "INBOX")
	if _, ok := got[extra]; !ok || len(got) != 2 {
		t.Errorf("messages = %d, extra kept = %v", len(got), ok)
	}
}

func TestRestoreQuota(t *testing.T) {
	e := newREnv(t)
	e.deliver(t, "INBOX", 0)
	e.backup(t)
	b, _ := proto.Marshal(&bongov1.UserProfile{Email: e.address, QuotaBytes: 10})
	if err := e.ps.Set([]byte("/user/"+rUser+"/profile"), b); err != nil {
		t.Fatal(err)
	}
	usage := []byte{9, 0, 0, 0, 0, 0, 0, 0}
	if err := e.ps.Set([]byte("/user/"+rUser+"/usage"), usage); err != nil {
		t.Fatal(err)
	}
	before := len(e.app.log)
	if _, err := e.restore(t, RestoreRequest{}); !errors.Is(err, ErrOverQuota) {
		t.Fatalf("over quota: %v", err)
	}
	if len(e.app.log) != before {
		t.Errorf("a refused restore wrote %d commands", len(e.app.log)-before)
	}
	res, err := e.restore(t, RestoreRequest{IgnoreQuota: true})
	if err != nil || !res.Complete {
		t.Fatalf("with override: %+v, %v", res, err)
	}
}

func TestRestoreRefusals(t *testing.T) {
	e := newREnv(t)
	e.deliver(t, "INBOX", 0)
	e.backup(t)

	e.leader = false
	if _, err := e.restore(t, RestoreRequest{}); !errors.Is(err, ErrNotLeader) {
		t.Errorf("follower: %v", err)
	}
	e.leader = true

	if _, err := e.rs.Restore(context.Background(), RestoreRequest{Dir: e.dir, Address: "ghost@example.com"}); !errors.Is(err, ErrAccountNotFound) {
		t.Errorf("missing account: %v", err)
	}
	if _, err := e.restore(t, RestoreRequest{Mode: "wipe"}); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("bad mode: %v", err)
	}
	if _, err := e.restore(t, RestoreRequest{Messages: []string{"../x"}}); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("bad guid: %v", err)
	}
	if _, err := e.rs.Restore(context.Background(), RestoreRequest{Dir: "relative", Address: e.address}); !errors.Is(err, ErrInvalidDir) {
		t.Errorf("relative dir: %v", err)
	}
	if _, err := e.restore(t, RestoreRequest{At: "2000-01-01T00:00:00Z"}); !errors.Is(err, ErrNoBackup) {
		t.Errorf("--at before every run: %v", err)
	}

	// Busy while a backup runs.
	e.runner.sem <- struct{}{}
	if _, err := e.restore(t, RestoreRequest{}); !errors.Is(err, ErrBusy) {
		t.Errorf("busy: %v", err)
	}
	<-e.runner.sem

	// A leftover lock refuses a second restore.
	tr := mustTree(t, e.dir)
	unlock, err := tr.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.restore(t, RestoreRequest{}); !errors.Is(err, ErrLocked) {
		t.Errorf("locked: %v", err)
	}
	unlock()
}

// A deleted account whose backup is still present is not restored into: the
// restore refuses with ErrAccountNotFound before writing anything, never
// recreates the profile and never falls back to the backup's old user id.
// Unlike the ghost case in TestRestoreRefusals, the address here has a backup.
func TestRestoreIntoDeletedAccountRefused(t *testing.T) {
	tests := []struct {
		name   string
		delete []string
	}{
		{"profile and address gone", []string{"/user/" + rUser + "/profile", "/system/address/alice@example.com"}},
		{"profile gone, address record left", []string{"/user/" + rUser + "/profile"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newREnv(t)
			e.deliver(t, "INBOX", 0)
			if m := e.backup(t); m == nil {
				t.Fatal("setup: no backup run")
			}
			for _, k := range tt.delete {
				if err := e.ps.Delete([]byte(k)); err != nil {
					t.Fatal(err)
				}
			}
			e.app.mu.Lock()
			before := len(e.app.log)
			e.app.mu.Unlock()

			res, err := e.restore(t, RestoreRequest{})
			if !errors.Is(err, ErrAccountNotFound) {
				t.Fatalf("restore into a deleted account: %+v, %v; want ErrAccountNotFound", res, err)
			}
			e.app.mu.Lock()
			wrote := slices.Clone(e.app.log[before:])
			e.app.mu.Unlock()
			if len(wrote) != 0 {
				t.Errorf("refused restore applied commands: %v", wrote)
			}
			if _, err := e.ps.Get([]byte("/user/" + rUser + "/profile")); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("profile after refused restore: %v, want not found", err)
			}
		})
	}
}

func TestRestoreAmbiguousAndRecreatedAccount(t *testing.T) {
	e := newREnv(t)
	e.deliver(t, "INBOX", 0)
	e.backup(t)

	// The same address backed up under another (deleted) user id.
	old := "22222222-2222-2222-2222-222222222222"
	tr := mustTree(t, e.dir)
	writeFixture(t, tr, old, e.address, []byte(Magic), time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC))
	if _, err := e.restore(t, RestoreRequest{}); !errors.Is(err, ErrAmbiguousSource) {
		t.Fatalf("ambiguous: %v", err)
	}
	if _, err := ListRuns(e.dir, e.address, ""); !errors.Is(err, ErrAmbiguousSource) {
		t.Errorf("list ambiguous: %v", err)
	}
	res, err := e.restore(t, RestoreRequest{SourceUser: rUser})
	if err != nil || !res.Complete {
		t.Fatalf("with --source-user: %+v, %v", res, err)
	}
	runs, err := ListRuns(e.dir, e.address, old)
	if err != nil || len(runs) != 1 || runs[0].UserID != old {
		t.Errorf("list of the old user: %v, %v", runs, err)
	}
}

// A backup of a deleted account that was created again under a new id is
// restored into the new id.
func TestRestoreIntoRecreatedAccount(t *testing.T) {
	e := newREnv(t)
	e.deliver(t, "INBOX", 0)
	want := rawsOf(e.messages(t, "INBOX"))
	e.backup(t)

	// Delete the account and create it again under a new id.
	newID := "33333333-3333-3333-3333-333333333333"
	for _, k := range []string{"/user/" + rUser + "/profile"} {
		if err := e.ps.Delete([]byte(k)); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]proto.Message{
		"/user/" + newID + "/profile":  &bongov1.UserProfile{Email: e.address},
		"/system/address/" + e.address: &bongov1.AddressRecord{UserId: newID, Kind: "primary", Domain: "example.com"},
	} {
		b, _ := proto.Marshal(v)
		if err := e.ps.Set([]byte(k), b); err != nil {
			t.Fatal(err)
		}
	}
	res, err := e.restore(t, RestoreRequest{})
	if err != nil || !res.Complete || boxRes(res, "INBOX").Restored != 1 {
		t.Fatalf("restore: %+v, %v", res, err)
	}
	target := boxRes(res, "INBOX").Target
	msgs, err := e.ms.ListMessages(newID, target)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("the new account's folder: %v, %v", msgs, err)
	}
	if want[0] == "" {
		t.Fatal("setup")
	}
	if _, err := e.ms.GetMailbox(rUser, target); err == nil {
		t.Error("the restore wrote into the deleted account's keyspace")
	}
}

func TestRestoreAtChoosesCompleteRun(t *testing.T) {
	e := newREnv(t)
	e.deliver(t, "INBOX", 0)
	m1 := e.backup(t)
	e.deliver(t, "INBOX", 0)
	m2 := e.backup(t)
	e.deliver(t, "INBOX", 0)
	m3 := e.backup(t)

	count := func(res *RestoreResult) int {
		n := 0
		for _, mb := range res.Mailboxes {
			n += mb.Restored
		}
		return n
	}
	s1, _ := runStamp(m1)
	s2, _ := runStamp(m2)
	s3, _ := runStamp(m3)

	res, err := e.restore(t, RestoreRequest{})
	if err != nil || res.Run != s3 || count(res) != 3 {
		t.Fatalf("latest: %+v, %v", res, err)
	}
	// By stamp, and by a time between the first and second runs.
	res, err = e.restore(t, RestoreRequest{At: s2})
	if err != nil || res.Run != s2 {
		t.Fatalf("at stamp: %+v, %v", res, err)
	}
	between := time.Date(2026, 11, 1, 10, 0, 1, 500_000_000, time.UTC).Format(time.RFC3339Nano)
	res, err = e.restore(t, RestoreRequest{At: between})
	if err != nil || res.Run != s1 {
		t.Fatalf("at time: %+v, %v", res, err)
	}

	// The newest run loses its manifest (an unfinished run): it is skipped.
	if err := os.Remove(filepath.Join(e.dir, usersDir, rUser, "manifest-"+s3+".json")); err != nil {
		t.Fatal(err)
	}
	res, err = e.restore(t, RestoreRequest{})
	if err != nil || res.Run != s2 {
		t.Fatalf("incomplete newest: %+v, %v", res, err)
	}
	// The next one fails its key file digest: the older run is chosen.
	kf := filepath.Join(e.dir, usersDir, rUser, "keys-"+s2+".bkv")
	f, err := os.OpenFile(kf, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("x")
	_ = f.Close()
	res, err = e.restore(t, RestoreRequest{})
	if err != nil || res.Run != s1 {
		t.Fatalf("digest mismatch: %+v, %v", res, err)
	}
	kf = filepath.Join(e.dir, usersDir, rUser, "keys-"+s1+".bkv")
	f, _ = os.OpenFile(kf, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("x")
	_ = f.Close()
	if _, err := e.restore(t, RestoreRequest{}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("every run damaged: %v", err)
	}
}

func TestListRunsReportsPartialRuns(t *testing.T) {
	e := newREnv(t)
	g := e.deliver(t, "INBOX", 0)
	raw, _ := e.ps.Get([]byte("/user/" + rUser + "/mail/" + g))
	var meta bongov1.MailMeta
	_ = proto.Unmarshal(raw, &meta)
	// The blob is gone from the live store before the backup.
	if err := e.blobs.Delete(meta.RawMessage.Hash); err != nil {
		t.Skipf("no blob delete: %v", err)
	}
	e.backup(t)
	runs, err := ListRuns(e.dir, e.address, "")
	if err != nil || len(runs) != 1 || !runs[0].Partial || runs[0].BlobsMissing != 1 {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
	// A run with a missing blob restores what has a body and counts the rest.
	res, err := e.restore(t, RestoreRequest{})
	if err != nil || boxRes(res, "INBOX").SkippedNoBody != 1 || boxRes(res, "INBOX").Restored != 0 {
		t.Fatalf("partial run: %+v, %v", res, err)
	}
	if got := e.messages(t, boxRes(res, "INBOX").Target); len(got) != 0 {
		t.Errorf("a message without a body was restored: %v", got)
	}
}

func TestRestoreInvalidTargetNameIsSkippedAndCounted(t *testing.T) {
	e := newREnv(t)
	long := strings.Repeat("a", 250)
	if err := e.ms.CreateMailbox(rUser, long); err != nil {
		t.Fatal(err)
	}
	e.deliver(t, long, 0)
	e.deliver(t, "INBOX", 0)
	e.backup(t)
	res, err := e.restore(t, RestoreRequest{})
	if err != nil || !res.Complete {
		t.Fatalf("%+v, %v", res, err)
	}
	var bad, ok int
	for _, mb := range res.Mailboxes {
		bad += mb.SkippedInvalidName
		ok += mb.Restored
	}
	if bad != 1 || ok != 1 {
		t.Errorf("invalid=%d restored=%d, want 1 and 1", bad, ok)
	}
}

func boxRes(res *RestoreResult, source string) MailboxResult {
	for _, mb := range res.Mailboxes {
		if mb.Source == source {
			return mb
		}
	}
	return MailboxResult{}
}

func countManifests(t *testing.T, dir string) int {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(dir, usersDir, rUser))
	if err != nil {
		return 0
	}
	n := 0
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), "manifest-") {
			n++
		}
	}
	return n
}

func mustTree(t *testing.T, dir string) *tree {
	t.Helper()
	tr, err := openTree(mustResolve(t, dir), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func TestSealMetaRefusesForgedLayoutAndFixesSizes(t *testing.T) {
	rs := &Restorer{}
	skel, att := "a", "b"
	sizes := map[string]int64{skel: 10, att: 5}
	lit := func(n int64) *bongov1.MessageSegment {
		return &bongov1.MessageSegment{Kind: bongov1.MessageSegment_LITERAL, Length: n}
	}
	at := func(i int32) *bongov1.MessageSegment {
		return &bongov1.MessageSegment{Kind: bongov1.MessageSegment_ATTACHMENT, AttachmentIndex: i}
	}
	tests := []struct {
		name   string
		layout []*bongov1.MessageSegment
		atts   int
		ok     bool
	}{
		{"valid", []*bongov1.MessageSegment{lit(4), at(0), lit(6)}, 1, true},
		{"overflowing literal", []*bongov1.MessageSegment{lit(1), lit(math.MaxInt64)}, 1, false},
		{"negative literal", []*bongov1.MessageSegment{lit(-1), lit(11)}, 1, false},
		{"short of skeleton", []*bongov1.MessageSegment{lit(4)}, 1, false},
		{"index out of range", []*bongov1.MessageSegment{lit(10), at(1)}, 1, false},
		{"negative index", []*bongov1.MessageSegment{lit(10), at(-1)}, 1, false},
		{"unknown kind", []*bongov1.MessageSegment{{Kind: 9}, lit(10)}, 1, false},
		{"too many segments", append(slices.Repeat([]*bongov1.MessageSegment{at(0)}, maxLayoutSegments), lit(10)), 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			meta := &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: skel, Size: -7}, Layout: tc.layout}
			for range tc.atts {
				meta.Attachments = append(meta.Attachments, &bongov1.BlobRef{Hash: att, Size: 0})
			}
			if got := rs.sealMeta(meta, sizes); got != tc.ok {
				t.Fatalf("sealMeta = %v, want %v", got, tc.ok)
			}
			if tc.ok && (meta.RawMessage.Size != 10 || meta.Attachments[0].Size != 5) {
				t.Errorf("sizes not rewritten: %d %d", meta.RawMessage.Size, meta.Attachments[0].Size)
			}
		})
	}
	t.Run("amplification", func(t *testing.T) {
		rs := &Restorer{MaxBlobBytes: 12}
		meta := &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: skel},
			Attachments: []*bongov1.BlobRef{{Hash: att}},
			Layout:      append(slices.Repeat([]*bongov1.MessageSegment{at(0)}, 3), lit(10))}
		if rs.sealMeta(meta, sizes) {
			t.Fatal("repeated attachment segments past the bound were accepted")
		}
	})
}

func TestRestoreSkipsForgedLayoutAndSize(t *testing.T) {
	e := newREnv(t)
	good := e.deliver(t, "INBOX", 0)
	raw := "Message-ID: <forged@example.com>\r\n\r\nx\r\n"
	h, err := e.blobs.Put([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	forged := &bongov1.MailMeta{Guid: e.guid(900), MessageId: "<forged@example.com>", RawMessage: &bongov1.BlobRef{Hash: h, Size: int64(len(raw))},
		Layout: []*bongov1.MessageSegment{
			{Kind: bongov1.MessageSegment_LITERAL, Length: 1},
			{Kind: bongov1.MessageSegment_LITERAL, Length: math.MaxInt64},
		}}
	if _, err := e.ms.DeliverMessage(rUser, "INBOX", forged, 0); err != nil {
		t.Fatal(err)
	}
	liar := &bongov1.MailMeta{Guid: e.guid(901), MessageId: "<liar@example.com>", RawMessage: &bongov1.BlobRef{Hash: h, Size: 0}}
	if _, err := e.ms.DeliverMessage(rUser, "INBOX", liar, 0); err != nil {
		t.Fatal(err)
	}
	e.backup(t)
	e.wipe(t)
	_ = good

	res, err := e.restore(t, RestoreRequest{Mailbox: "INBOX"})
	if err != nil || !res.Complete {
		t.Fatalf("restore: %+v, %v", res, err)
	}
	var corrupt, restored int
	for _, mb := range res.Mailboxes {
		corrupt += mb.SkippedCorrupt
		restored += mb.Restored
	}
	if corrupt != 1 || restored != 2 {
		t.Fatalf("corrupt=%d restored=%d, want 1 and 2: %+v", corrupt, restored, res)
	}
	it, err := e.ps.PrefixScan([]byte("/user/" + rUser + "/mail/"))
	if err != nil {
		t.Fatal(err)
	}
	defer it.Close()
	for it.Next() {
		v, _ := it.Value()
		var m bongov1.MailMeta
		_ = proto.Unmarshal(v, &m)
		if m.Guid == e.guid(900) || m.Guid == e.guid(901) || m.Guid == good {
			continue // the unswept originals, not restored copies
		}
		if len(m.Layout) > 0 {
			t.Errorf("a forged layout was restored")
		}
		if m.RawMessage.GetHash() == h && m.RawMessage.Size != int64(len(raw)) {
			t.Errorf("restored size %d, want verified %d", m.RawMessage.Size, len(raw))
		}
	}
}
