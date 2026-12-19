package export

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/importer"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// testApplier applies commands straight to Pebble, with the mailbox and grant
// composite commands expanded as the FSM does, serialised as the FSM is.
type testApplier struct {
	mu sync.Mutex
	ps *store.PebbleStore
}

func (a *testApplier) ApplyCommand(cmd *bongov1.RaftCommand, _ time.Duration) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cmd.Op == bongov1.Op_OP_PUT && store.IsMailboxSyntheticCommand(cmd.Key) {
		_, err := store.ApplyMailboxCommand(a.ps, cmd)
		return err
	}
	if cmd.Op == bongov1.Op_OP_PUT && store.IsACLSyntheticCommand(cmd.Key) {
		return store.ApplyACLCommand(a.ps, cmd)
	}
	switch cmd.Op {
	case bongov1.Op_OP_PUT:
		return a.ps.Set(cmd.Key, cmd.Value)
	case bongov1.Op_OP_DELETE:
		return a.ps.Delete(cmd.Key)
	}
	return nil
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	t     *testing.T
	dir   string
	ps    *store.PebbleStore
	bs    *store.BlobStore
	mb    *store.MailboxStore
	cons  *store.ContactStore
	cals  *store.CalendarStore
	evs   *store.EventStore
	tasks *store.TaskStore
	ap    *testApplier
	clock *testClock
	// low is what LowDisk answers; lowDisk, when set, replaces it.
	low     atomic.Bool
	lowDisk func() bool
	m       *Manager
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	ps, err := store.NewPebbleStore(filepath.Join(dir, "pebble"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ps.Close() })
	bs, err := store.NewBlobStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ap := &testApplier{ps: ps}
	e := &env{
		t: t, dir: dir, ps: ps, bs: bs, ap: ap,
		mb:    store.NewMailboxStore(ps, ap),
		cons:  store.NewContactStore(ps, ap),
		cals:  store.NewCalendarStore(ps, ap),
		evs:   store.NewEventStore(ps, ap),
		tasks: store.NewTaskStore(ps, ap),
		clock: &testClock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)},
	}
	e.m = e.newManager()
	return e
}

func (e *env) newManager() *Manager {
	m := New(Config{
		DataDir: e.dir, Pebble: e.ps, Mailboxes: e.mb, Contacts: e.cons, Calendars: e.cals,
		Events: e.evs, Tasks: e.tasks, Blobs: e.bs,
		WriteVCards: func(w io.Writer, cs []*bongov1.Contact) error {
			for _, c := range cs {
				if _, err := w.Write(c.VcardRaw); err != nil {
					return err
				}
			}
			return nil
		},
		CalendarICS: func(events []*bongov1.Event, tasks []*bongov1.Task) ([]byte, error) {
			var b strings.Builder
			b.WriteString("BEGIN:VCALENDAR\r\n")
			for _, ev := range events {
				b.WriteString("EVENT " + ev.Title + "\r\n")
			}
			for _, tk := range tasks {
				b.WriteString("TODO " + tk.Summary + "\r\n")
			}
			b.WriteString("END:VCALENDAR\r\n")
			return []byte(b.String()), nil
		},
		LowDisk: func() bool {
			if e.lowDisk != nil {
				return e.lowDisk()
			}
			return e.low.Load()
		},
		Now: e.clock.now,
	})
	e.t.Cleanup(m.Close)
	return m
}

func (e *env) addUser(id string) {
	e.t.Helper()
	b, err := proto.Marshal(&bongov1.UserProfile{Email: id + "@example.com"})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.ps.Set([]byte("/user/"+id+"/profile"), b); err != nil {
		e.t.Fatal(err)
	}
}

// deliver stores raw whole (split false) or attachment-split (split true).
func (e *env) deliver(user, mailbox string, raw []byte, date time.Time, split bool) (guid string, hash string) {
	e.t.Helper()
	guid = fmt.Sprintf("g%03d", len(raw)%1000) + fmt.Sprint(time.Now().UnixNano())
	meta := &bongov1.MailMeta{Guid: guid}
	if split {
		ss, err := store.StoreSplit(e.bs, raw, 50)
		if err != nil || ss == nil {
			e.t.Fatalf("StoreSplit = %v, %v", ss, err)
		}
		meta.RawMessage = &bongov1.BlobRef{Hash: ss.SkeletonHash}
		meta.Attachments, meta.Layout = ss.Attachments, ss.Layout
		hash = ss.SkeletonHash
	} else {
		h, err := e.bs.Put(raw)
		if err != nil {
			e.t.Fatal(err)
		}
		meta.RawMessage = &bongov1.BlobRef{Hash: h, Size: int64(len(raw))}
		hash = h
	}
	meta.ReceivedAt = date.Unix()
	uid, err := e.mb.DeliverMessage(user, mailbox, meta, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = uid
	return guid, hash
}

func (e *env) wait(user, id string) *Record {
	e.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		rec, err := e.m.readRecord(user, id)
		if err == nil && rec.Status != StatusBuilding {
			// The record is final before the build leaves the running
			// map; wait for that too, so the next Start is not ErrBusy.
			e.m.mu.Lock()
			_, busy := e.m.running[user]
			e.m.mu.Unlock()
			if !busy {
				return rec
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatal("export did not finish")
	return nil
}

func openZip(t *testing.T, path string) (*zip.ReadCloser, map[string]*zip.File) {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = zr.Close() })
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}
	return zr, files
}

func readEntry(t *testing.T, f *zip.File) []byte {
	t.Helper()
	rc, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWriteMboxMessage(t *testing.T) {
	date := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	const from = "From MAILER-DAEMON Fri Jan  2 03:04:05 2026\n"
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"crlf", "A: b\r\n\r\nbody\r\n", from + "A: b\n\nbody\n\n"},
		{"from line escaped", "A: b\r\n\r\nFrom me\r\n", from + "A: b\n\n>From me\n\n"},
		{"already escaped", ">From me\r\n>>From you\r\n", from + ">>From me\n>>>From you\n\n"},
		{"from header untouched", "From: a@b\r\n", from + "From: a@b\n\n"},
		{"quote not from", ">Fromage\r\n> From\r\n", from + ">Fromage\n> From\n\n"},
		{"unterminated", "a\r\nb", from + "a\nb\n\n"},
		{"lf only", "a\nb\n", from + "a\nb\n\n"},
		{"empty", "", from + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteMboxMessage(&buf, []byte(tt.raw), date); err != nil {
				t.Fatal(err)
			}
			if buf.String() != tt.want {
				t.Errorf("got %q, want %q", buf.String(), tt.want)
			}
		})
	}
}

func readMbox(t *testing.T, data []byte) [][]byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.mbox")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	src := importer.NewMboxSource([]string{p}, "INBOX")
	msgs, errs := src.Messages(context.Background(), "INBOX")
	var out [][]byte
	for m := range msgs {
		out = append(out, m.Raw)
	}
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMboxRoundTripThroughImporter(t *testing.T) {
	crlf := []string{
		"Message-ID: <1@x>\r\nSubject: one\r\n\r\nFrom the top\r\n>From quoted\r\n>>From twice\r\nFrom: not a separator\r\nend\r\n",
		"Message-ID: <2@x>\r\nSubject: two\r\n\r\nbody\r\n\r\n", // empty final line
		"Message-ID: <3@x>\r\n\r\n",
		"Message-ID: <4@x>\r\n\r\nFrom \r\n",
	}
	var buf bytes.Buffer
	for i, m := range crlf {
		if err := WriteMboxMessage(&buf, []byte(m), time.Unix(int64(1700000000+i), 0)); err != nil {
			t.Fatal(err)
		}
	}
	got := readMbox(t, buf.Bytes())
	if len(got) != len(crlf) {
		t.Fatalf("imported %d messages, want %d", len(got), len(crlf))
	}
	for i := range crlf {
		if string(got[i]) != crlf[i] {
			t.Errorf("message %d: got %q, want %q", i, got[i], crlf[i])
		}
	}

	t.Run("lf and unterminated are normalised", func(t *testing.T) {
		var b bytes.Buffer
		_ = WriteMboxMessage(&b, []byte("A: b\n\nbody\n"), time.Unix(0, 0))
		_ = WriteMboxMessage(&b, []byte("A: c\r\n\r\nbody"), time.Unix(0, 0))
		got := readMbox(t, b.Bytes())
		want := []string{"A: b\r\n\r\nbody\r\n", "A: c\r\n\r\nbody\r\n"}
		if len(got) != 2 || string(got[0]) != want[0] || string(got[1]) != want[1] {
			t.Errorf("got %q, want %q", got, want)
		}
	})
}

func attachmentMessage() []byte {
	body := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n", 20)
	return []byte("Message-ID: <split@x>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=BB\r\n\r\n" +
		"--BB\r\nContent-Type: text/plain\r\n\r\nFrom the text part\r\n--BB\r\n" +
		"Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		body + "--BB--\r\n")
}

func TestBuildEndToEnd(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	e.addUser("u2")
	date := time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC)

	msgs := map[string][]string{
		"INBOX": {
			"Message-ID: <a@x>\r\nSubject: a\r\n\r\nFrom the top\r\n>From quoted\r\n",
			"Message-ID: <b@x>\r\nSubject: b\r\n\r\nbody\r\n\r\n",
		},
		"../x":         {"Message-ID: <c@x>\r\n\r\ntraversal\r\n"},
		"Ünï/名前":       {"Message-ID: <d@x>\r\n\r\nunicode\r\n"},
		"Empty folder": nil,
	}
	var order []string
	for name, list := range msgs {
		if err := e.mb.CreateMailbox("u1", name); err != nil {
			t.Fatal(err)
		}
		for _, raw := range list {
			e.deliver("u1", name, []byte(raw), date, false)
			order = append(order, raw)
		}
	}
	split := attachmentMessage()
	e.deliver("u1", "INBOX", split, date, true)
	// A message whose blob is gone is counted, not fatal.
	_, lostHash := e.deliver("u1", "INBOX", []byte("Message-ID: <lost@x>\r\n\r\nlost\r\n"), date, false)
	if err := e.bs.Delete(lostHash); err != nil {
		t.Fatal(err)
	}

	// Another account's data and anything shared is never in the archive.
	e.deliver("u2", "INBOX", []byte("Message-ID: <other@x>\r\n\r\nsecret\r\n"), date, false)
	otherCal, err := e.cals.Create("u2", &bongov1.Calendar{Guid: "other-cal", Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	seedSharedWithU1(t, e, otherCal, date)

	cal, err := e.cals.Create("u1", &bongov1.Calendar{Name: "Work/../Plans", Components: []string{store.ComponentEvent}})
	if err != nil {
		t.Fatal(err)
	}
	tcal, err := e.cals.Create("u1", &bongov1.Calendar{Name: "Todo", Components: []string{store.ComponentTodo}})
	if err != nil {
		t.Fatal(err)
	}
	// Calendar secrets: the subscription URL (which can carry a credential)
	// and a publish token must never reach the archive.
	if _, err := e.cals.Create("u1", &bongov1.Calendar{Name: "Feed", Subscription: &bongov1.CalendarSubscription{SourceUrl: feedSourceURL}}); err != nil {
		t.Fatal(err)
	}
	// Its GUID sorts after the generated ones, so the orphan event below is
	// still filed under Work/../Plans.
	if _, err := e.cals.Create("u1", &bongov1.Calendar{Guid: "zz-public", Name: "Public", Components: []string{store.ComponentEvent},
		Published: true, PublishToken: []byte(publishTokenSecret)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.evs.Create("u1", &bongov1.Event{CalendarId: cal, Title: "standup"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.evs.Create("u1", &bongov1.Event{Title: "orphan"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.tasks.Create("u1", &bongov1.Task{CalendarId: tcal, Summary: "water plants"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.cons.Create("u1", &bongov1.Contact{DisplayName: "Ann", VcardRaw: []byte("BEGIN:VCARD\r\nEND:VCARD\r\n")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.cons.Create("u2", &bongov1.Contact{DisplayName: "Bob", VcardRaw: []byte("BEGIN:VCARD\r\nFN:Bob\r\nEND:VCARD\r\n")}); err != nil {
		t.Fatal(err)
	}

	id, err := e.m.Start("u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if rec := e.wait("u1", id); rec.Status != StatusReady {
		t.Fatalf("status = %s", rec.Status)
	}
	f, rec, err := e.m.Open("u1", id, "u1")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if !rec.ExpiresAt.Equal(rec.FinishedAt.Add(Retention)) {
		t.Errorf("expires_at = %v", rec.ExpiresAt)
	}

	zpath := e.m.zipPath("u1", id)
	raw, err := os.ReadFile(zpath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if rec.SHA256 != hex.EncodeToString(sum[:]) || rec.Size != int64(len(raw)) {
		t.Errorf("record sha/size do not match the file")
	}
	if fi, _ := os.Stat(zpath); fi.Mode().Perm() != 0o600 {
		t.Errorf("archive mode = %v", fi.Mode().Perm())
	}

	_, files := openZip(t, zpath)
	var man Manifest
	if err := json.Unmarshal(readEntry(t, files["manifest.json"]), &man); err != nil {
		t.Fatal(err)
	}
	if man.FormatVersion != 1 || man.UserID != "u1" || man.RequestedByAdmin {
		t.Errorf("manifest header = %+v", man)
	}
	if man.MissingBlobs != 1 {
		t.Errorf("missing_blobs = %d, want 1", man.MissingBlobs)
	}
	if len(man.Excluded) != 3 {
		t.Errorf("excluded = %v", man.Excluded)
	}
	// manifest.json is the last entry.
	zr, _ := openZip(t, zpath)
	if zr.File[len(zr.File)-1].Name != "manifest.json" {
		t.Errorf("last entry = %s", zr.File[len(zr.File)-1].Name)
	}
	listed := map[string]bool{}
	for _, mf := range man.Files {
		listed[mf.Path] = true
		zf, ok := files[mf.Path]
		if !ok {
			t.Errorf("manifest lists %s, not in the archive", mf.Path)
			continue
		}
		data := readEntry(t, zf)
		h := sha256.Sum256(data)
		if mf.SHA256 != hex.EncodeToString(h[:]) || mf.Bytes != int64(len(data)) {
			t.Errorf("%s: manifest sha/bytes do not match", mf.Path)
		}
		if slices.Contains(strings.Split(mf.Path, "/"), "..") || strings.Count(mf.Path, "/") != 1 || strings.ContainsAny(mf.Path, "\\") {
			t.Errorf("unsafe entry name %q", mf.Path)
		}
		if mf.Kind == KindMail {
			got := readMbox(t, data)
			if len(got) != mf.Count {
				t.Errorf("%s: %d messages imported, manifest says %d", mf.Path, len(got), mf.Count)
			}
		}
	}
	for name := range files {
		if name != "manifest.json" && !listed[name] {
			t.Errorf("entry %s is not in the manifest", name)
		}
	}

	// Mail: all own mailboxes, exact bytes back through the importer.
	var imported [][]byte
	names := map[string]int{}
	for _, mf := range man.Files {
		if mf.Kind != KindMail {
			continue
		}
		names[mf.Name] = mf.Count
		imported = append(imported, readMbox(t, readEntry(t, files[mf.Path]))...)
	}
	if len(names) != 4 {
		t.Errorf("mailboxes in manifest = %v, want 4", names)
	}
	if names["INBOX"] != 3 { // two plain, one split; the lost one is skipped
		t.Errorf("INBOX count = %d, want 3", names["INBOX"])
	}
	wantAll := append(slices.Clone(order), string(split))
	if len(imported) != len(wantAll) {
		t.Fatalf("imported %d messages, want %d", len(imported), len(wantAll))
	}
	for _, w := range wantAll {
		found := false
		for _, g := range imported {
			if string(g) == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("message not restored byte for byte: %q", w)
		}
	}
	for _, g := range imported {
		if bytes.Contains(g, []byte("secret")) || bytes.Contains(g, []byte("lost@x")) {
			t.Errorf("unexpected message in the archive: %q", g)
		}
	}

	// Contacts and calendars.
	cf := files["contacts/contacts.vcf"]
	if cf == nil || string(readEntry(t, cf)) != "BEGIN:VCARD\r\nEND:VCARD\r\n" {
		t.Errorf("contacts entry wrong")
	}
	cals := map[string]ManifestFile{}
	for _, mf := range man.Files {
		if mf.Kind == KindCalendar {
			cals[mf.Name] = mf
		}
	}
	if len(cals) < 3 {
		t.Fatalf("calendars = %v", cals)
	}
	if !cals["Feed"].Subscription {
		t.Errorf("subscription calendar not flagged")
	}
	plans := string(readEntry(t, files[cals["Work/../Plans"].Path]))
	if !strings.Contains(plans, "EVENT standup") || !strings.Contains(plans, "EVENT orphan") {
		t.Errorf("work calendar = %q (orphan event must be filed, not dropped)", plans)
	}
	if todo := string(readEntry(t, files[cals["Todo"].Path])); !strings.Contains(todo, "TODO water plants") {
		t.Errorf("task calendar = %q", todo)
	}
	for n := range cals {
		if n == "Other" {
			t.Errorf("another account's calendar exported")
		}
	}
	if strings.Contains(string(readEntry(t, files["contacts/contacts.vcf"])), "Bob") {
		t.Errorf("another account's contact exported")
	}
	// Nothing u2 shares with u1 is in the archive, under any entry.
	for name, zf := range files {
		data := readEntry(t, zf)
		for _, marker := range sharedMarkers {
			if bytes.Contains(data, []byte(marker)) {
				t.Errorf("%s holds shared content %q", name, marker)
			}
		}
	}
	for _, mf := range man.Files {
		if mf.Name == "Shared" || mf.Name == "Shared book" {
			t.Errorf("shared resource %q listed in the manifest", mf.Name)
		}
	}
	if _, ok := cals["Public"]; !ok {
		t.Errorf("published calendar not exported, so the secret check below would be vacuous")
	}
	// No calendar secret is in any entry, manifest.json included, in any
	// spelling the build could plausibly write.
	secrets := []string{
		feedSourceURL, "feed-user:feed-pass", "feedtoken-6f1c2a",
		publishTokenSecret,
		hex.EncodeToString([]byte(publishTokenSecret)),
		base64.StdEncoding.EncodeToString([]byte(publishTokenSecret)),
		base64.RawURLEncoding.EncodeToString([]byte(publishTokenSecret)),
	}
	for name, zf := range files {
		data := readEntry(t, zf)
		for _, s := range secrets {
			if bytes.Contains(data, []byte(s)) {
				t.Errorf("%s holds calendar secret %q", name, s)
			}
		}
	}
}

// feedSourceURL and publishTokenSecret are calendar secrets the export must
// leave out; each part of the URL is distinctive so a partial copy is caught.
const (
	feedSourceURL      = "https://feed-user:feed-pass@feeds.example.org/cal.ics?token=feedtoken-6f1c2a"
	publishTokenSecret = "publish-token-9d3e7b41"
)

// TestAdminExportHoldsOnlyTargetData checks that an export an admin starts
// for u1 reads every store with u1's id, never the requester's: the admin's
// own mail, events, tasks and contacts stay out and all of u1's are in.
func TestAdminExportHoldsOnlyTargetData(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	e.addUser("admin")
	date := time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC)

	seed := func(user string) {
		t.Helper()
		e.deliver(user, "INBOX", []byte("Message-ID: <"+user+"@x>\r\n\r\n"+user+"-mail-marker\r\n"), date, false)
		cal, err := e.cals.Create(user, &bongov1.Calendar{Name: user + " calendar",
			Components: []string{store.ComponentEvent, store.ComponentTodo}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.evs.Create(user, &bongov1.Event{CalendarId: cal, Title: user + "-event-marker"}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.tasks.Create(user, &bongov1.Task{CalendarId: cal, Summary: user + "-task-marker"}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.cons.Create(user, &bongov1.Contact{DisplayName: user,
			VcardRaw: []byte("BEGIN:VCARD\r\nFN:" + user + "-contact-marker\r\nEND:VCARD\r\n")}); err != nil {
			t.Fatal(err)
		}
	}
	seed("u1")
	seed("admin")

	id, err := e.m.Start("u1", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if rec := e.wait("u1", id); rec.Status != StatusReady {
		t.Fatalf("status = %s", rec.Status)
	}
	_, files := openZip(t, e.m.zipPath("u1", id))
	var man Manifest
	if err := json.Unmarshal(readEntry(t, files["manifest.json"]), &man); err != nil {
		t.Fatal(err)
	}
	if man.UserID != "u1" || !man.RequestedByAdmin {
		t.Errorf("manifest header = user %q, requested_by_admin %v; want u1, true", man.UserID, man.RequestedByAdmin)
	}

	var all []byte
	for _, zf := range files {
		all = append(all, readEntry(t, zf)...)
	}
	for _, kind := range []string{"mail", "event", "task", "contact"} {
		if own := "u1-" + kind + "-marker"; !bytes.Contains(all, []byte(own)) {
			t.Errorf("target's %s (%s) missing from the archive", kind, own)
		}
		if adm := "admin-" + kind + "-marker"; bytes.Contains(all, []byte(adm)) {
			t.Errorf("requester's %s (%s) in the target's archive", kind, adm)
		}
	}
	for _, mf := range man.Files {
		if mf.Name == "admin calendar" {
			t.Errorf("requester's calendar %q listed in the manifest", mf.Name)
		}
	}
}

// sharedMarkers are strings that appear only in what u2 shares with u1.
var sharedMarkers = []string{"shared-mail-marker", "shared-book-marker", "shared-event-marker"}

// seedSharedWithU1 gives u2 a folder, an address book and a calendar holding
// sharedMarkers, and grants u1 accepted access to all three through the grant
// command (lrs, read, read), so u1 sees them as shared with them. It checks
// that the grants exist and resolve before returning, or a test asserting they
// are left out of u1's export would pass vacuously.
func seedSharedWithU1(t *testing.T, e *env, calID string, date time.Time) {
	t.Helper()
	if err := e.mb.CreateMailbox("u2", "Shared"); err != nil {
		t.Fatal(err)
	}
	e.deliver("u2", "Shared", []byte("Message-ID: <sh@x>\r\n\r\nshared-mail-marker\r\n"), date, false)
	boxID, err := e.mb.EnsureMailboxID("u2", "Shared")
	if err != nil {
		t.Fatal(err)
	}
	const bookID = "0123456789abcdef0123456789abcdef"
	if _, err := store.NewAddressBookStore(e.ps, e.ap).Create("u2", bookID, "Shared book", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.cons.Create("u2", &bongov1.Contact{DisplayName: "Shared", AddressbookId: bookID,
		VcardRaw: []byte("BEGIN:VCARD\r\nFN:shared-book-marker\r\nEND:VCARD\r\n")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.evs.Create("u2", &bongov1.Event{CalendarId: calID, Title: "shared-event-marker"}); err != nil {
		t.Fatal(err)
	}

	acl := store.NewACLStore(e.ps, e.ap)
	grants := []struct{ kind, resource, level, rights string }{
		{store.ACLKindMailbox, boxID, "", "lrs"},
		{store.ACLKindAddressBook, bookID, "read", ""},
		{store.ACLKindCalendar, calID, "read", ""},
	}
	for _, g := range grants {
		if err := acl.SetGrant(g.kind, "u2", g.resource, store.GranteeUser("u1"), g.level, g.rights,
			store.GrantStateAccepted, "u2", e.clock.now()); err != nil {
			t.Fatalf("grant %s: %v", g.kind, err)
		}
		if _, err := e.ps.Get(store.ACLKey(g.kind, "u2", g.resource, store.GranteeUser("u1"))); err != nil {
			t.Fatalf("grant %s: /acl/ key not written: %v", g.kind, err)
		}
		eff, err := acl.EffectiveGrant(g.kind, "u2", g.resource, "u1")
		if err != nil || eff.Level != g.level || eff.Rights != g.rights {
			t.Fatalf("grant %s: effective = %+v, %v", g.kind, eff, err)
		}
	}
}

func TestStartLimits(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	e.addUser("u2")
	e.addUser("u3")
	e.addUser("admin")

	block := make(chan struct{})
	e.m.beforeBuild = func(ctx context.Context) {
		select {
		case <-block:
		case <-ctx.Done():
		}
	}

	var limit *LimitError
	id1, err := e.m.Start("u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	// Second concurrent build for the same account.
	if _, err := e.m.Start("u1", "admin"); !errors.Is(err, ErrBusy) || !errors.As(err, &limit) || limit.RetryAfter != busyRetryAfter {
		t.Errorf("concurrent build: %v", err)
	}
	if _, err := e.m.Start("u2", "u2"); err != nil {
		t.Fatal(err)
	}
	// Node cap.
	if _, err := e.m.Start("u3", "u3"); !errors.Is(err, ErrNodeBusy) {
		t.Errorf("node cap: %v", err)
	}
	close(block)
	e.wait("u1", id1)
	e.m.mu.Lock()
	for len(e.m.running) > 0 {
		e.m.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		e.m.mu.Lock()
	}
	e.m.mu.Unlock()

	// One a day for the same requester, with the exact wait.
	e.clock.advance(time.Hour)
	_, err = e.m.Start("u1", "u1")
	if !errors.Is(err, ErrDaily) || !errors.As(err, &limit) {
		t.Fatalf("daily: %v", err)
	}
	if want := 23 * time.Hour; limit.RetryAfter != want {
		t.Errorf("retry after = %v, want %v", limit.RetryAfter, want)
	}
	// An admin export does not use the user's own allowance, nor the reverse.
	if _, err := e.m.Start("u1", "admin"); err != nil {
		t.Errorf("admin export refused: %v", err)
	}
	// After the window the user may export again.
	e.clock.advance(24 * time.Hour)
	waitIdle(t, e.m)
	if _, err := e.m.Start("u1", "u1"); err != nil {
		t.Errorf("after the window: %v", err)
	}
	waitIdle(t, e.m)

	t.Run("low disk", func(t *testing.T) {
		e.low.Store(true)
		defer e.low.Store(false)
		if _, err := e.m.Start("u3", "u3"); !errors.Is(err, ErrLowDisk) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("unknown account", func(t *testing.T) {
		if _, err := e.m.Start("nobody", "nobody"); !errors.Is(err, ErrNoUser) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("invalid ids", func(t *testing.T) {
		for _, u := range []string{"", "../u1", "a/b", "u1\x00"} {
			if _, err := e.m.Start(u, "u1"); !errors.Is(err, ErrInvalid) {
				t.Errorf("target %q: %v", u, err)
			}
		}
	})
}

func waitIdle(t *testing.T, m *Manager) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		n := len(m.running)
		m.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("builds did not finish")
}

func TestFailedBuildDoesNotCount(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	// A mailbox that cannot be listed makes no difference here; force a failure
	// by cancelling the build as shutdown does.
	started := make(chan struct{})
	e.m.beforeBuild = func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	}
	id, err := e.m.Start("u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	<-started
	e.m.mu.Lock()
	e.m.running["u1"].cancel()
	e.m.mu.Unlock()
	rec := e.wait("u1", id)
	if rec.Status != StatusFailed {
		t.Fatalf("status = %s, want failed", rec.Status)
	}
	if _, err := os.Stat(e.m.partPath("u1", id)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("partial file left behind: %v", err)
	}
	waitIdle(t, e.m)
	e.m.beforeBuild = nil
	if _, err := e.m.Start("u1", "u1"); err != nil {
		t.Errorf("a failed build used the daily allowance: %v", err)
	}
}

func TestRecoverMarksBuildingFailed(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	id, _ := newExportID()
	if err := os.MkdirAll(e.m.userDir("u1"), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := &Record{Version: 1, ID: id, UserID: "u1", RequestedBy: "u1", Status: StatusBuilding, CreatedAt: e.clock.now()}
	if err := e.m.writeRecord(rec); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.m.partPath("u1", id), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	m2 := e.newManager() // a new process over the same directory
	got, err := m2.readRecord("u1", id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusFailed {
		t.Errorf("status = %s, want failed", got.Status)
	}
	if _, err := os.Stat(m2.partPath("u1", id)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("partial file survived recovery")
	}
}

func TestReadyExportSurvivesRestart(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	id, err := e.m.Start("u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	e.wait("u1", id)
	m2 := e.newManager()
	f, _, err := m2.Open("u1", id, "u1")
	if err != nil {
		t.Fatalf("after restart: %v", err)
	}
	f.Close()
}

func TestSweep(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	e.addUser("u2")
	oldID, err := e.m.Start("u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	e.wait("u1", oldID)
	waitIdle(t, e.m)
	e.clock.advance(Retention + time.Minute)
	freshID, err := e.m.Start("u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	e.wait("u1", freshID)
	waitIdle(t, e.m)

	// An account whose profile is gone on this node (deleted elsewhere).
	otherID, err := e.m.Start("u2", "u2")
	if err != nil {
		t.Fatal(err)
	}
	e.wait("u2", otherID)
	waitIdle(t, e.m)
	if err := e.ps.Delete([]byte("/user/u2/profile")); err != nil {
		t.Fatal(err)
	}
	// A stray partial file with no build and no record.
	stray := filepath.Join(e.m.userDir("u1"), strings.Repeat("a", 32)+".zip.part")
	if err := os.WriteFile(stray, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	e.m.Sweep()

	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	if exists(e.m.zipPath("u1", oldID)) || exists(e.m.recordPath("u1", oldID)) {
		t.Errorf("expired export kept")
	}
	if !exists(e.m.zipPath("u1", freshID)) || !exists(e.m.recordPath("u1", freshID)) {
		t.Errorf("fresh export removed")
	}
	if exists(e.m.userDir("u2")) {
		t.Errorf("directory of a deleted account kept")
	}
	if exists(stray) {
		t.Errorf("stray partial file kept")
	}
}

func TestDeleteUserStopsBuildAndRemovesFiles(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	started := make(chan struct{})
	e.m.beforeBuild = func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	}
	if _, err := e.m.Start("u1", "u1"); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := e.m.DeleteUser("u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.m.userDir("u1")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("export directory survived: %v", err)
	}
	if err := e.m.DeleteUser("../u1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid id: %v", err)
	}
}

func TestOpenAuthorisation(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	e.addUser("u2")
	e.addUser("admin")
	own, err := e.m.Start("u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	e.wait("u1", own)
	adm, err := e.m.Start("u1", "admin")
	if err != nil {
		t.Fatal(err)
	}
	e.wait("u1", adm)
	waitIdle(t, e.m)

	tests := []struct {
		name              string
		target, id, reqBy string
		ok                bool
	}{
		{"owner", "u1", own, "u1", true},
		{"admin own", "u1", adm, "admin", true},
		{"user fetching admin export", "u1", adm, "u1", false},
		{"admin fetching user export", "u1", own, "admin", false},
		{"other account", "u2", own, "u2", false},
		{"bad id shape", "u1", "../" + own, "u1", false},
		{"short id", "u1", "abc", "u1", false},
		{"absent", "u1", strings.Repeat("0", 32), "u1", false},
		{"empty requester", "u1", own, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _, err := e.m.Open(tt.target, tt.id, tt.reqBy)
			if f != nil {
				f.Close()
			}
			if tt.ok != (err == nil) {
				t.Errorf("Open err = %v, want ok=%v", err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrNotFound) {
				t.Errorf("err = %v, want ErrNotFound", err)
			}
		})
	}

	t.Run("expired", func(t *testing.T) {
		e.clock.advance(Retention + time.Second)
		if _, _, err := e.m.Open("u1", own, "u1"); !errors.Is(err, ErrNotFound) {
			t.Errorf("expired export opened: %v", err)
		}
	})

	t.Run("list is per requester", func(t *testing.T) {
		e.clock.advance(-Retention - time.Second)
		if l := e.m.List("u1", "u1"); len(l) != 1 || l[0].ID != own {
			t.Errorf("user list = %v", l)
		}
		if l := e.m.List("u1", "admin"); len(l) != 1 || l[0].ID != adm {
			t.Errorf("admin list = %v", l)
		}
	})
}

func TestSanitiseName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"INBOX", "INBOX"},
		{"../x", ".._x"},
		{"a/b\\c", "a_b_c"},
		{"Ünï名", "_n__"},
		{"", "_"},
		{strings.Repeat("a", 200), strings.Repeat("a", maxNameRunes)},
	}
	for _, tt := range tests {
		if got := SanitiseName(tt.in); got != tt.want {
			t.Errorf("SanitiseName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// leftovers lists the archive and partial files in the account's directory.
func leftovers(t *testing.T, m *Manager, userID string) []string {
	t.Helper()
	var out []string
	for _, pat := range []string{"*.zip", "*.zip.part"} {
		got, err := filepath.Glob(filepath.Join(m.userDir(userID), pat))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, got...)
	}
	return out
}

func TestLowDiskDuringBuildFails(t *testing.T) {
	date := time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC)
	tests := []struct {
		name string
		// msgs is the number of messages in INBOX; flipAt is the LowDisk call
		// from which the disk reads as low. The calls are: Start, INBOX,
		// every diskCheckEvery messages, contacts, each calendar, the end.
		msgs, flipAt int
	}{
		{"before the first mailbox", 1, 2},
		{"inside a mailbox", diskCheckEvery + 5, 3},
		{"before the contacts", 1, 3},
		{"before a calendar", 1, 4},
		{"after the last entry", 1, 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			e.addUser("u1")
			if err := e.mb.CreateMailbox("u1", "INBOX"); err != nil {
				t.Fatal(err)
			}
			if _, err := e.cals.Create("u1", &bongov1.Calendar{Name: "Cal"}); err != nil {
				t.Fatal(err)
			}
			for i := range tt.msgs {
				e.deliver("u1", "INBOX", fmt.Appendf(nil, "Message-ID: <%d@x>\r\n\r\nbody\r\n", i), date, false)
			}
			var calls atomic.Int32
			var sawPart atomic.Bool
			e.lowDisk = func() bool {
				if int(calls.Add(1)) < tt.flipAt {
					return false
				}
				// The build is under way: its partial file exists.
				if parts, _ := filepath.Glob(filepath.Join(e.m.userDir("u1"), "*.zip.part")); len(parts) == 1 {
					sawPart.Store(true)
				}
				return true
			}
			id, err := e.m.Start("u1", "u1")
			if err != nil {
				t.Fatal(err)
			}
			if rec := e.wait("u1", id); rec.Status != StatusFailed {
				t.Fatalf("status = %s, want failed", rec.Status)
			}
			waitIdle(t, e.m)
			if !sawPart.Load() {
				t.Fatalf("disk was not checked during the build (%d LowDisk calls)", calls.Load())
			}
			if left := leftovers(t, e.m, "u1"); len(left) != 0 {
				t.Errorf("files left behind: %v", left)
			}
		})
	}
}

// TestStartRacingDeleteUser forces a Start to overlap an account deletion at
// the two points where the directory could otherwise come back after
// DeleteUser removed it.
func TestStartRacingDeleteUser(t *testing.T) {
	t.Run("deletion between the call and the lock", func(t *testing.T) {
		e := newEnv(t)
		e.addUser("u1")
		// Start has been called for an account that exists; before it takes
		// the lock the account is deleted and its exports removed.
		e.m.beforeStartLock = func() {
			if err := e.ps.Delete([]byte("/user/u1/profile")); err != nil {
				t.Error(err)
			}
			if err := e.m.DeleteUser("u1"); err != nil {
				t.Error(err)
			}
		}
		if _, err := e.m.Start("u1", "u1"); !errors.Is(err, ErrNoUser) {
			t.Fatalf("Start = %v, want ErrNoUser", err)
		}
		waitIdle(t, e.m)
		if _, err := os.Stat(e.m.userDir("u1")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("export directory recreated: %v", err)
		}
	})

	t.Run("start while a deletion is removing files", func(t *testing.T) {
		e := newEnv(t)
		e.addUser("u1")
		// The profile still exists: DeleteUser may run before the profile
		// delete has reached this node. The deletion in progress refuses.
		var startErr error
		e.m.duringDelete = func() { _, startErr = e.m.Start("u1", "u1") }
		if err := e.m.DeleteUser("u1"); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(startErr, ErrNoUser) {
			t.Fatalf("Start during DeleteUser = %v, want ErrNoUser", startErr)
		}
		waitIdle(t, e.m)
		if _, err := os.Stat(e.m.userDir("u1")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("export directory recreated: %v", err)
		}
		// The marker is cleared afterwards: the account can export again.
		e.m.duringDelete = nil
		id, err := e.m.Start("u1", "u1")
		if err != nil {
			t.Fatalf("Start after DeleteUser: %v", err)
		}
		e.wait("u1", id)
	})

	t.Run("profile deleted while the build runs", func(t *testing.T) {
		e := newEnv(t)
		e.addUser("u1")
		// The deletion is seen only through Pebble (as when another node
		// handled it); no DeleteUser runs here.
		e.m.beforeBuild = func(context.Context) {
			if err := e.ps.Delete([]byte("/user/u1/profile")); err != nil {
				t.Error(err)
			}
		}
		id, err := e.m.Start("u1", "u1")
		if err != nil {
			t.Fatal(err)
		}
		waitIdle(t, e.m)
		if left := leftovers(t, e.m, "u1"); len(left) != 0 {
			t.Errorf("files left behind: %v", left)
		}
		if _, err := os.Stat(e.m.recordPath("u1", id)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("record kept for a deleted account: %v", err)
		}
		if _, err := os.Stat(e.m.userDir("u1")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("export directory kept: %v", err)
		}
	})
}

func TestManagerContextCancelsBuild(t *testing.T) {
	e := newEnv(t)
	e.addUser("u1")
	parent, cancel := context.WithCancel(context.Background())
	m := New(Config{DataDir: e.dir, Pebble: e.ps, Mailboxes: e.mb, Blobs: e.bs, Now: e.clock.now, Context: parent})
	t.Cleanup(m.Close)
	started := make(chan struct{})
	m.beforeBuild = func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	}
	id, err := m.Start("u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	<-started
	cancel()
	m.Close()
	rec, err := m.readRecord("u1", id)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != StatusFailed {
		t.Errorf("status = %s, want failed", rec.Status)
	}
	if _, err := m.Start("u1", "admin"); err == nil {
		t.Errorf("Start after the parent context ended succeeded")
	}
}
