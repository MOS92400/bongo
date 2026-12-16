package cluster

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/observability"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// gatedSearch is a real search manager whose first queued write blocks until
// gate is closed, so a test can hold the indexer worker while the queue fills.
type gatedSearch struct {
	*store.SearchManager
	gate    chan struct{}
	started chan struct{}
	once    sync.Once
}

func (g *gatedSearch) QueueMail(userID string, docs []store.MailIndexDoc) error {
	g.once.Do(func() {
		close(g.started)
		<-g.gate
	})
	return g.SearchManager.QueueMail(userID, docs)
}

func newGatedSearch(t *testing.T) *gatedSearch {
	t.Helper()
	sm, err := store.NewSearchManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewSearchManager: %v", err)
	}
	t.Cleanup(func() { sm.Close() })
	return &gatedSearch{SearchManager: sm, gate: make(chan struct{}), started: make(chan struct{})}
}

func setQueueDepth(t *testing.T, n int) {
	t.Helper()
	old := indexQueueDepth
	indexQueueDepth = n
	t.Cleanup(func() { indexQueueDepth = old })
}

// putMailSearchable applies a mail whose subject the tests search for.
func putMailSearchable(t *testing.T, env *fsmTestEnv, idx uint64, userID, guid string) {
	t.Helper()
	val, err := proto.Marshal(&bongov1.MailMeta{Guid: guid, Subject: "findme", From: "a@example.com", ReceivedAt: 1700000000})
	if err != nil {
		t.Fatal(err)
	}
	applyOK(t, env, idx, bongov1.Op_OP_PUT, "/user/"+userID+"/mail/"+guid, val)
}

func putProfile(t *testing.T, env *fsmTestEnv, idx uint64, userID string) {
	t.Helper()
	val, _ := proto.Marshal(&bongov1.UserProfile{Email: userID + "@example.com", DisplayName: userID})
	applyOK(t, env, idx, bongov1.Op_OP_PUT, "/user/"+userID+"/profile", val)
}

// withTimeout fails the test if fn does not return in time: an Apply must
// never wait on the indexer.
func withTimeout(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked", what)
	}
}

func searchGUIDs(t *testing.T, sm *store.SearchManager, userID string) []string {
	t.Helper()
	res, err := sm.Search(userID, "findme", 100)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	var out []string
	for _, r := range res {
		out = append(out, r.GUID)
	}
	slices.Sort(out)
	return out
}

func sqliteGUIDs(t *testing.T, env *fsmTestEnv, userID string) []string {
	t.Helper()
	objs, err := env.metadata.QueryByType(userID, store.DocTypeMail)
	if err != nil {
		t.Fatalf("QueryByType: %v", err)
	}
	var out []string
	for _, o := range objs {
		out = append(out, o.GUID)
	}
	slices.Sort(out)
	return out
}

// TestIndexQueueOverflowCatchesUpFromPebble pins the whole path: with the
// worker held and the queue full, no Apply waits and nothing is indexed on the
// apply path; once the worker is free every message Pebble holds is
// searchable, the one deleted meanwhile is gone from Bleve and SQLite, and the
// catch-up is visible in the lag and the counter.
func TestIndexQueueOverflowCatchesUpFromPebble(t *testing.T) {
	setQueueDepth(t, 1)
	env := newFSMTestEnv(t)
	gs := newGatedSearch(t)
	env.fsm.SetSearchManager(gs)
	putProfile(t, env, 1, "u1")
	ctx, cancel := context.WithCancel(context.Background())
	env.fsm.StartIndexer(ctx)
	t.Cleanup(func() { cancel(); env.fsm.StopIndexer() })
	catchupsBefore := testutil.ToFloat64(observability.SearchIndexCatchups)

	withTimeout(t, "Apply of first", func() { putMailSearchable(t, env, 2, "u1", "first") })
	<-gs.started // the worker now holds "first"
	// "ghost" fills the queue; the rest overflow. The delete arrives while the
	// user is waiting for a catch-up and is therefore never queued.
	withTimeout(t, "Apply with the queue full", func() {
		putMailSearchable(t, env, 3, "u1", "ghost")
		putMailSearchable(t, env, 4, "u1", "b")
		putMailSearchable(t, env, 5, "u1", "c")
		applyOK(t, env, 6, bongov1.Op_OP_DELETE, "/user/u1/mail/ghost", nil)
		putMailSearchable(t, env, 7, "u1", "d")
	})
	if got := env.fsm.IndexLag(); got.CatchupUsers != 1 {
		t.Fatalf("IndexLag.CatchupUsers = %d while the user waits, want 1", got.CatchupUsers)
	}
	if got := searchGUIDs(t, gs.SearchManager, "u1"); len(got) != 0 {
		t.Fatalf("searchable while the worker was held: %q; the apply path must not index", got)
	}

	close(gs.gate)
	if !env.fsm.WaitIdle(10 * time.Second) {
		t.Fatal("derived index backlog did not drain")
	}
	want := []string{"b", "c", "d", "first"}
	if got := searchGUIDs(t, gs.SearchManager, "u1"); !slices.Equal(got, want) {
		t.Fatalf("bleve after catch-up = %q, want %q", got, want)
	}
	if got := sqliteGUIDs(t, env, "u1"); !slices.Equal(got, want) {
		t.Fatalf("sqlite after catch-up = %q, want %q", got, want)
	}
	if lag := env.fsm.IndexLag(); lag.CatchupUsers != 0 || lag.Pending != 0 {
		t.Fatalf("IndexLag after drain = %+v, want nothing pending", lag)
	}
	if !env.fsm.DerivedIndexesComplete() {
		t.Fatal("DerivedIndexesComplete = false after the catch-up")
	}
	if got := testutil.ToFloat64(observability.SearchIndexCatchups) - catchupsBefore; got < 1 {
		t.Fatalf("catch-ups counted = %v, want at least 1", got)
	}
}

// TestIndexChunkDropsItemsOlderThanACatchUp checks the generation guard: a put
// queued before a catch-up must not run after it, or it would bring back a
// message whose delete was dropped.
func TestIndexChunkDropsItemsOlderThanACatchUp(t *testing.T) {
	env := newFSMTestEnv(t)
	rec := &batchRecorder{gate: make(chan struct{}), started: make(chan struct{})}
	close(rec.gate)
	env.fsm.SetSearchManager(rec)

	put := func(guid string, gen uint64) indexItem {
		meta, _ := proto.Marshal(&bongov1.MailMeta{Guid: guid, Subject: "s"})
		return indexItem{
			cmd:    &bongov1.RaftCommand{Op: bongov1.Op_OP_PUT, Key: []byte("/user/u1/mail/" + guid), Value: meta},
			userID: "u1", gen: gen,
		}
	}
	env.fsm.catchup.mark("u1", time.Now())
	if _, ok := env.fsm.catchup.start(); !ok { // generation 0 -> 1
		t.Fatal("no dirty user to start")
	}
	env.fsm.catchup.finish(false)

	items := []indexItem{put("stale", 0), put("fresh", 1)}
	env.fsm.indexInflight.Add(int64(len(items)))
	observability.SearchIndexBacklog.Add(float64(len(items)))
	env.fsm.indexChunk(items)

	got := rec.seen()
	if len(got) != 1 || got[0] != "index fresh" {
		t.Fatalf("index writes = %q, want only the current-generation put", got)
	}
}

// TestCatchUpForDeletedUserCreatesNothing checks that a user deleted while
// waiting is skipped: no SQLite row and no search document is recreated.
func TestCatchUpForDeletedUserCreatesNothing(t *testing.T) {
	env := newFSMTestEnv(t)
	gs := newGatedSearch(t)
	env.fsm.SetSearchManager(gs)
	// Mail still in Pebble but no profile: the account was deleted.
	val, _ := proto.Marshal(&bongov1.MailMeta{Guid: "m1", Subject: "findme"})
	if err := env.pebble.Set([]byte("/user/gone/mail/m1"), val); err != nil {
		t.Fatal(err)
	}
	env.fsm.indexInflight.Add(1)
	env.fsm.catchup.mark("gone", time.Now())
	env.fsm.catchupOne()

	if got := sqliteGUIDs(t, env, "gone"); len(got) != 0 {
		t.Errorf("sqlite rows for a deleted user = %q, want none", got)
	}
	if got := searchGUIDs(t, gs.SearchManager, "gone"); len(got) != 0 {
		t.Errorf("search documents for a deleted user = %q, want none", got)
	}
	if env.fsm.indexInflight.Load() != 0 || !env.fsm.DerivedIndexesComplete() {
		t.Error("catch-up of a deleted user left work pending")
	}
}

// TestShutdownDrainRunsPendingCatchUps checks that stopping the worker while
// users wait for a catch-up finishes them first, so the clean-shutdown marker
// is not written over an incomplete index.
func TestShutdownDrainRunsPendingCatchUps(t *testing.T) {
	setQueueDepth(t, 1)
	env := newFSMTestEnv(t)
	gs := newGatedSearch(t)
	env.fsm.SetSearchManager(gs)
	putProfile(t, env, 1, "u1")
	ctx, cancel := context.WithCancel(context.Background())
	env.fsm.StartIndexer(ctx)

	putMailSearchable(t, env, 2, "u1", "first")
	<-gs.started
	for i, g := range []string{"a", "b", "c", "d"} {
		putMailSearchable(t, env, uint64(3+i), "u1", g)
	}
	if env.fsm.DerivedIndexesComplete() {
		t.Fatal("DerivedIndexesComplete = true with a catch-up pending")
	}

	cancel() // shutdown in the middle of the backlog
	close(gs.gate)
	env.fsm.StopIndexer()

	if !env.fsm.DerivedIndexesComplete() {
		t.Fatal("worker stopped with a catch-up still pending")
	}
	want := []string{"a", "b", "c", "d", "first"}
	if got := searchGUIDs(t, gs.SearchManager, "u1"); !slices.Equal(got, want) {
		t.Fatalf("bleve after shutdown drain = %q, want %q", got, want)
	}
}

// TestCrashMidBacklogIsRebuiltOnRestart simulates a crash with work behind the
// indexer: Pebble holds the messages, the indexes do not, and there is no
// clean-shutdown marker. The next start's check must rebuild them.
func TestCrashMidBacklogIsRebuiltOnRestart(t *testing.T) {
	env := newFSMTestEnv(t)
	sm, err := store.NewSearchManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sm.Close() })

	profile, _ := proto.Marshal(&bongov1.UserProfile{Email: "u1@example.com"})
	if err := env.pebble.Set([]byte("/user/u1/profile"), profile); err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{"a", "b", "c"} {
		val, _ := proto.Marshal(&bongov1.MailMeta{Guid: g, Subject: "findme", ReceivedAt: 1700000000})
		if err := env.pebble.Set([]byte("/user/u1/mail/"+g), val); err != nil {
			t.Fatal(err)
		}
	}
	if got := searchGUIDs(t, sm, "u1"); len(got) != 0 {
		t.Fatalf("precondition: index holds %q before the restart", got)
	}

	// No marker was written: the run did not end cleanly.
	if err := checkDerivedIndexes(env.dir, env.pebble, env.blobs, env.metadata, sm, testLogger(), false); err != nil {
		t.Fatalf("checkDerivedIndexes: %v", err)
	}
	want := []string{"a", "b", "c"}
	if got := searchGUIDs(t, sm, "u1"); !slices.Equal(got, want) {
		t.Fatalf("bleve after restart = %q, want %q", got, want)
	}
	if got := sqliteGUIDs(t, env, "u1"); !slices.Equal(got, want) {
		t.Fatalf("sqlite after restart = %q, want %q", got, want)
	}
}

// TestIndexLagReportsOldestPending pins the lag figures, with the clock faked.
func TestIndexLagReportsOldestPending(t *testing.T) {
	env := newFSMTestEnv(t)
	now := time.Unix(1_700_000_000, 0)
	env.fsm.now = func() time.Time { return now }

	if lag := env.fsm.IndexLag(); lag != (IndexLag{}) {
		t.Fatalf("idle IndexLag = %+v, want zero", lag)
	}
	env.fsm.indexInflight.Add(1)
	env.fsm.catchup.mark("u1", now)
	now = now.Add(30 * time.Second)
	lag := env.fsm.IndexLag()
	if lag.CatchupUsers != 1 || lag.Oldest != 30*time.Second {
		t.Fatalf("IndexLag = %+v, want one user waiting 30s", lag)
	}
	env.fsm.indexInflight.Add(-1)
}

// TestCatchUpRemovesMessagesPebbleNoLongerHolds checks the delete half: a
// message that is indexed but was deleted from Pebble while the user waited
// for a catch-up leaves both SQLite and Bleve, and the kept ones stay.
func TestCatchUpRemovesMessagesPebbleNoLongerHolds(t *testing.T) {
	env := newFSMTestEnv(t)
	gs := newGatedSearch(t)
	close(gs.gate)
	env.fsm.SetSearchManager(gs)
	putProfile(t, env, 1, "u1")
	putMailSearchable(t, env, 2, "u1", "keep")
	putMailSearchable(t, env, 3, "u1", "gone")
	if got := searchGUIDs(t, gs.SearchManager, "u1"); !slices.Equal(got, []string{"gone", "keep"}) {
		t.Fatalf("precondition: indexed %q", got)
	}

	// The delete reached Pebble but its index work was dropped.
	if err := env.pebble.Delete([]byte("/user/u1/mail/gone")); err != nil {
		t.Fatal(err)
	}
	env.fsm.indexInflight.Add(1)
	env.fsm.catchup.mark("u1", time.Now())
	env.fsm.catchupOne()

	want := []string{"keep"}
	if got := searchGUIDs(t, gs.SearchManager, "u1"); !slices.Equal(got, want) {
		t.Errorf("bleve = %q, want %q", got, want)
	}
	if got := sqliteGUIDs(t, env, "u1"); !slices.Equal(got, want) {
		t.Errorf("sqlite = %q, want %q", got, want)
	}
}

// failingBorrow is a search manager whose per-user index cannot be opened.
type failingBorrow struct{ *store.SearchManager }

func (failingBorrow) BorrowMail(string) (*store.BorrowedMailIndex, func(), error) {
	return nil, nil, errors.New("index unavailable")
}

// TestCatchUpThatCannotOpenTheIndexFails checks that a catch-up which could not
// borrow the user's search index is reported as failed, so the clean-shutdown
// marker is not written over an index that is missing the backlog.
func TestCatchUpThatCannotOpenTheIndexFails(t *testing.T) {
	env := newFSMTestEnv(t)
	sm, err := store.NewSearchManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sm.Close() })
	env.fsm.SetSearchManager(failingBorrow{sm})
	putProfile(t, env, 1, "u1")
	val, _ := proto.Marshal(&bongov1.MailMeta{Guid: "m1", Subject: "findme"})
	if err := env.pebble.Set([]byte("/user/u1/mail/m1"), val); err != nil {
		t.Fatal(err)
	}
	env.fsm.indexInflight.Add(1)
	env.fsm.catchup.mark("u1", time.Now())
	env.fsm.catchupOne()

	if env.fsm.DerivedIndexesComplete() {
		t.Fatal("DerivedIndexesComplete = true after a catch-up that could not open the index")
	}
	if env.fsm.indexInflight.Load() != 0 {
		t.Error("failed catch-up kept its inflight unit")
	}
}
