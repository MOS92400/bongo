package cluster

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// batchRecorder is a SearchIndexer that can batch. It records every write in
// order, and its first IndexMail blocks until gate is closed, so a test can
// let the queue fill behind it.
type batchRecorder struct {
	gate    chan struct{}
	started chan struct{}
	once    sync.Once

	mu  sync.Mutex
	ops []string
}

func (r *batchRecorder) record(op string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ops = append(r.ops, op)
}

func (r *batchRecorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.ops)
}

func (r *batchRecorder) IndexMail(_, guid string, _, _ string, _ []string, _ string, _ int64, _ bool, _ []string, _ ...float64) error {
	r.once.Do(func() {
		close(r.started)
		<-r.gate
	})
	r.record("index " + guid)
	return nil
}

func (r *batchRecorder) IndexMailBatch(userID string, docs []store.MailIndexDoc) error {
	guids := make([]string, len(docs))
	for i, d := range docs {
		guids[i] = d.GUID
	}
	r.record("batch " + userID + " " + strings.Join(guids, ","))
	return nil
}

func (r *batchRecorder) IndexProfile(_, _, _ string) error { return nil }
func (r *batchRecorder) DeleteProfile(_ string) error      { return nil }
func (r *batchRecorder) DeleteMailIndex(_, guid string) error {
	r.record("delete " + guid)
	return nil
}

func mailDeleteCmd(userID, guid string) *bongov1.RaftCommand {
	return &bongov1.RaftCommand{Op: bongov1.Op_OP_DELETE, Key: []byte("/user/" + userID + "/mail/" + guid)}
}

// TestIndexerBatchesQueuedMail checks that mail queued behind a busy indexer
// is written as one Bleve batch per user, and that a delete in the same chunk
// flushes first, so it never overtakes the put it follows.
func TestIndexerBatchesQueuedMail(t *testing.T) {
	env := newFSMTestEnv(t)
	rec := &batchRecorder{gate: make(chan struct{}), started: make(chan struct{})}
	env.fsm.SetSearchManager(rec)
	ctx, cancel := context.WithCancel(context.Background())
	env.fsm.StartIndexer(ctx)
	t.Cleanup(func() { cancel(); env.fsm.StopIndexer() })

	// The first put is taken alone and blocks in IndexMail; the rest queue.
	env.fsm.Apply(mailPutLog(t, 1, "u1", "first"))
	select {
	case <-rec.started:
	case <-time.After(5 * time.Second):
		t.Fatal("indexer never picked up the first put")
	}

	idx := uint64(2)
	put := func(user, guid string) {
		env.fsm.Apply(mailPutLog(t, idx, user, guid))
		idx++
	}
	put("u1", "a")
	put("u2", "b")
	put("u1", "c")
	env.fsm.Apply(makeProtoLog(idx, mailDeleteCmd("u1", "a")))
	idx++
	put("u1", "d")

	close(rec.gate)
	if !env.fsm.WaitIdle(10 * time.Second) {
		t.Fatal("derived index backlog did not drain")
	}

	want := []string{
		"index first",
		"batch u1 a,c",
		"batch u2 b",
		"delete a",
		"batch u1 d",
	}
	if got := rec.seen(); !slices.Equal(got, want) {
		t.Fatalf("index writes:\n got %q\nwant %q", got, want)
	}
}

// TestIndexerChunkIsBounded checks that one chunk never holds more than
// indexChunkMax commands, so one batch never grows without limit.
func TestIndexerChunkIsBounded(t *testing.T) {
	queue := make(chan indexItem, indexChunkMax*2)
	for i := range 2 * (indexChunkMax - 1) {
		queue <- indexItem{cmd: &bongov1.RaftCommand{Key: []byte(fmt.Sprintf("/user/u/mail/%d", i))}}
	}
	first := indexItem{cmd: &bongov1.RaftCommand{Key: []byte("/user/u/mail/first")}}
	if got := len(takeIndexChunk(first, queue)); got != indexChunkMax {
		t.Fatalf("first chunk = %d commands, want %d", got, indexChunkMax)
	}
	if got := len(takeIndexChunk(first, queue)); got != indexChunkMax {
		t.Fatalf("second chunk = %d commands, want %d (the rest)", got, indexChunkMax)
	}
	if got := len(takeIndexChunk(first, queue)); got != 1 {
		t.Fatalf("chunk from an empty queue = %d commands, want 1", got)
	}
}

// TestIsMailKey pins which keys may join a batch.
func TestIsMailKey(t *testing.T) {
	for key, want := range map[string]bool{
		"/user/u1/mail/g1":       true,
		"/user/u1/event/g1":      false,
		"/user/u1/profile":       false,
		"/user/u1/mailbox/INBOX": false,
		"/system/mail/x/y":       false,
		"/user/u1/mail":          false,
	} {
		if got := isMailKey([]byte(key)); got != want {
			t.Errorf("isMailKey(%q) = %v, want %v", key, got, want)
		}
	}
}

// TestApplyAfterIndexerStopsIndexesInline checks that once the worker has
// returned, an apply indexes inline instead of queueing work nothing reads.
func TestApplyAfterIndexerStopsIndexesInline(t *testing.T) {
	env := newFSMTestEnv(t)
	rec := &orderRecorder{}
	env.fsm.SetSearchManager(rec)
	ctx, cancel := context.WithCancel(context.Background())
	env.fsm.StartIndexer(ctx)
	cancel()
	env.fsm.StopIndexer()

	env.fsm.Apply(mailPutLog(t, 1, "u1", "late"))
	if got := rec.seen(); !slices.Equal(got, []string{"late"}) {
		t.Fatalf("indexed %q after the worker stopped, want [late]", got)
	}
}

// queueRecorder is a batchRecorder that can also queue (as
// store.SearchManager.QueueMail does).
type queueRecorder struct{ batchRecorder }

func (r *queueRecorder) QueueMail(userID string, docs []store.MailIndexDoc) error {
	guids := make([]string, len(docs))
	for i, d := range docs {
		guids[i] = d.GUID
	}
	r.record("queue " + userID + " " + strings.Join(guids, ","))
	return nil
}

// TestIndexerQueuesLoneMail checks that a message taken alone, as it is
// whenever the indexer keeps up, goes to QueueMail rather than the
// per-message IndexMail, which wrote a Bleve segment per message.
func TestIndexerQueuesLoneMail(t *testing.T) {
	env := newFSMTestEnv(t)
	rec := &queueRecorder{}
	env.fsm.SetSearchManager(rec)
	ctx, cancel := context.WithCancel(context.Background())
	env.fsm.StartIndexer(ctx)
	t.Cleanup(func() { cancel(); env.fsm.StopIndexer() })

	env.fsm.Apply(mailPutLog(t, 1, "u1", "a"))
	if !env.fsm.WaitIdle(10 * time.Second) {
		t.Fatal("derived index backlog did not drain")
	}
	env.fsm.Apply(makeProtoLog(2, mailDeleteCmd("u1", "a")))
	if !env.fsm.WaitIdle(10 * time.Second) {
		t.Fatal("derived index backlog did not drain")
	}
	want := []string{"queue u1 a", "delete a"}
	if got := rec.seen(); !slices.Equal(got, want) {
		t.Fatalf("index writes:\n got %q\nwant %q", got, want)
	}
}
