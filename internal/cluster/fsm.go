package cluster

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"

	"github.com/bongo-project/bongo/internal/observability"
	"github.com/bongo-project/bongo/internal/store"
)

// raftAppliedIndexKey stores the highest Raft log index already applied to
// Pebble. Pebble persists independently of the Raft log, so on restart Raft
// replays committed entries; without this watermark those entries would be
// re-applied, re-creating data that was deleted after it was first written.
const raftAppliedIndexKey = "/system/raft/applied_index"

// Command represents a legacy JSON Raft FSM command (kept for backward compat).
type Command struct {
	Op    string `json:"op"`
	Key   []byte `json:"key"`
	Value []byte `json:"value,omitempty"`
}

// SearchIndexer is the interface for full-text search indexing.
type SearchIndexer interface {
	IndexMail(userID, guid string, subject, from string, to []string, body string, receivedAt int64, hasAttachment bool, tags []string, spamScore ...float64) error
	IndexProfile(userID, email, displayName string) error
	DeleteProfile(userID string) error
	DeleteMailIndex(userID, guid string) error
}

// BlobEnqueuer is the interface for blob sync enqueueing.
type BlobEnqueuer interface {
	Enqueue(hash string)
}

// FSM implements raft.FSM, applying committed log entries to Pebble.
type FSM struct {
	store    *store.PebbleStore
	blobs    *store.BlobStore
	metadata *store.MetadataManager
	logger   *slog.Logger

	// search, blobSync and notifier are injected by Agent.Run AFTER the FSM is
	// constructed and handed to Raft, so Raft's apply goroutine can already be
	// reading them while Run is still writing them -- a data race the race
	// detector reports as SetBlobSyncer against runDerivedIndexes. They are
	// interfaces, so an atomic.Pointer would need a wrapper per field; an
	// RWMutex read through the accessors below is simpler and the read side is
	// uncontended in practice.
	//
	// Read them ONLY via searchIndexer/blobSyncer/mailboxNotifier, never
	// directly: a direct read reintroduces the race silently.
	depsMu   sync.RWMutex
	search   SearchIndexer
	blobSync BlobEnqueuer
	notifier store.MailboxNotifier
	// settingsNotify is called after a write under /system/settings/.
	settingsNotify func()

	// indexQueue carries derived-index work off the Raft apply path. Guarded by
	// depsMu for the same reason as the fields above: StartIndexer assigns it
	// from Agent.Run while the apply goroutine is already reading it. Read it
	// only via indexWorker. It is
	// nil until StartIndexer is called, and while nil the work runs inline —
	// so any caller that never starts the worker (every unit test, and any
	// embedder that wants synchronous indexes) keeps the original behaviour.
	indexQueue chan indexItem
	// indexDone is closed when the worker returns, so an apply never queues
	// work nothing reads. Set with indexQueue.
	indexDone chan struct{}
	indexWG   sync.WaitGroup
	// indexInflight counts applies in progress plus items queued but not yet
	// processed, so WaitIdle can tell "drained" from "still working".
	// A user awaiting a catch-up counts one, until the catch-up is done.
	indexInflight atomic.Int64

	// catchup tracks the users whose index the full queue could not follow.
	catchup indexCatchup
	// catchupWake nudges an idle worker to run a catch-up. Capacity one.
	catchupWake chan struct{}
	// indexOldest is the queuedAt (unix nanos) of the oldest command the
	// worker has taken and not finished, or 0. Local lag metric only.
	indexOldest atomic.Int64

	// indexFullMu guards the rate limit on the queue-full warning. now is
	// replaced in tests; nil means time.Now.
	indexFullMu         sync.Mutex
	indexFullLast       time.Time
	indexFullSuppressed int
	now                 func() time.Time
}

// indexFullWarnInterval is the least time between two queue-full warnings. A
// sustained overflow hits on every apply and would otherwise log once per mail.
const indexFullWarnInterval = time.Minute

// noteIndexQueueFull logs the queue-full warning at most once per
// indexFullWarnInterval; the next line that is logged carries how many were
// suppressed in between. It runs on the apply goroutine, so it only takes a
// short mutex.
func (f *FSM) noteIndexQueueFull(key string) {
	now := time.Now
	if f.now != nil {
		now = f.now
	}
	t := now()
	f.indexFullMu.Lock()
	if !f.indexFullLast.IsZero() && t.Sub(f.indexFullLast) < indexFullWarnInterval {
		f.indexFullSuppressed++
		f.indexFullMu.Unlock()
		return
	}
	suppressed := f.indexFullSuppressed
	f.indexFullSuppressed = 0
	f.indexFullLast = t
	f.indexFullMu.Unlock()
	f.logger.Warn("fsm: derived index queue full, user marked for catch-up",
		"depth", indexQueueDepth,
		"key", key,
		"suppressed", suppressed,
	)
}

// indexQueueDepth bounds the derived-index backlog. Sized generously: the work
// per item is milliseconds once a user's handles are open, so the queue only
// fills if indexing genuinely cannot keep up, at which point the user is
// marked for a catch-up from Pebble and the apply carries on (see
// updateDerivedIndexes).
var indexQueueDepth = 4096 // a var so tests can fill it cheaply

// indexGate, when set, is called by the index worker before each chunk and
// catch-up and may block. Only a soakhooks build sets it; nil in a release.
var indexGate func()

// slowIndexThreshold is the point at which derived indexing is considered
// anomalous and gets logged. Opening a user's SQLite and Bleve handles for the
// first time is the usual cause; it should still be well under this.
const slowIndexThreshold = time.Second

// slowApplyThreshold is the point at which a single FSM.Apply is considered
// anomalous. raft handles Apply and Snapshot on the same goroutine, so a slow
// apply blocks all writers.
const slowApplyThreshold = 2 * time.Second

// StartIndexer moves derived-index maintenance (per-user SQLite and Bleve)
// onto a background worker so it cannot block Raft's apply loop.
//
// The apply path looks bounded and is not: the 5s timeout callers pass via
// store.DeliverMail -> ApplyCommand bounds only ENQUEUEING the log entry (see
// ApplyCommand in forward.go), while the subsequent future.Error() waits with no
// deadline until the FSM has applied it. Indexing inline therefore let a slow
// index open stall mail delivery indefinitely — observed in production as an 85s
// delay on the first delivery after a restart, against 63ms for the same message
// once the user's handles were open.
//
// A single worker preserves apply order: a delete followed by a re-index of the
// same GUID must not be reordered. Safe to skip — with no worker started,
// indexing stays inline.
func (f *FSM) StartIndexer(ctx context.Context) {
	// Check-and-set under the lock: Agent.Run calls this while Raft's apply
	// goroutine is already reading indexQueue on every command, and the bare
	// check-then-assign was both a data race and a double-start window.
	f.depsMu.Lock()
	if f.indexQueue != nil {
		f.depsMu.Unlock()
		return
	}
	queue := make(chan indexItem, indexQueueDepth)
	done := make(chan struct{})
	f.indexQueue = queue
	f.indexDone = done
	f.depsMu.Unlock()

	// The worker closes over `queue` rather than reading f.indexQueue, so it
	// never touches the guarded field at all.
	clearLag := observability.SetSearchIndexLagSource(func() (float64, int) {
		lag := f.IndexLag()
		return lag.Oldest.Seconds(), lag.CatchupUsers
	})
	f.indexWG.Add(1)
	go func() {
		defer f.indexWG.Done()
		defer close(done)
		defer clearLag()
		chunks := 0
		for {
			select {
			case <-ctx.Done():
				// Drain what is already queued, and every waiting catch-up,
				// before returning: the entries are committed in Raft, so
				// dropping them would leave the derived indexes behind until
				// the next rebuild.
				for {
					select {
					case it := <-queue:
						f.indexChunk(takeIndexChunk(it, queue))
						continue
					default:
					}
					if !f.catchupOne() && len(queue) == 0 {
						return
					}
				}
			case it := <-queue:
				f.indexChunk(takeIndexChunk(it, queue))
				// Under constant overload the queue never empties, so
				// the catch-ups get a share of the worker.
				if chunks++; chunks >= catchupEveryChunks {
					chunks = 0
					if f.catchupOne() {
						f.wakeCatchup()
					}
				}
			case <-f.catchupWake:
				if f.catchupOne() {
					f.wakeCatchup()
				}
			}
		}
	}()
}

// indexChunkMax bounds how many queued commands the worker takes at once, and
// so the documents in one Bleve batch.
const indexChunkMax = store.DefaultBatchDocs

// liveBatchBytes caps the text held in one chunk's pending Bleve documents,
// as borrowedBatchBytes does for the rebuild: analysing a batch costs many
// times its text in memory.
const liveBatchBytes = 2 << 20

// takeIndexChunk returns first plus whatever else is already queued, up to
// indexChunkMax. It never waits: when the indexer keeps up, a chunk is one
// command and nothing is delayed.
func takeIndexChunk(first indexItem, queue chan indexItem) []indexItem {
	chunk := []indexItem{first}
	for len(chunk) < indexChunkMax {
		select {
		case cmd := <-queue:
			chunk = append(chunk, cmd)
		default:
			return chunk
		}
	}
	return chunk
}

// mailBatchIndexer is implemented by a search index that can write several of
// a user's mail documents as one batch (store.SearchManager).
type mailBatchIndexer interface {
	IndexMailBatch(userID string, docs []store.MailIndexDoc) error
}

// mailQueueIndexer is implemented by a search index that holds mail documents
// briefly so a user's mail shares a batch even when it arrives one message at
// a time (store.SearchManager.QueueMail, store.MailQueueDelay).
type mailQueueIndexer interface {
	QueueMail(userID string, docs []store.MailIndexDoc) error
}

// batchWriter returns how indexChunk writes a user's documents: queued when
// the search index can hold them, as one batch otherwise. queued reports the
// first, which also takes a chunk of one.
func batchWriter(search any) (write func(string, []store.MailIndexDoc) error, queued, ok bool) {
	if q, isQ := search.(mailQueueIndexer); isQ {
		return q.QueueMail, true, true
	}
	if bi, isB := search.(mailBatchIndexer); isB {
		return bi.IndexMailBatch, false, true
	}
	return nil, false, false
}

// liveMailBatch holds the Bleve documents of one chunk, per user, in arrival
// order.
type liveMailBatch struct {
	users []string
	docs  map[string][]store.MailIndexDoc
	bytes int
}

func (b *liveMailBatch) add(userID string, doc store.MailIndexDoc) {
	if b.docs == nil {
		b.docs = map[string][]store.MailIndexDoc{}
	}
	if _, ok := b.docs[userID]; !ok {
		b.users = append(b.users, userID)
	}
	b.docs[userID] = append(b.docs[userID], doc)
	b.bytes += len(doc.Body) + len(doc.Subject) + len(doc.From)
}

// indexChunk runs the derived-index work for a chunk taken off the queue.
// Every message's SQLite work runs as before; the chunk's Bleve mail documents
// are written as one batch per user. Indexing one Bleve document per call
// makes Scorch write and merge a segment per message, which made search
// indexing the delivery limit under load (about 16 messages/s on a 2-vCPU
// server). The documents go to QueueMail when the search index has it, which
// also batches a user's mail across chunks (store.MailQueueDelay), so a chunk
// of one takes this path too; otherwise a chunk of one, or a search index
// without batching, takes the per-message path unchanged.
//
// Order is kept: the batch is flushed before any command that is not a mail
// put (a delete must not overtake the put it follows), and the commands are
// counted done only after the flush, so WaitIdle and shutdown wait for it.
func (f *FSM) indexChunk(items []indexItem) {
	if indexGate != nil {
		indexGate()
	}
	for range items {
		observability.SearchIndexBacklog.Dec()
	}
	defer f.indexInflight.Add(-int64(len(items)))
	f.indexOldest.Store(items[0].queuedAt.UnixNano())
	defer func() {
		// The queue holds only newer items now; the next dequeue sets the
		// oldest again. Empty means caught up.
		if q, _ := f.indexWorker(); len(q) == 0 {
			f.indexOldest.Store(0)
		}
	}()

	// A catch-up has re-read these users from Pebble since the item was
	// queued, so it would only replay a possibly outdated state.
	chunk := make([]*bongov1.RaftCommand, 0, len(items))
	for _, it := range items {
		if !f.catchup.stale(it.userID, it.gen) {
			chunk = append(chunk, it.cmd)
		}
	}

	write, queued, ok := batchWriter(f.searchIndexer())
	if !ok || (len(chunk) == 1 && !queued) {
		for _, cmd := range chunk {
			f.runDerivedIndexes(cmd)
		}
		return
	}
	batch := &liveMailBatch{}
	for _, cmd := range chunk {
		if cmd.Op != bongov1.Op_OP_PUT || !isMailKey(cmd.Key) {
			f.flushLiveBatch(write, batch)
		}
		f.runDerivedIndexesInto(cmd, batch)
		if batch.bytes >= liveBatchBytes {
			f.flushLiveBatch(write, batch)
		}
	}
	f.flushLiveBatch(write, batch)
}

// flushLiveBatch writes and empties the batch. A failed write is logged like
// a failed per-message write: the messages stay delivered and the next
// rebuild indexes them.
func (f *FSM) flushLiveBatch(write func(string, []store.MailIndexDoc) error, batch *liveMailBatch) {
	for _, userID := range batch.users {
		docs := batch.docs[userID]
		if err := write(userID, docs); err != nil {
			f.logger.Warn("fsm: failed to index mail in bleve", "error", err, "user", userID, "messages", len(docs))
		}
	}
	*batch = liveMailBatch{}
}

// isMailKey reports whether key is /user/{id}/mail/{guid}.
func isMailKey(key []byte) bool {
	parts := strings.SplitN(string(key), "/", 5)
	return len(parts) == 5 && parts[1] == "user" && parts[3] == "mail"
}

// StopIndexer waits for the background indexer to finish draining. Call after
// cancelling the context passed to StartIndexer.
func (f *FSM) StopIndexer() {
	f.indexWG.Wait()
}

// WaitIdle blocks until no apply is in progress and the derived-index backlog
// is empty, or timeout expires, and reports whether it drained. Intended for
// tests and shutdown, not for the delivery path.
func (f *FSM) WaitIdle(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if f.indexInflight.Load() == 0 {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return f.indexInflight.Load() == 0
}

// Compile-time interface check.
var _ raft.FSM = (*FSM)(nil)

// NewFSM creates a new FSM backed by the given stores.
func NewFSM(s *store.PebbleStore, blobs *store.BlobStore, meta *store.MetadataManager, logger *slog.Logger) *FSM {
	return &FSM{
		store:       s,
		blobs:       blobs,
		metadata:    meta,
		logger:      logger,
		catchupWake: make(chan struct{}, 1),
	}
}

// SetSearchManager sets the search indexer (initialized after FSM).
func (f *FSM) SetSearchManager(s SearchIndexer) {
	f.depsMu.Lock()
	defer f.depsMu.Unlock()
	f.search = s
}

// SetBlobSyncer sets the blob syncer (initialized after FSM).
func (f *FSM) SetBlobSyncer(bs BlobEnqueuer) {
	f.depsMu.Lock()
	defer f.depsMu.Unlock()
	f.blobSync = bs
}

// SetNotifier sets the mailbox notifier (initialized after FSM).
//
// The FSM is where mailbox events are emitted, because it is the one component
// that runs on EVERY node: a client idling on a follower has to learn about a
// change made through the leader, and only the apply of the replicated log
// entry happens on both.
func (f *FSM) SetNotifier(n store.MailboxNotifier) {
	f.depsMu.Lock()
	defer f.depsMu.Unlock()
	f.notifier = n
}

// SetSettingsNotifier registers a callback the FSM calls, on every node, after
// it applied a write or delete under /system/settings/. The callback must not
// block (the agent's sends on a one-slot channel); it runs on the apply path.
func (f *FSM) SetSettingsNotifier(fn func()) {
	f.depsMu.Lock()
	defer f.depsMu.Unlock()
	f.settingsNotify = fn
}

func (f *FSM) settingsNotifier() func() {
	f.depsMu.RLock()
	defer f.depsMu.RUnlock()
	return f.settingsNotify
}

// searchIndexer returns the current search indexer, or nil if none is set.
// Callers snapshot once and use the returned value: re-reading mid-operation
// could observe a different indexer partway through.
func (f *FSM) searchIndexer() SearchIndexer {
	f.depsMu.RLock()
	defer f.depsMu.RUnlock()
	return f.search
}

// blobSyncer returns the current blob syncer, or nil if none is set.
func (f *FSM) blobSyncer() BlobEnqueuer {
	f.depsMu.RLock()
	defer f.depsMu.RUnlock()
	return f.blobSync
}

// indexWorker returns the derived-index queue and the channel closed when its
// worker returns; both nil until StartIndexer, in which case callers index
// inline.
func (f *FSM) indexWorker() (chan indexItem, chan struct{}) {
	f.depsMu.RLock()
	defer f.depsMu.RUnlock()
	return f.indexQueue, f.indexDone
}

// mailboxNotifier returns the current notifier, or nil if none is set.
func (f *FSM) mailboxNotifier() store.MailboxNotifier {
	f.depsMu.RLock()
	defer f.depsMu.RUnlock()
	return f.notifier
}

// appliedIndex returns the highest Raft index already applied to Pebble, or 0.
func (f *FSM) appliedIndex() uint64 {
	return AppliedIndex(f.store)
}

// setAppliedIndex records the highest Raft index applied to Pebble.
func (f *FSM) setAppliedIndex(idx uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], idx)
	if err := f.store.Set([]byte(raftAppliedIndexKey), buf[:]); err != nil {
		f.logger.Warn("fsm: failed to persist applied index", "index", idx, "error", err)
	}
}

// Apply applies a committed Raft log entry to the Pebble store. Entries at or
// below the persisted applied index are skipped so that log replay on restart
// does not re-apply (and thereby resurrect deleted) data.
func (f *FSM) Apply(log *raft.Log) interface{} {
	// Timed so a slow apply names itself. raft serialises Apply and Snapshot on
	// one goroutine, so anything slow here stalls every writer — and raft's own
	// logs say nothing about time spent inside the FSM.
	start := time.Now()
	defer func() {
		elapsed := time.Since(start)
		observability.RaftFSMApplySeconds.Observe(elapsed.Seconds())
		if elapsed >= slowApplyThreshold {
			f.logger.Warn("fsm: apply was slow",
				"index", log.Index,
				"duration_ms", elapsed.Milliseconds(),
			)
		}
	}()

	if log.Index != 0 && log.Index <= f.appliedIndex() {
		return nil
	}
	// Count the whole apply as in-flight. The Pebble write becomes visible to
	// readers before updateDerivedIndexes queues its own +1, so without this
	// WaitIdle could report idle with the key written and no SQLite row yet.
	// The queued item's +1 is taken before this deferred -1, so the counter
	// never touches zero between the write and the enqueue.
	f.indexInflight.Add(1)
	defer f.indexInflight.Add(-1)
	// applyEntryFn is indirected so a test can simulate a crash inside apply and
	// observe that the watermark has NOT advanced. The ordering below is the
	// whole guarantee: persist the entry first, record it as applied second.
	// Reversed, a crash in the gap leaves a watermark claiming an entry is
	// durable that was never written, and the replay-skip at the top of this
	// function then drops it silently. See TestFSMAppliedIndexNotAdvancedOnCrash.
	result := applyEntryFn(f, log)
	if log.Index != 0 {
		f.setAppliedIndex(log.Index)
	}
	return result
}

// applyEntryFn indirects FSM.applyEntry so tests can substitute it. Production
// always uses the method; see the call site in Apply for why the seam exists.
var applyEntryFn = (*FSM).applyEntry

// applyEntry applies a single committed Raft log entry to the Pebble store,
// decoding it as a protobuf RaftCommand and falling back to the legacy JSON
// format.
func (f *FSM) applyEntry(log *raft.Log) interface{} {
	var cmd bongov1.RaftCommand
	if err := proto.Unmarshal(log.Data, &cmd); err == nil && cmd.Op != bongov1.Op_OP_UNSPECIFIED {
		return f.applyProto(&cmd)
	}

	var legacyCmd Command
	if err := json.Unmarshal(log.Data, &legacyCmd); err != nil {
		f.logger.Error("fsm: failed to unmarshal command", "error", err)
		return fmt.Errorf("unmarshal command: %w", err)
	}

	var err error
	switch legacyCmd.Op {
	case "put":
		err = f.store.Set(legacyCmd.Key, legacyCmd.Value)
	case "delete":
		err = f.store.Delete(legacyCmd.Key)
	default:
		err = fmt.Errorf("unknown op: %q", legacyCmd.Op)
	}

	if err != nil {
		f.logger.Error("fsm: apply failed", "op", legacyCmd.Op, "key", string(legacyCmd.Key), "error", err)
		return err
	}

	f.logger.Debug("fsm: applied (json)", "op", legacyCmd.Op, "key", string(legacyCmd.Key))
	f.updateDerivedIndexes(&bongov1.RaftCommand{
		Op:    opStringToProto(legacyCmd.Op),
		Key:   legacyCmd.Key,
		Value: legacyCmd.Value,
	})
	return nil
}

func opStringToProto(op string) bongov1.Op {
	switch op {
	case "put":
		return bongov1.Op_OP_PUT
	case "delete":
		return bongov1.Op_OP_DELETE
	default:
		return bongov1.Op_OP_UNSPECIFIED
	}
}

// applyProto handles a protobuf-encoded RaftCommand.
func (f *FSM) applyProto(cmd *bongov1.RaftCommand) interface{} {
	// Snapshot before anything is written: deciding whether a message write is a
	// flag change needs the flags it replaces, and the write destroys them.
	pending := store.PrepareNotify(f.store, f.mailboxNotifier(), cmd, f.logger)

	if cmd.Op == bongov1.Op_OP_PUT && store.IsMailboxSyntheticCommand(cmd.Key) {
		result, err := store.ApplyMailboxCommand(f.store, cmd)
		if err != nil {
			// A name taken or a message gone since the caller looked is the
			// normal losing outcome of a race.
			level := slog.LevelError
			if errors.Is(err, store.ErrMailboxExists) || errors.Is(err, store.ErrNotFound) {
				level = slog.LevelDebug
			}
			f.logger.Log(context.Background(), level, "fsm: mailbox synthetic command failed", "key", string(cmd.Key), "error", err)
			return err
		}
		f.logger.Debug("fsm: mailbox synthetic command applied", "key", string(cmd.Key))
		f.handleMailboxCommandResult(result)
		pending.Emit(result)
		return nil
	}

	// Queue transitions (retry backoff, bounce, retry-now) arrive as a single
	// composite command so the delete of the old key and the write of the new
	// one commit together. Done as two separate commands, a crash between them
	// removed the message from the queue without writing it back: silent mail
	// loss with no error to act on.
	if cmd.Op == bongov1.Op_OP_PUT && store.IsQueueSyntheticCommand(cmd.Key) {
		if err := store.ApplyQueueCommand(f.store, cmd); err != nil {
			f.logger.Error("fsm: queue synthetic command failed", "key", string(cmd.Key), "error", err)
			return err
		}
		f.logger.Debug("fsm: queue synthetic command applied", "key", string(cmd.Key))
		return nil
	}

	// Bayes training arrives as one composite command: the FSM does the
	// counting, so concurrent trainings cannot lose updates and a message's
	// counters, trained total and marker commit together. Like the queue hook
	// it skips derived-index updates.
	if cmd.Op == bongov1.Op_OP_PUT && store.IsBayesSyntheticCommand(cmd.Key) {
		if err := store.ApplyBayesTrainCommand(f.store, cmd); err != nil {
			f.logger.Error("fsm: bayes synthetic command failed", "error", err)
			return err
		}
		return nil
	}

	// Per-user usage from the leader's recompute arrives as one composite
	// command so every value of a pass commits in one Pebble batch. Each entry
	// is conditional on the user's profile existing, so a pass that scanned
	// before a delete cannot bring a deleted user's usage key back. Like the
	// others it skips derived-index updates.
	if cmd.Op == bongov1.Op_OP_PUT && store.IsUserUsageSyntheticCommand(cmd.Key) {
		if err := store.ApplyUserUsageCommand(f.store, cmd); err != nil {
			f.logger.Error("fsm: user usage synthetic command failed", "error", err)
			return err
		}
		return nil
	}

	// Grant changes arrive as one composite command so a grant and its reverse
	// marker commit in one Pebble batch. Like Bayes and the queue it skips
	// derived-index updates. The payload carries its own timestamp: the FSM
	// must not read the clock.
	if cmd.Op == bongov1.Op_OP_PUT && store.IsACLSyntheticCommand(cmd.Key) {
		if err := store.ApplyACLCommand(f.store, cmd); err != nil {
			f.logger.Error("fsm: acl synthetic command failed", "error", err)
			return err
		}
		return nil
	}

	// Distribution groups are one composite command so the group, its address
	// record and the member index commit in one batch, with the address
	// compare-and-set inside the FSM. A refusal is the normal losing outcome
	// of a race or bad input: it is returned to the caller (errors.Is) and not
	// logged as an error. Time and ids are in the payload.
	if cmd.Op == bongov1.Op_OP_PUT && store.IsGroupSyntheticCommand(cmd.Key) {
		if err := store.ApplyGroupCommand(f.store, cmd); err != nil {
			if !store.IsGroupRefusal(err) {
				f.logger.Error("fsm: group synthetic command failed", "error", err)
			}
			return err
		}
		return nil
	}

	// The last-used touch of an app password is conditional here so it can
	// never bring back a record a revoke or user delete just removed. The day
	// is in the payload; the FSM does not read the clock.
	if cmd.Op == bongov1.Op_OP_PUT && store.IsAppPasswordSyntheticCommand(cmd.Key) {
		if err := store.ApplyAppPasswordTouch(f.store, cmd); err != nil {
			f.logger.Error("fsm: app password synthetic command failed", "error", err)
			return err
		}
		return nil
	}

	// The directory admin-group sync sets is_admin here, against the profile
	// as it stands at this point in the log, so it can neither revert a
	// concurrent profile write nor bring back a deleted profile. It does
	// nothing when the profile is absent or already carries the flag. It
	// skips derived-index updates: none of them derive from is_admin.
	if cmd.Op == bongov1.Op_OP_PUT && store.IsProfileAdminSyntheticCommand(cmd.Key) {
		if err := store.ApplyProfileAdmin(f.store, cmd); err != nil {
			f.logger.Error("fsm: profile admin synthetic command failed", "error", err)
			return err
		}
		return nil
	}

	// A device link is consumed conditionally here, so it works once across
	// every node. A refusal (absent, used or expired) is the normal losing
	// outcome of a second fetch, not a failure: it is returned to the caller,
	// which tells the two apart with errors.Is, and it is not logged as an
	// error. The time is in the payload; the FSM does not read the clock.
	if cmd.Op == bongov1.Op_OP_PUT && store.IsAppPasswordTicketCommand(cmd.Key) {
		if err := store.ApplyAppPasswordTicketConsume(f.store, cmd); err != nil {
			if !errors.Is(err, store.ErrTicketRefused) {
				f.logger.Error("fsm: device link command failed", "error", err)
			}
			return err
		}
		return nil
	}

	var err error
	switch cmd.Op {
	case bongov1.Op_OP_PUT:
		err = f.store.Set(cmd.Key, cmd.Value)
	case bongov1.Op_OP_DELETE:
		err = f.store.Delete(cmd.Key)
	default:
		err = fmt.Errorf("unknown op: %v", cmd.Op)
	}

	if err != nil {
		f.logger.Error("fsm: apply failed", "op", cmd.Op.String(), "key", string(cmd.Key), "error", err)
		return err
	}

	f.logger.Debug("fsm: applied", "op", cmd.Op.String(), "key", string(cmd.Key))

	f.updateDerivedIndexes(cmd)
	pending.Emit(nil)
	if bytes.HasPrefix(cmd.Key, []byte(store.SettingsPrefix)) {
		if fn := f.settingsNotifier(); fn != nil {
			fn()
		}
	}
	return nil
}

// handleMailboxCommandResult feeds a delivered message into the derived
// indexes. Notifications are NOT emitted here -- they go through
// store.PendingNotify, which every applier shares -- because this function only
// has a delivery to work with, and expunges, moves and flag changes need
// announcing too.
func (f *FSM) handleMailboxCommandResult(result *store.MailboxCommandResult) {
	if result == nil {
		return
	}
	f.indexNewMail(result.NewMail)
	// A cross-owner transfer wrote one MailMeta per message into another
	// account's namespace; each is indexed exactly as a delivery is.
	for _, nm := range result.NewMails {
		f.indexNewMail(nm)
	}
}

func (f *FSM) indexNewMail(newMail *store.MailboxNewMail) {
	if newMail == nil || newMail.Meta == nil {
		return
	}
	metaBytes, err := proto.Marshal(newMail.Meta)
	if err != nil {
		f.logger.Warn("fsm: failed to marshal delivered MailMeta for indexing", "error", err, "user", newMail.UserID, "guid", newMail.GUID)
		return
	}
	f.updateDerivedIndexes(&bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   []byte(fmt.Sprintf("/user/%s/mail/%s", newMail.UserID, newMail.GUID)),
		Value: metaBytes,
	})
}

// updateDerivedIndexes updates SQLite and Bleve indexes based on the applied
// key. Only per-user mail and event indexing is deferred to the background
// worker: it is the hot path and touches only per-user databases, so it is both
// the part worth moving and the part that is safe to move.
//
// Profile indexing stays inline because it writes the SHARED system.db, which
// callers also write directly (user creation inserts a row there). While
// indexing ran inside Apply those two could not overlap, because the caller was
// blocked on the apply; deferring it introduced real write-write contention and
// SQLITE_BUSY failures on user creation. Profile updates are rare, so inline
// costs nothing and keeps that serialisation intact. Blob-ref enqueueing stays
// inline too: it is a non-blocking channel send, already fast, with nothing to
// gain from deferral.
func (f *FSM) updateDerivedIndexes(cmd *bongov1.RaftCommand) {
	queue, done := f.indexWorker()
	if queue == nil || !isDeferrableIndexKey(cmd.Key) || workerGone(done) {
		f.runDerivedIndexes(cmd)
		return
	}

	// While the user waits for a catch-up, the catch-up covers this command:
	// it reads Pebble, where the command is already written.
	userID := userOfKey(cmd.Key)
	gen, dirty := f.catchup.state(userID)
	if dirty {
		return
	}

	// The command is retained by the queue, so hand the worker its own copy
	// rather than a value the caller may reuse or mutate after Apply returns.
	item := indexItem{
		cmd: &bongov1.RaftCommand{
			Op:    cmd.Op,
			Key:   append([]byte(nil), cmd.Key...),
			Value: append([]byte(nil), cmd.Value...),
		},
		userID:   userID,
		gen:      gen,
		queuedAt: f.clock(),
	}

	f.indexInflight.Add(1)
	// Inc and Dec commute, so the apply goroutine and the worker need no
	// ordering between them; a Set of len(queue) from both could land stale.
	observability.SearchIndexBacklog.Inc()
	select {
	case queue <- item:
		return
	default:
	}
	// Backlog full. Never wait and never index here: the entry is committed
	// and already in Pebble, so mark the user and let the worker re-index them
	// from Pebble (indexCatchup). Waiting held up every writer behind the
	// apply; indexing here wrote one Bleve segment per message, the cost the
	// worker's batches exist to avoid. The marked user holds one inflight
	// unit until the catch-up is done, so WaitIdle and shutdown wait for it.
	observability.SearchIndexBacklog.Dec()
	if f.catchup.mark(userID, f.clock()) {
		// Keeps this apply's unit as the catch-up's.
		f.wakeCatchup()
	} else {
		f.indexInflight.Add(-1)
	}
	f.noteIndexQueueFull(string(cmd.Key))
}

// workerGone reports whether the index worker has returned. Nothing reads the
// queue after that, so work must run inline rather than wait in it.
func workerGone(done chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// isDeferrableIndexKey reports whether a key's derived-index work may run on
// the background worker. Only per-user mail and event objects qualify — see
// updateDerivedIndexes for why profile keys must not.
func isDeferrableIndexKey(key []byte) bool {
	k := string(key)
	if !strings.HasPrefix(k, "/user/") || strings.HasSuffix(k, "/profile") {
		return false
	}
	parts := strings.SplitN(k, "/", 5) // ["", "user", "{id}", "{type}", "{guid}"]
	if len(parts) < 5 {
		return false
	}
	return parts[3] == "mail" || parts[3] == "event"
}

// runDerivedIndexes performs the actual derived-index maintenance. It runs on
// the background worker when one is started, and inline otherwise.
func (f *FSM) runDerivedIndexes(cmd *bongov1.RaftCommand) {
	f.runDerivedIndexesInto(cmd, nil)
}

// runDerivedIndexesInto is runDerivedIndexes with an optional batch for the
// mail's Bleve document (see indexChunk).
func (f *FSM) runDerivedIndexesInto(cmd *bongov1.RaftCommand, batch *liveMailBatch) {
	start := time.Now()
	defer func() {
		// Derived indexing used to be invisible, which is why an 85s stall in
		// here could only be attributed by decoding a spool envelope after the
		// fact. Anything above the threshold now says so at the time.
		if elapsed := time.Since(start); elapsed >= slowIndexThreshold {
			f.logger.Warn("fsm: derived index update was slow",
				"key", string(cmd.Key),
				"op", cmd.Op.String(),
				"duration_ms", elapsed.Milliseconds(),
			)
		}
	}()

	key := string(cmd.Key)

	if strings.HasPrefix(key, "/user/") {
		parts := strings.SplitN(key, "/", 5) // ["", "user", "{id}", "{type}", "{guid}"]
		if len(parts) >= 5 {
			userID := parts[2]
			objType := parts[3]
			guid := parts[4]

			switch objType {
			case "mail":
				f.indexStoreObject(userID, guid, store.DocTypeMail, cmd, batch)
			case "event":
				f.indexStoreObject(userID, guid, store.DocTypeEvent, cmd, batch)
			}
		}

		// Exactly /user/{id}/profile. A looser suffix match would also catch
		// /user/{id}/tag/profile and /user/{id}/bayes/{cat}/profile.
		if len(parts) == 4 && parts[3] == "profile" {
			userID := parts[2]
			f.indexProfile(userID, cmd)
		}
	}

	if cmd.Op == bongov1.Op_OP_PUT && f.blobSyncer() != nil {
		f.enqueueBlobRefs(cmd)
	}
}

// indexStoreObject updates the per-user SQLite and Bleve indexes for a mail or
// event. With a batch, a mail's Bleve document is added to it instead of being
// written; the caller flushes the batch.
func (f *FSM) indexStoreObject(userID, guid string, docType int, cmd *bongov1.RaftCommand, batch *liveMailBatch) {
	if f.metadata == nil {
		return
	}

	if cmd.Op == bongov1.Op_OP_DELETE {
		f.logger.Debug("fsm: derived index delete", "user", userID, "guid", guid)
		if docType == store.DocTypeMail {
			if err := f.metadata.DeleteMail(userID, guid); err != nil {
				f.logger.Warn("fsm: failed to delete mail from sqlite index", "error", err, "user", userID, "guid", guid)
			}
			if search := f.searchIndexer(); search != nil {
				if err := search.DeleteMailIndex(userID, guid); err != nil {
					f.logger.Warn("fsm: failed to delete mail from bleve", "error", err, "user", userID, "guid", guid)
				}
			}
		}
		return
	}

	if docType == store.DocTypeMail {
		var meta bongov1.MailMeta
		if err := proto.Unmarshal(cmd.Value, &meta); err != nil {
			f.logger.Warn("fsm: failed to parse MailMeta", "error", err, "user", userID, "guid", guid)
			return
		}

		if err := f.metadata.IndexMail(userID, guid, meta.Subject, meta.From, meta.ReceivedAt, meta.GetRawMessage().GetSize()); err != nil {
			f.logger.Warn("fsm: failed to index mail in sqlite", "error", err, "user", userID, "guid", guid)
		} else if mine, err := f.metadata.UserAddresses(userID); err != nil {
			f.logger.Warn("fsm: failed to read user addresses", "error", err, "user", userID, "guid", guid)
		} else if err := indexMailHeaders(f.metadata, userID, guid, &meta, mine, true); err != nil {
			f.logger.Warn("fsm: failed to index mail headers in sqlite", "error", err, "user", userID, "guid", guid)
		}

		search := f.searchIndexer()
		if search == nil {
			f.indexMailPreview(userID, guid, &meta)
			return
		}
		hasAttachment := len(meta.Attachments) > 0
		// Body text lives only in the blob, so indexing it costs a read
		// and a MIME parse. That is affordable here and nowhere else:
		// runDerivedIndexes is the background indexer, off the Raft apply
		// path (see StartIndexer), so this cannot stall delivery.
		body, preview, hasAtt, ok := mailContent(f.blobs, &meta, f.logger)
		if ok {
			if err := f.metadata.SetMailPreview(userID, guid, preview, hasAtt); err != nil {
				f.logger.Warn("fsm: failed to store mail preview", "error", err, "user", userID, "guid", guid)
			}
		}
		if batch != nil {
			batch.add(userID, store.MailIndexDoc{
				GUID: guid, Subject: meta.Subject, From: meta.From, To: meta.To, Body: body,
				ReceivedAt: meta.ReceivedAt, HasAttachment: hasAttachment, Tags: meta.Tags,
				SpamScore: float64(meta.SpamScore),
			})
			return
		}
		if err := search.IndexMail(userID, guid, meta.Subject, meta.From, meta.To, body, meta.ReceivedAt, hasAttachment, meta.Tags, float64(meta.SpamScore)); err != nil {
			f.logger.Warn("fsm: failed to index mail in bleve", "error", err, "user", userID, "guid", guid)
		}
	} else {
		f.logger.Debug("fsm: derived index update deferred for non-mail type", "user", userID, "guid", guid, "type", docType)
	}
}

// indexMailPreview stores the list preview for a mail when no search indexer is
// wired. A blob that cannot be read leaves the preview unset for the backfill.
func (f *FSM) indexMailPreview(userID, guid string, meta *bongov1.MailMeta) {
	_, preview, hasAtt, ok := mailContent(f.blobs, meta, f.logger)
	if !ok {
		return
	}
	if err := f.metadata.SetMailPreview(userID, guid, preview, hasAtt); err != nil {
		f.logger.Warn("fsm: failed to store mail preview", "error", err, "user", userID, "guid", guid)
	}
}

// indexProfile updates system.db and GAL index on profile changes.
func (f *FSM) indexProfile(userID string, cmd *bongov1.RaftCommand) {
	if cmd.Op == bongov1.Op_OP_DELETE {
		f.removeProfile(userID)
		return
	}

	var profile bongov1.UserProfile
	if err := proto.Unmarshal(cmd.Value, &profile); err != nil {
		f.logger.Warn("fsm: failed to parse UserProfile", "error", err, "user", userID)
		return
	}

	// The Pebble profile is the source of truth; users.enabled is derived
	// from it on every node so a stale row can never re-enable an account.
	enabled := 1
	if profile.Disabled {
		enabled = 0
	}
	if f.metadata != nil && f.metadata.System != nil {
		_, err := f.metadata.System.DB().Exec(`
			INSERT INTO users (id, username, display_name, enabled, created_at, modified_at)
			VALUES (?, ?, ?, ?, unixepoch(), unixepoch())
			ON CONFLICT(id) DO UPDATE SET
				display_name = excluded.display_name,
			enabled = excluded.enabled,
				modified_at = unixepoch()
		`, userID, profile.Email, profile.DisplayName, enabled)
		if err != nil {
			f.logger.Warn("fsm: failed to update system.db user", "error", err, "user", userID)
		}
	}

	if search := f.searchIndexer(); search != nil {
		if err := search.IndexProfile(userID, profile.Email, profile.DisplayName); err != nil {
			f.logger.Warn("fsm: failed to index profile in GAL", "error", err, "user", userID)
		}
	}
}

// removeProfile drops the users row and GAL entry for a deleted profile. It
// deletes by id only (the username is not known on DELETE) and is idempotent:
// a missing row or GAL entry is not an error.
func (f *FSM) removeProfile(userID string) {
	if userID == "" {
		return
	}
	if f.metadata != nil && f.metadata.System != nil {
		if _, err := f.metadata.System.DB().Exec(`DELETE FROM users WHERE id = ?`, userID); err != nil {
			f.logger.Warn("fsm: failed to delete system.db user", "error", err, "user", userID)
		}
	}
	if search := f.searchIndexer(); search != nil {
		if err := search.DeleteProfile(userID); err != nil {
			f.logger.Warn("fsm: failed to remove profile from GAL", "error", err, "user", userID)
		}
	}
}

// enqueueBlobRefs parses blob references from the value and enqueues them for sync.
func (f *FSM) enqueueBlobRefs(cmd *bongov1.RaftCommand) {
	key := string(cmd.Key)

	// Only mail keys have blob refs for now.
	if !strings.Contains(key, "/mail/") {
		return
	}

	var meta bongov1.MailMeta
	if err := proto.Unmarshal(cmd.Value, &meta); err != nil {
		return
	}

	blobSync := f.blobSyncer()
	if blobSync == nil {
		return
	}
	if meta.RawMessage != nil && meta.RawMessage.Hash != "" {
		blobSync.Enqueue(meta.RawMessage.Hash)
	}
	for _, att := range meta.Attachments {
		if att.Hash != "" {
			blobSync.Enqueue(att.Hash)
		}
	}
}

// Snapshot returns an FSMSnapshot that captures the current Pebble state.
func (f *FSM) Snapshot() (raft.FSMSnapshot, error) {
	// This runs on the FSM goroutine, so applies wait for it; the timer adds
	// nothing but a clock read.
	defer observability.RaftSnapshotCheckpoint.Since(time.Now())

	checkpointDir, err := os.MkdirTemp("", "bongo-snapshot-*")
	if err != nil {
		return nil, fmt.Errorf("creating snapshot temp dir: %w", err)
	}

	destDir := filepath.Join(checkpointDir, "pebble")
	if err := f.store.DB().Checkpoint(destDir); err != nil {
		if removeErr := os.RemoveAll(checkpointDir); removeErr != nil {
			f.logger.Warn("fsm: failed to remove failed snapshot checkpoint", "dir", checkpointDir, "error", removeErr)
		}
		return nil, fmt.Errorf("creating pebble checkpoint: %w", err)
	}

	f.logger.Info("fsm: snapshot checkpoint created", "dir", destDir)

	return &fsmSnapshot{
		checkpointDir: checkpointDir,
		pebbleDir:     destDir,
		logger:        f.logger,
	}, nil
}

// Restore restores the FSM from a snapshot.
func (f *FSM) Restore(rc io.ReadCloser) error {
	defer rc.Close()

	restoreDir, err := os.MkdirTemp("", "bongo-restore-*")
	if err != nil {
		return fmt.Errorf("creating restore temp dir: %w", err)
	}
	defer os.RemoveAll(restoreDir)

	pebbleDir := filepath.Join(restoreDir, "pebble")
	if err := os.MkdirAll(pebbleDir, 0o750); err != nil {
		return fmt.Errorf("creating restore pebble dir: %w", err)
	}

	if err := untar(rc, pebbleDir); err != nil {
		return fmt.Errorf("extracting snapshot: %w", err)
	}

	restored, err := store.NewPebbleStore(pebbleDir, store.WithLogger(f.logger))
	if err != nil {
		return fmt.Errorf("opening restored pebble: %w", err)
	}
	defer restored.Close()

	iter, err := restored.PrefixScan([]byte("/"))
	if err != nil {
		return fmt.Errorf("scanning restored data: %w", err)
	}
	defer iter.Close()

	// Restore must REPLACE the FSM state with the snapshot (raft.FSM contract),
	// not merge into it. Clear the existing keyspace and load the snapshot keys
	// in one atomic batch: merging would let keys deleted after the snapshot
	// survive (resurrecting them) and leave live-only keys behind.
	db := f.store.DB()
	batch := db.NewBatch()
	defer batch.Close()

	// Every key lives under the "/" prefix, so ["/", "0") spans all of them.
	if err := batch.DeleteRange([]byte("/"), []byte("0"), nil); err != nil {
		return fmt.Errorf("clearing store before restore: %w", err)
	}

	count := 0
	for iter.Next() {
		val, err := iter.Value()
		if err != nil {
			return fmt.Errorf("reading restored value: %w", err)
		}
		// Batch.Set copies key and value, so iterator-owned buffers are safe.
		if err := batch.Set(iter.Key(), val, nil); err != nil {
			return fmt.Errorf("staging restored key: %w", err)
		}
		count++
	}

	if err := db.Apply(batch, pebble.Sync); err != nil {
		return fmt.Errorf("applying restore batch: %w", err)
	}

	f.logger.Info("fsm: restored from snapshot", "keys", count)

	if err := rebuildDerivedIndexes(f.store, f.blobs, f.metadata, f.searchIndexer(), f.logger); err != nil {
		f.logger.Warn("fsm: rebuild derived indexes after restore failed", "error", err)
	}

	return nil
}

// fsmSnapshot implements raft.FSMSnapshot using a Pebble checkpoint.
type fsmSnapshot struct {
	checkpointDir string
	pebbleDir     string
	logger        *slog.Logger
}

var _ raft.FSMSnapshot = (*fsmSnapshot)(nil)

func (s *fsmSnapshot) Persist(sink raft.SnapshotSink) error {
	start := time.Now()
	counted := &countingWriter{w: sink}
	if err := tarDir(s.pebbleDir, counted); err != nil {
		_ = sink.Cancel()
		return fmt.Errorf("persisting snapshot: %w", err)
	}
	if err := sink.Close(); err != nil {
		return err
	}
	observability.RaftSnapshotPersist.Since(start)
	observability.RaftSnapshotBytes.Set(float64(counted.n))
	return nil
}

// countingWriter counts the bytes written through it, for the snapshot size
// gauge.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (s *fsmSnapshot) Release() {
	if s.checkpointDir != "" {
		if err := os.RemoveAll(s.checkpointDir); err != nil {
			s.logger.Warn("fsm: failed to clean up snapshot checkpoint", "dir", s.checkpointDir, "error", err)
			return
		}
		s.logger.Debug("fsm: snapshot checkpoint cleaned up", "dir", s.checkpointDir)
	}
}
