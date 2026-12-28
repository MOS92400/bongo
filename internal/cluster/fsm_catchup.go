package cluster

import (
	"strings"
	"sync"
	"time"

	"github.com/bongo-project/bongo/internal/observability"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// indexItem is one queued derived-index command. gen is the user's catch-up
// generation when it was queued: a catch-up bumps the generation, and the
// worker drops items of an older one, because the catch-up has re-read the
// user from Pebble and a stale put replayed on top could bring back a message
// whose delete was never queued (see indexCatchup).
//
// queuedAt only feeds the local lag metric and is never replicated or compared
// between nodes, so reading the clock for it does not touch FSM state.
type indexItem struct {
	cmd      *bongov1.RaftCommand
	userID   string
	gen      uint64
	queuedAt time.Time
}

// catchupEveryChunks is how many chunks the worker indexes before it runs one
// user's catch-up, so a queue that never empties cannot starve the catch-ups.
const catchupEveryChunks = 8

// indexCatchup records which users' derived indexes the queue could not follow.
//
// When the queue is full the FSM does not wait and does not index inline: it
// marks the user dirty here and returns. The committed entry is already in
// Pebble, so the worker later re-indexes the user from Pebble. Order matters:
//
//  1. start bumps the user's generation and clears the dirty flag together,
//     under mu. From then on Apply queues the user's commands again, with the
//     new generation.
//  2. Only then does the worker read Pebble. Whatever was applied before (1) is
//     in Pebble; whatever is applied after is queued and replays on top.
//     Re-indexing a present message and deleting an absent one are both
//     idempotent.
//  3. Items queued under an older generation are dropped (stale), so a put
//     queued before the user went dirty cannot overtake a dropped delete.
//
// mu is held only for map updates, never across Pebble, SQLite or Bleve I/O.
// The state is in memory: after a crash the missing clean-shutdown marker
// makes the next start rebuild every index from Pebble (checkDerivedIndexes).
type indexCatchup struct {
	mu      sync.Mutex
	gen     map[string]uint64
	dirty   map[string]time.Time // user -> when first marked
	running time.Time            // zero unless a catch-up is running
	active  bool
	// pending counts users awaiting a catch-up, including the running one.
	pending int
	// failed is set when a catch-up could not finish. The indexes may then
	// miss entries, so the clean-shutdown marker must not be written.
	failed bool
}

// state returns the user's current generation and whether the user is dirty.
func (c *indexCatchup) state(userID string) (gen uint64, dirty bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, dirty = c.dirty[userID]
	return c.gen[userID], dirty
}

// stale reports whether an item queued under gen predates a catch-up.
func (c *indexCatchup) stale(userID string, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen[userID] != gen
}

// mark records that userID needs a catch-up and reports whether it was not
// already waiting.
func (c *indexCatchup) mark(userID string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.dirty[userID]; ok {
		return false
	}
	if c.dirty == nil {
		c.dirty = make(map[string]time.Time)
	}
	c.dirty[userID] = now
	c.pending++
	return true
}

// start takes one dirty user for a catch-up: step 1 of the ordering above.
func (c *indexCatchup) start() (userID string, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var oldest time.Time
	for id, since := range c.dirty {
		if !ok || since.Before(oldest) {
			userID, oldest, ok = id, since, true
		}
	}
	if !ok {
		return "", false
	}
	delete(c.dirty, userID)
	if c.gen == nil {
		c.gen = make(map[string]uint64)
	}
	c.gen[userID]++
	c.running, c.active = oldest, true
	return userID, true
}

// finish ends the catch-up taken by start.
func (c *indexCatchup) finish(failed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = false
	c.running = time.Time{}
	c.pending--
	if failed {
		c.failed = true
	}
}

// snapshot returns the users awaiting a catch-up and the earliest time one was
// marked.
func (c *indexCatchup) snapshot() (users int, since time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active {
		since = c.running
	}
	for _, t := range c.dirty {
		if since.IsZero() || t.Before(since) {
			since = t
		}
	}
	return c.pending, since
}

// incomplete reports whether the derived indexes may miss entries Pebble has:
// a user is waiting, or a catch-up failed.
func (c *indexCatchup) incomplete() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pending > 0 || c.failed
}

// IndexLag is a node's derived-index lag. It carries counts and ages only,
// never user ids.
type IndexLag struct {
	// Pending is the commands queued behind the indexer.
	Pending int
	// Oldest is the age of the oldest work not yet done; zero when caught up.
	Oldest time.Duration
	// CatchupUsers is the users awaiting a catch-up from Pebble.
	CatchupUsers int
}

func (f *FSM) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

// IndexLag returns the node's derived-index lag. It is local: every node
// indexes its own copy.
func (f *FSM) IndexLag() IndexLag {
	queue, _ := f.indexWorker()
	lag := IndexLag{}
	if queue != nil {
		lag.Pending = len(queue)
	}
	var oldest time.Time
	if ns := f.indexOldest.Load(); ns != 0 {
		oldest = time.Unix(0, ns)
	}
	users, since := f.catchup.snapshot()
	lag.CatchupUsers = users
	if !since.IsZero() && (oldest.IsZero() || since.Before(oldest)) {
		oldest = since
	}
	if !oldest.IsZero() {
		lag.Oldest = max(0, f.clock().Sub(oldest))
	}
	return lag
}

// DerivedIndexesComplete reports whether the derived indexes hold everything
// Pebble does as far as this node knows: no user is awaiting a catch-up and
// none failed. Shutdown writes the clean-shutdown marker only when it is true;
// otherwise the next start rebuilds the indexes from Pebble.
func (f *FSM) DerivedIndexesComplete() bool {
	return !f.catchup.incomplete()
}

// userOfKey returns the user id of a /user/{id}/... key.
func userOfKey(key []byte) string {
	parts := strings.SplitN(string(key), "/", 4)
	if len(parts) < 3 || parts[1] != "user" {
		return ""
	}
	return parts[2]
}

// catchupOne runs the catch-up of one dirty user, if any is waiting, on the
// indexer worker (never on the apply path). It reports whether more users are
// still waiting.
func (f *FSM) catchupOne() (more bool) {
	if indexGate != nil {
		indexGate()
	}
	userID, ok := f.catchup.start()
	if !ok {
		return false
	}
	failed := false
	defer func() {
		f.catchup.finish(failed)
		// The inflight unit taken when the user was marked.
		f.indexInflight.Add(-1)
	}()
	observability.SearchIndexCatchups.Inc()
	n, err := rebuildUserMail(f.store, f.blobs, f.metadata, f.searchIndexer(), userID, f.logger)
	if err != nil {
		failed = true
		f.logger.Warn("fsm: search index catch-up failed; the next start rebuilds the indexes",
			"user", userID, "indexed", n, "error", err)
		return f.catchup.pendingUsers() > 0
	}
	f.logger.Info("fsm: search index caught up from pebble", "user", userID, "messages", n)
	return f.catchup.pendingUsers() > 0
}

// pendingUsers is the number of users marked and not yet started. A catch-up
// that is running is not counted.
func (c *indexCatchup) pendingUsers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.dirty)
}

// wakeCatchup tells an idle worker to look for a catch-up. Never blocks.
func (f *FSM) wakeCatchup() {
	select {
	case f.catchupWake <- struct{}{}:
	default:
	}
}
