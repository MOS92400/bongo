package store

import (
	"log/slog"
	"sync"
	"time"
)

// MailQueueDelay is the longest a mail document given to QueueMail waits before
// it is written. Scorch writes and later merges a segment per batch, at 10-15 ms
// of CPU however few documents the batch holds (12.6 ms a message one at a
// time against 0.34 ms in batches of 64, on an 8,000-message index, where
// merge-plan settings and the persister nap made no useful difference; below
// the default merge floor of 2,000 documents the floor does matter, see
// userIndexMergeFloor). Live delivery at moderate rates gave one message per
// batch, and segment merging became the largest CPU cost of a loaded 2-vCPU
// server (27-43% in the 2026-12-08 load-test profile). Holding documents
// briefly lets a user's mail share a batch. Every read or change of a user's
// mail documents writes that user's pending ones first, so nothing ever sees
// the delay. A var so tests can change it.
var MailQueueDelay = time.Second

// queuedMailMaxBytes caps the text one user's pending documents may hold before
// they are written, as liveBatchBytes does for a chunk.
const queuedMailMaxBytes = 2 << 20

// mailQueue holds documents given to QueueMail until they are written.
//
// write is held while documents are taken and written, so a caller that
// flushes a user and then reads or deletes never runs between another
// flusher's take and write: once flushUser returns, every document queued
// before it is in the index.
type mailQueue struct {
	write sync.Mutex

	mu     sync.Mutex
	users  map[string]*queuedUserMail
	timer  *time.Timer
	closed bool
}

type queuedUserMail struct {
	docs  []MailIndexDoc
	bytes int
}

// QueueMail adds a user's mail documents to be written within MailQueueDelay,
// as one batch with any others pending for the user. A user's documents are
// written at once when they reach DefaultBatchDocs or queuedMailMaxBytes, and
// before any search of, single write to or delete from that user's mail index.
// After Close it writes at once. The FSM index worker is its only caller and
// keeps the documents in apply order; an error is from a write done here.
func (sm *SearchManager) QueueMail(userID string, docs []MailIndexDoc) error {
	if len(docs) == 0 {
		return nil
	}
	q := &sm.queue
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return sm.IndexMailBatch(userID, docs)
	}
	if q.users == nil {
		q.users = map[string]*queuedUserMail{}
	}
	u := q.users[userID]
	if u == nil {
		u = &queuedUserMail{}
		q.users[userID] = u
	}
	u.docs = append(u.docs, docs...)
	for _, d := range docs {
		u.bytes += len(d.Body) + len(d.Subject) + len(d.From)
	}
	full := len(u.docs) >= DefaultBatchDocs || u.bytes >= queuedMailMaxBytes
	if q.timer == nil {
		q.timer = time.AfterFunc(MailQueueDelay, sm.flushQueuedMail)
	}
	q.mu.Unlock()
	if full {
		return sm.flushUserMail(userID)
	}
	return nil
}

// flushQueuedMail writes every user's pending documents. It runs from the
// timer QueueMail starts; a write error is logged like the FSM's batch errors:
// the messages stay delivered and the next rebuild indexes them.
func (sm *SearchManager) flushQueuedMail() {
	q := &sm.queue
	q.write.Lock()
	defer q.write.Unlock()
	q.mu.Lock()
	users := q.users
	q.users = nil
	q.timer = nil
	q.mu.Unlock()
	for userID, u := range users {
		if err := sm.IndexMailBatch(userID, u.docs); err != nil {
			slog.Warn("index: failed to write queued search documents", "error", err, "user", userID, "messages", len(u.docs))
		}
	}
}

// flushUserMail writes the user's pending documents, if any. When it returns,
// every document queued for the user before the call is in the index.
func (sm *SearchManager) flushUserMail(userID string) error {
	q := &sm.queue
	q.write.Lock()
	defer q.write.Unlock()
	q.mu.Lock()
	u := q.users[userID]
	delete(q.users, userID)
	q.mu.Unlock()
	if u == nil {
		return nil
	}
	return sm.IndexMailBatch(userID, u.docs)
}

// flushBeforeUse is flushUserMail for a caller about to read or change the
// user's mail documents. A failed write is logged and the caller goes on, as a
// failed write from the timer would have left it.
func (sm *SearchManager) flushBeforeUse(userID string) {
	if err := sm.flushUserMail(userID); err != nil {
		slog.Warn("index: failed to write queued search documents", "error", err, "user", userID)
	}
}

// dropQueuedMail discards pending documents: the user's, or everyone's when
// userID is empty. For DeleteUser and ResetUserIndexes, which remove the
// indexes the documents were for.
func (sm *SearchManager) dropQueuedMail(userID string) {
	q := &sm.queue
	q.write.Lock()
	defer q.write.Unlock()
	q.mu.Lock()
	defer q.mu.Unlock()
	if userID == "" {
		q.users = nil
		return
	}
	delete(q.users, userID)
}

// closeQueue writes everything pending and makes later QueueMail calls write
// at once. Close calls it before closing the indexes.
func (sm *SearchManager) closeQueue() {
	q := &sm.queue
	q.mu.Lock()
	q.closed = true
	if q.timer != nil {
		q.timer.Stop()
	}
	q.mu.Unlock()
	sm.flushQueuedMail()
}
