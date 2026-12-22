package cluster

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/mimesafe"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

const (
	headerBackfillBatch    = 50
	headerBackfillPause    = 200 * time.Millisecond
	headerBackfillInterval = 30 * time.Minute
)

// indexMailHeaders fills the header-derived view columns (to_me, sender_addr,
// list_id, list_name) of an already indexed mail from its metadata. mine are
// the user's own addresses. It reads no blob, so the live indexer and a
// rebuild can call it for every message. complete says the metadata is known
// to carry Cc and List-Id: true for the live indexer, false for a rebuild,
// which leaves the row for the backfill to repair from the blob.
func indexMailHeaders(metadata *store.MetadataManager, userID, guid string, meta *bongov1.MailMeta, mine map[string]bool, complete bool) error {
	return fillMailHeaders(managerUser{m: metadata, userID: userID}, guid, meta, mine, complete)
}

// headerWriter is what fillMailHeaders needs from a user's database. A
// borrowed *store.UserIndex satisfies it directly, so background walkers write
// through the pin they already hold.
type headerWriter interface {
	SetMailHeaders(guid string, v store.MailHeaderValues) error
}

// managerUser writes through the manager's foreground path (a pin per call).
type managerUser struct {
	m      *store.MetadataManager
	userID string
}

func (u managerUser) SetMailHeaders(guid string, v store.MailHeaderValues) error {
	return u.m.SetMailHeaders(u.userID, guid, v)
}

// fillMailHeaders is indexMailHeaders over a headerWriter.
func fillMailHeaders(w headerWriter, guid string, meta *bongov1.MailMeta, mine map[string]bool, complete bool) error {
	v := store.MailHeaderFields(meta, mine)
	v.Complete = complete
	return w.SetMailHeaders(guid, v)
}

// HeaderBackfill fills the header-derived view columns for mail indexed before
// they existed. It has the shape of PreviewBackfill: it runs on every node
// (the SQLite indexes are node-local and nothing here writes Raft state), a
// single goroutine works in small batches with a pause between them, and the
// state lives in the index itself (to_me IS NULL, or headers_rev IS NULL for a
// row whose MailMeta may predate Cc and List-Id), so it resumes across
// restarts and does not revisit a row once it is complete.
//
// It also fills the participants table (From, To and Cc addresses, written by
// SetMailHeaders with the columns) and re-visits every row below
// store.HeadersRevCurrent, so mail derived before participants existed
// (headers_rev 1) is repaired once: Cc is read from the blob where MailMeta
// lacks it. A node's conversation results are partial until its pass is done.
//
// to_me is judged against the user's addresses as they are when the backfill
// reaches the row, not as they were at delivery: the addresses index is itself
// derived. That includes the one-time pass over rows of the earlier revision.
//
// Mail delivered before List-Id was recorded in MailMeta, and mail appended by
// IMAP or imported before Cc and List-Id were recorded, has an empty ListId or
// Cc; the backfill then reads both headers from the blob, once per message
// (batches of 50, 200 ms apart). A blob that
// cannot be read does not leave the row pending: the columns that MailMeta can
// answer are written, so one lost blob cannot make every pass retry the row.
type HeaderBackfill struct {
	ps       *store.PebbleStore
	blobs    *store.BlobStore
	metadata *store.MetadataManager
	logger   *slog.Logger

	batch    int
	pause    time.Duration
	interval time.Duration
	// afterBatch, when set, runs after each batch (tests).
	afterBatch func()
}

// NewHeaderBackfill builds a backfill with production batch size and pacing.
func NewHeaderBackfill(ps *store.PebbleStore, blobs *store.BlobStore, metadata *store.MetadataManager, logger *slog.Logger) *HeaderBackfill {
	return &HeaderBackfill{
		ps: ps, blobs: blobs, metadata: metadata, logger: logger,
		batch: headerBackfillBatch, pause: headerBackfillPause, interval: headerBackfillInterval,
	}
}

// SetPause sets the pause between batches. Measurement harnesses use it to
// run a pass without the production pacing; the server never calls it.
func (b *HeaderBackfill) SetPause(d time.Duration) { b.pause = d }

// Run does one pass immediately, then repeats every b.interval until ctx is
// cancelled. The repeat picks up mail indexed by a node that lagged behind.
func (b *HeaderBackfill) Run(ctx context.Context) {
	for {
		b.RunPass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(b.interval):
		}
	}
}

// RunPass walks every user once and returns the number of rows filled.
func (b *HeaderBackfill) RunPass(ctx context.Context) int {
	if b.metadata == nil || b.metadata.System == nil {
		return 0
	}
	ids, err := b.metadata.System.ListUserIDs()
	if err != nil {
		b.logger.Warn("header-backfill: listing users failed", "error", err)
		return 0
	}
	filled := 0
	stopped := false
	for _, userID := range ids {
		n, ok := b.backfillUser(ctx, userID)
		filled += n
		if !ok {
			stopped = true
			break
		}
	}
	switch {
	case stopped:
		b.logger.Info("header-backfill: pass stopped before the end", "filled", filled)
	case filled > 0:
		b.logger.Info("header-backfill: pass complete", "filled", filled)
	}
	return filled
}

// backfillUser returns the rows filled and false if ctx was cancelled.
func (b *HeaderBackfill) backfillUser(ctx context.Context, userID string) (int, bool) {
	mine, err := b.metadata.UserAddresses(userID)
	if err != nil {
		b.logger.Warn("header-backfill: reading user addresses failed", "user", userID, "error", err)
		return 0, true
	}
	filled := 0
	cursor := ""
	for {
		if ctx.Err() != nil {
			return filled, false
		}
		next, n, state := b.runBatch(ctx, userID, cursor, mine)
		cursor = next
		filled += n
		switch state {
		case batchCancelled:
			return filled, false
		case batchDone:
			return filled, true
		}
		if b.afterBatch != nil {
			b.afterBatch()
		}
		if state == batchLast {
			return filled, ctx.Err() == nil
		}
		select {
		case <-ctx.Done():
			return filled, false
		case <-time.After(b.pause):
		}
	}
}

type batchState int

const (
	batchMore      batchState = iota // rows were handled; ask again
	batchDone                        // nothing pending, or the user cannot be read: move on
	batchLast                        // rows were handled and no more are pending
	batchCancelled                   // ctx was cancelled
)

// runBatch handles one batch of the user's pending rows. It borrows the
// user's database for the batch only and releases it before returning, so the
// pause between batches (and the walk over other users) holds no database open.
func (b *HeaderBackfill) runBatch(ctx context.Context, userID, cursor string, mine map[string]bool) (string, int, batchState) {
	idx, release, err := b.metadata.BorrowRead(userID)
	if err != nil {
		b.logger.Warn("header-backfill: opening user index failed", "user", userID, "error", err)
		return cursor, 0, batchDone
	}
	defer release()
	if idx == nil {
		// No database: the account has no mail, so nothing is pending.
		return cursor, 0, batchDone
	}
	guids, err := idx.PendingHeaders(cursor, b.batch)
	if err != nil {
		b.logger.Warn("header-backfill: listing pending failed", "user", userID, "error", err)
		return cursor, 0, batchDone
	}
	if len(guids) == 0 {
		return cursor, 0, batchDone
	}
	filled := 0
	for _, guid := range guids {
		if ctx.Err() != nil {
			return cursor, filled, batchCancelled
		}
		cursor = guid
		if b.fill(idx, userID, guid, mine) {
			filled++
		}
	}
	if len(guids) < b.batch {
		// A short batch is the end of the user's pending rows (the cursor only
		// moves forward), so the next borrow, a reopen of the database just to
		// learn it is empty, is skipped.
		return cursor, filled, batchLast
	}
	return cursor, filled, batchMore
}

func (b *HeaderBackfill) fill(w headerWriter, userID, guid string, mine map[string]bool) bool {
	var meta bongov1.MailMeta
	data, err := b.ps.Get([]byte("/user/" + userID + "/mail/" + guid))
	switch {
	case errors.Is(err, store.ErrNotFound):
		// The message is gone; a derived row with to_me = 0 stops it being pending.
	case err != nil:
		b.logger.Warn("header-backfill: reading MailMeta failed", "user", userID, "guid", guid, "error", err)
		return false
	default:
		if err := proto.Unmarshal(data, &meta); err != nil {
			// Unreadable metadata will not heal on retry; record the row as
			// derived rather than loop on it.
			b.logger.Warn("header-backfill: bad MailMeta", "user", userID, "guid", guid, "error", err)
			meta.Reset()
		}
	}
	if meta.ListId == "" || len(meta.Cc) == 0 {
		listID, cc := b.headersFromBlob(&meta)
		if meta.ListId == "" {
			meta.ListId = listID
		}
		if len(meta.Cc) == 0 {
			meta.Cc = cc
		}
	}
	if err := fillMailHeaders(w, guid, &meta, mine, true); err != nil {
		b.logger.Warn("header-backfill: storing headers failed", "user", userID, "guid", guid, "error", err)
		return false
	}
	return true
}

// headersFromBlob reads the List-Id and Cc headers of a message whose MailMeta
// did not record them, with the extraction delivery uses. Only the header block
// is parsed: the body is not needed and is most of the cost. It returns zero
// values when the blob is missing or unreadable.
func (b *HeaderBackfill) headersFromBlob(meta *bongov1.MailMeta) (listID string, cc []string) {
	if b.blobs == nil || meta.GetRawMessage().GetHash() == "" {
		return "", nil
	}
	raw, err := store.RawMessageBytes(b.blobs, meta)
	if err != nil {
		b.logger.Debug("header-backfill: blob unreadable", "guid", meta.GetGuid(), "error", err)
		return "", nil
	}
	env, err := mimesafe.ReadHeaderEnvelope(raw)
	if err != nil || env == nil {
		return "", nil
	}
	_, cc, listID = store.MailAddressHeaders(env)
	return listID, cc
}
