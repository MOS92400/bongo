package cluster

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

const (
	previewBackfillBatch    = 50
	previewBackfillPause    = 200 * time.Millisecond
	previewBackfillInterval = 30 * time.Minute
)

// PreviewBackfill fills the list preview for mail indexed before the preview
// columns existed, and for mail whose blob had not reached this node when it
// was first indexed.
//
// It runs on every node, not just the leader: the per-user SQLite indexes are
// node-local and the job writes no Raft state. It is a background job rather
// than a fill-on-listing so that the mailbox list never reads blobs.
//
// State lives in the index itself (preview IS NULL), so it is resumable across
// restarts and never rereads a filled row. A single goroutine, small batches
// and a pause between them keep it gentle on a live node.
type PreviewBackfill struct {
	ps       *store.PebbleStore
	blobs    *store.BlobStore
	metadata *store.MetadataManager
	logger   *slog.Logger

	batch    int
	pause    time.Duration
	interval time.Duration
	// unreadable counts rows skipped for an unreadable blob in the current
	// pass. Only the single Run goroutine touches it.
	unreadable int
	// afterBatch, when set, runs after each batch (tests).
	afterBatch func()
	// afterFill, when set, runs after each row (tests).
	afterFill func()
}

// NewPreviewBackfill builds a backfill with production batch size and pacing.
func NewPreviewBackfill(ps *store.PebbleStore, blobs *store.BlobStore, metadata *store.MetadataManager, logger *slog.Logger) *PreviewBackfill {
	return &PreviewBackfill{
		ps: ps, blobs: blobs, metadata: metadata, logger: logger,
		batch: previewBackfillBatch, pause: previewBackfillPause, interval: previewBackfillInterval,
	}
}

// SetPause sets the pause between batches. Measurement harnesses use it to
// run a pass without the production pacing; the server never calls it.
func (b *PreviewBackfill) SetPause(d time.Duration) { b.pause = d }

// Run does one pass immediately, then repeats every b.interval
// until ctx is cancelled. The repeat picks up rows whose blob arrived later
// through blob sync.
func (b *PreviewBackfill) Run(ctx context.Context) {
	for {
		b.RunPass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(b.interval):
		}
	}
}

// RunPass walks every user once and returns the number of rows filled. Within
// a pass the guid cursor means a row whose blob is unreadable is tried once.
func (b *PreviewBackfill) RunPass(ctx context.Context) int {
	if b.metadata == nil || b.metadata.System == nil {
		return 0
	}
	ids, err := b.metadata.System.ListUserIDs()
	if err != nil {
		b.logger.Warn("preview-backfill: listing users failed", "error", err)
		return 0
	}
	filled := 0
	stopped := false
	b.unreadable = 0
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
		b.logger.Info("preview-backfill: pass stopped before the end", "filled", filled)
	case filled > 0:
		b.logger.Info("preview-backfill: pass complete", "filled", filled)
	}
	if b.unreadable > 0 {
		b.logger.Warn("preview-backfill: messages with unreadable blobs left pending", "count", b.unreadable)
	}
	return filled
}

// backfillUser returns the rows filled and false if ctx was cancelled.
func (b *PreviewBackfill) backfillUser(ctx context.Context, userID string) (int, bool) {
	filled := 0
	cursor := ""
	for {
		if ctx.Err() != nil {
			return filled, false
		}
		next, n, state := b.runBatch(ctx, userID, cursor)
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

// runBatch handles one batch of the user's pending rows, holding the user's
// database only for the batch (see HeaderBackfill.runBatch).
func (b *PreviewBackfill) runBatch(ctx context.Context, userID, cursor string) (string, int, batchState) {
	idx, release, err := b.metadata.BorrowRead(userID)
	if err != nil {
		b.logger.Warn("preview-backfill: opening user index failed", "user", userID, "error", err)
		return cursor, 0, batchDone
	}
	defer release()
	if idx == nil {
		// No database: the account has no mail, so nothing is pending.
		return cursor, 0, batchDone
	}
	guids, err := idx.PendingPreviews(cursor, b.batch)
	if err != nil {
		b.logger.Warn("preview-backfill: listing pending failed", "user", userID, "error", err)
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
		if b.fill(idx, userID, guid) {
			filled++
		}
		if b.afterFill != nil {
			b.afterFill()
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

func (b *PreviewBackfill) fill(w previewWriter, userID, guid string) bool {
	data, err := b.ps.Get([]byte("/user/" + userID + "/mail/" + guid))
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			b.logger.Warn("preview-backfill: reading MailMeta failed", "user", userID, "guid", guid, "error", err)
			return false
		}
		// The message is gone; an empty preview stops the row being pending.
		return b.set(w, userID, guid, "", false)
	}
	var meta bongov1.MailMeta
	if err := proto.Unmarshal(data, &meta); err != nil {
		b.logger.Warn("preview-backfill: bad MailMeta", "user", userID, "guid", guid, "error", err)
		return false
	}
	_, preview, hasAtt, ok := mailContentAt(b.blobs, &meta, b.logger, slog.LevelDebug)
	if !ok {
		b.unreadable++
		return false
	}
	return b.set(w, userID, guid, preview, hasAtt)
}

// previewWriter is what the backfill needs from a user's database: a borrowed
// *store.UserIndex.
type previewWriter interface {
	SetMailPreview(guid, preview string, hasAttachments bool) error
}

func (b *PreviewBackfill) set(w previewWriter, userID, guid, preview string, hasAtt bool) bool {
	if err := w.SetMailPreview(guid, preview, hasAtt); err != nil {
		b.logger.Warn("preview-backfill: storing preview failed", "user", userID, "guid", guid, "error", err)
		return false
	}
	return true
}
