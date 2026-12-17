package agent

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/pipeline"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// TestBlobGCKeepsBlobOfDeferredEnvelope pins that an envelope waiting for a
// retry (back in incoming/ with a future due time) still counts as a reference
// to its blob, so the sweep cannot delete the body of mail the pipeline will
// try again.
func TestBlobGCKeepsBlobOfDeferredEnvelope(t *testing.T) {
	spool, err := pipeline.NewSpoolStore(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	env := &bongov1.QueueEnvelope{
		Id: "deferred-1", BlobHash: "deferredblobhash", Attempts: 1,
		NextAttemptAt: time.Now().Add(time.Hour).Unix(),
	}
	if err := spool.Defer(env, time.Unix(env.NextAttemptAt, 0)); err != nil {
		t.Fatal(err)
	}

	ref := map[string]bool{}
	if err := collectSpoolBlobs(context.Background(), spool, ref); err != nil {
		t.Fatalf("collectSpoolBlobs: %v", err)
	}
	if !ref["deferredblobhash"] {
		t.Fatal("blob of a deferred envelope is not referenced; the GC would delete it")
	}
}
