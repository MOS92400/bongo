package agent

import (
	"context"
	"os"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// TestExpungeToBlobDeletionChain drives the whole reclamation chain with a
// short grace: a message with no mailbox entry (what EXPUNGE leaves) loses its
// MailMeta after two sightings, then its blob is a candidate on two passes
// and is deleted, and the blob store's byte counter falls. The same chain, at
// 15 minutes and an hour, is what the soak build shortens.
func TestExpungeToBlobDeletionChain(t *testing.T) {
	a := blobGCLeaderTestAgent(t)
	ids, err := a.Metadata.System.ListUserIDs()
	if err != nil || len(ids) == 0 {
		t.Fatalf("no dev user to own the message: %v %v", ids, err)
	}
	user := ids[0]

	body := []byte("a message whose mailbox entry has been expunged")
	hash, err := a.Blobs.Put(body)
	if err != nil {
		t.Fatal(err)
	}
	_, before, _ := a.Blobs.Stats()
	if before < int64(len(body)) {
		t.Fatalf("blob bytes = %d before the chain, want at least %d", before, len(body))
	}
	meta := &bongov1.MailMeta{
		RawMessage: &bongov1.BlobRef{Hash: hash},
		ReceivedAt: time.Now().Add(-time.Hour).Unix(),
	}
	raw, err := proto.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("/user/" + user + "/mail/orphan-guid")
	if err := a.Store.Set(key, raw); err != nil {
		t.Fatal(err)
	}
	// Let the blob file age past the short grace.
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(blobFilePath(a.dataDir, hash), old, old); err != nil {
		t.Fatal(err)
	}

	const minAge = time.Minute
	prevMail := a.sweepOrphanedMail(map[string]bool{}, minAge)
	if _, err := a.Store.Get(key); err != nil {
		t.Fatalf("MailMeta gone after one sighting: %v", err)
	}
	a.sweepOrphanedMail(prevMail, minAge)
	if _, err := a.Store.Get(key); err == nil {
		t.Fatal("MailMeta survived two sightings: the keys the chain should delete still exist")
	}

	prevBlobs := a.sweepOrphanedBlobs(context.Background(), map[string]bool{}, minAge, false)
	if !prevBlobs[hash] || !a.Blobs.Exists(hash) {
		t.Fatalf("after the first blob pass the blob must be a candidate and still exist: %v", prevBlobs)
	}
	a.sweepOrphanedBlobs(context.Background(), prevBlobs, minAge, false)
	if a.Blobs.Exists(hash) {
		t.Fatal("blob survived two candidate passes")
	}
	if _, after, _ := a.Blobs.Stats(); after >= before {
		t.Errorf("blob bytes %d after the chain, %d before: counter did not fall", after, before)
	}
}
