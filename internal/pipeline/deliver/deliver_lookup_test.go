package deliver

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/bongo-project/bongo/internal/pipeline"
	"github.com/bongo-project/bongo/internal/store"
)

// flakyResolver fails with a read failure for the addresses in failing, and
// reports any address it does not know as a plain miss.
type flakyResolver struct {
	mapping map[string]string
	failing map[string]bool
}

func (f *flakyResolver) ResolveRecipient(email string) (string, error) {
	if f.failing[email] {
		return "", fmt.Errorf("resolve recipient: %s: %w", email, store.ErrRecipientLookupFailed)
	}
	if id, ok := f.mapping[email]; ok {
		return id, nil
	}
	return "", fmt.Errorf("resolve recipient: %s: not a local address", email)
}

// A storage read failure while resolving a recipient is a temporary failure
// that stops the stage before its side effects; the retry delivers the failed
// recipient once and the first one not again.
func TestDeliverRecipientLookupFailureIsTemporary(t *testing.T) {
	raw := minimalMessage("bob@example.com", "alice@example.com", "Retry", "Hi\r\n")
	resolver := &flakyResolver{
		mapping: map[string]string{"alice@example.com": "user-alice", "carol@example.com": "user-carol"},
		failing: map[string]bool{"carol@example.com": true},
	}
	applier := &healingApplier{healed: true}
	proc := NewDeliverProcessor(applier, resolver, newTestLogger())
	env := retryEnv()
	env.CopyMailboxes = nil

	_, err := proc.Process(t.Context(), env, strings.NewReader(raw))
	if !errors.Is(err, pipeline.ErrTemporary) || !errors.Is(err, store.ErrRecipientLookupFailed) {
		t.Fatalf("first run error = %v, want temporary lookup failure", err)
	}
	if len(env.DeliveredDestinations) != 1 || len(applier.applied) != 1 {
		t.Fatalf("progress %v, applied %d; want exactly the first recipient written", env.DeliveredDestinations, len(applier.applied))
	}
	if pipeline.HasFlag(env.Flags, pipeline.MsgFlagDelivered) {
		t.Fatal("envelope marked delivered after a lookup failure")
	}

	resolver.failing = nil
	if _, err := proc.Process(t.Context(), env, strings.NewReader(raw)); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(applier.applied) != 2 {
		t.Fatalf("applied %d over both runs, want 2 (each recipient once)", len(applier.applied))
	}
	seen := map[string]bool{}
	for _, cmd := range applier.applied {
		g := unmarshalMailMeta(t, cmd).Guid
		if seen[g] {
			t.Errorf("guid %s written twice", g)
		}
		seen[g] = true
	}
}

// A genuine unknown recipient is still skipped, and the rest delivered.
func TestDeliverUnknownRecipientStillSkipped(t *testing.T) {
	raw := minimalMessage("bob@example.com", "alice@example.com", "Hi", "Hi\r\n")
	resolver := &flakyResolver{mapping: map[string]string{"alice@example.com": "user-alice"}}
	applier := &healingApplier{healed: true}
	env := retryEnv()
	env.CopyMailboxes = nil
	if _, err := NewDeliverProcessor(applier, resolver, newTestLogger()).Process(t.Context(), env, strings.NewReader(raw)); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if len(applier.applied) != 1 {
		t.Fatalf("applied %d, want 1", len(applier.applied))
	}
}
