package deliver

import (
	"context"
	"strings"
	"testing"
	"time"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// TestDeliverReceivedAtIsServerTime checks that the stored receive time (the
// IMAP INTERNALDATE and the web sort key) is the acceptance time on the
// envelope, whatever the sender wrote in the Date header.
func TestDeliverReceivedAtIsServerTime(t *testing.T) {
	accepted := time.Now().Add(-90 * time.Second).Unix()
	tests := []struct {
		name       string
		date       string
		receivedAt int64
		fetched    bool
		check      func(t *testing.T, got int64)
	}{
		{"date far in the past", "Mon, 01 Jan 1990 12:00:00 +0000", accepted, false, func(t *testing.T, got int64) {
			if got != accepted {
				t.Errorf("received_at = %d, want the acceptance time %d", got, accepted)
			}
		}},
		{"date far in the future", "Fri, 01 Jan 2100 12:00:00 +0000", accepted, false, func(t *testing.T, got int64) {
			if got != accepted {
				t.Errorf("received_at = %d, want the acceptance time %d", got, accepted)
			}
		}},
		{"no acceptance time falls back to now", "Mon, 01 Jan 1990 12:00:00 +0000", 0, false, func(t *testing.T, got int64) {
			if d := time.Since(time.Unix(got, 0)); d < -5*time.Second || d > 5*time.Second {
				t.Errorf("received_at = %d, want about now", got)
			}
		}},
		// Mail fetched from a remote account keeps an older Date, like an
		// import, but never a Date later than the fetch.
		{"fetched mail keeps an older date", "Mon, 01 Jan 1990 12:00:00 +0000", accepted, true, func(t *testing.T, got int64) {
			if want := time.Date(1990, 1, 1, 12, 0, 0, 0, time.UTC).Unix(); got != want {
				t.Errorf("received_at = %d, want the Date header %d", got, want)
			}
		}},
		{"fetched mail ignores a future date", "Fri, 01 Jan 2100 12:00:00 +0000", accepted, true, func(t *testing.T, got int64) {
			if got != accepted {
				t.Errorf("received_at = %d, want the fetch time %d", got, accepted)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			applier := &mockApplier{}
			resolver := &mockResolver{mapping: map[string]string{"alice@example.com": "user-alice"}}
			proc := NewDeliverProcessor(applier, resolver, newTestLogger())
			raw := strings.Replace(minimalMessage("bob@example.com", "alice@example.com", "Hi", "Body\r\n"),
				"Mon, 01 Jan 2024 12:00:00 +0000", tc.date, 1)
			env := &bongov1.QueueEnvelope{
				Id: "env-rcv", Sender: "bob@example.com", Recipients: []string{"alice@example.com"},
				ReceivedAt: tc.receivedAt, BlobHash: "abc123",
			}
			if tc.fetched {
				env.FetchAccount = "acct-1"
			}
			if _, err := proc.Process(context.Background(), env, strings.NewReader(raw)); err != nil {
				t.Fatalf("Process: %v", err)
			}
			if len(applier.commands) != 1 {
				t.Fatalf("commands = %d, want 1", len(applier.commands))
			}
			tc.check(t, unmarshalMailMeta(t, applier.commands[0]).ReceivedAt)
		})
	}
}
