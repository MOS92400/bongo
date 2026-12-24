package deliver

import (
	"context"
	"strings"
	"testing"
	"time"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// The envelope sender is unverified, so it must not be stored as the From of a
// message that states none.
func TestDeliverStoresOnlyTheHeaderFrom(t *testing.T) {
	tests := []struct{ name, header, want string }{
		{"header from", "From: Bob <bob@example.org>\r\n", "Bob <bob@example.org>"},
		{"encoded name", "From: =?utf-8?q?J=C3=B6rg?= <j@example.org>\r\n", "Jörg <j@example.org>"},
		{"no from", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ap := &mockApplier{}
			proc := NewDeliverProcessor(ap, &mockResolver{mapping: map[string]string{"alice@example.com": "user-alice"}}, newTestLogger())
			env := &bongov1.QueueEnvelope{
				Id: "e", Sender: "ceo@bank.example", Recipients: []string{"alice@example.com"},
				ReceivedAt: time.Now().Unix(), BlobHash: "h",
			}
			raw := tt.header + "To: alice@example.com\r\nSubject: s\r\n\r\nbody\r\n"
			if _, err := proc.Process(context.Background(), env, strings.NewReader(raw)); err != nil {
				t.Fatal(err)
			}
			if len(ap.commands) != 1 {
				t.Fatalf("%d commands, want 1", len(ap.commands))
			}
			if got := unmarshalMailMeta(t, ap.commands[0]).From; got != tt.want {
				t.Errorf("From = %q, want %q", got, tt.want)
			}
		})
	}
}
