package smtp

import (
	"fmt"
	"testing"

	"github.com/bongo-project/bongo/internal/store"
)

type failingResolver struct{ fakeResolver }

func (r *failingResolver) ResolveRecipient(email string) (string, error) {
	return "", fmt.Errorf("resolve recipient: %s: %w", email, store.ErrRecipientLookupFailed)
}

// A recipient whose lookup hit a storage read error is deferred with 451 4.3.0,
// whether or not the session is authenticated, on a hosted or other domain:
// never a permanent 550 and never relayed out.
func TestRcptLookupFailureIsTemporary(t *testing.T) {
	for _, authed := range []bool{false, true} {
		for _, to := range []string{"known@hosted.example", "friend@external.example"} {
			t.Run(fmt.Sprintf("authed=%v/%s", authed, to), func(t *testing.T) {
				b, _, relay := testBackend("known@hosted.example", "alice@example.com")
				b.resolver = &failingResolver{fakeResolver: *b.resolver.(*fakeResolver)}
				b.SetHostedDomain(func(d string) bool { return d == "hosted.example" })
				s := &Session{backend: b, logger: b.logger, submission: authed, authed: authed}
				if authed {
					s.userID = "uid-alice@example.com"
					if err := s.Mail("alice@example.com", nil); err != nil {
						t.Fatalf("MAIL: %v", err)
					}
				}
				err := s.Rcpt(to, nil)
				if smtpCode(err) != 451 || smtpEnhanced(err) != "4.3.0" {
					t.Fatalf("Rcpt = %v, want 451 4.3.0", err)
				}
				if len(s.localRcpts) != 0 || len(s.externalRcpts) != 0 || len(relay.enqueued) != 0 {
					t.Fatalf("recipient queued after deferral: local=%v ext=%v", s.localRcpts, s.externalRcpts)
				}
			})
		}
	}
}
