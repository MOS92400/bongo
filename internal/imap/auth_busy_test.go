package imap

import (
	"errors"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/authlimit"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

type busyAuth struct{}

func (busyAuth) AuthenticateProtocol(string, string, string) (string, *bongov1.UserProfile, string, error) {
	return "", nil, "", auth.ErrBusy
}

// A busy node answers NO [UNAVAILABLE] and does not count the attempt: a
// reconnect wave must not lock out the clients that were refused.
func TestLoginBusyIsUnavailableAndNotAFailure(t *testing.T) {
	lim := authlimit.New(imapMaxAuthFailures, time.Minute)
	const ip = "203.0.113.77"
	for range 3 * imapMaxAuthFailures {
		err := newThrottleSession(busyAuth{}, lim, ip).Login("a@example.com", "pw")
		var ie *imap.Error
		if !errors.As(err, &ie) || ie.Type != imap.StatusResponseTypeNo || ie.Code != imap.ResponseCodeUnavailable {
			t.Fatalf("err = %v, want NO [UNAVAILABLE]", err)
		}
	}
	if lim.Blocked(ip) {
		t.Fatal("busy refusals counted as failed logins")
	}
}
