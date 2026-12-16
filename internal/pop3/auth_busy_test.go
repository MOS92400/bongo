package pop3

import (
	"strings"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/authlimit"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

type busyAuth struct{}

func (busyAuth) AuthenticateProtocol(string, string, string) (string, *bongov1.UserProfile, string, error) {
	return "", nil, "", auth.ErrBusy
}

func (busyAuth) AccountState(string, string, string) (auth.AccountState, error) {
	return auth.AccountState{}, nil
}

// A busy node answers -ERR [SYS/TEMP] and does not count the attempt.
func TestPassBusyIsTemporaryAndNotAFailure(t *testing.T) {
	lim := authlimit.New(pop3MaxAuthFailures, time.Minute)
	for range 3 * pop3MaxAuthFailures {
		got := passAttempt(t, busyAuth{}, nil, lim, "a@example.com", "pw")
		if !strings.HasPrefix(got, "-ERR [SYS/TEMP]") {
			t.Fatalf("reply %q, want -ERR [SYS/TEMP]", got)
		}
	}
	if lim.Blocked("") {
		t.Fatal("busy refusals counted as failed logins")
	}
}
