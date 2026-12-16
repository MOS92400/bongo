package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/i18n"
)

// busyAuth reports a node with no free password-check slot.
type busyAuth struct{}

func (busyAuth) Authenticate(string, string) (string, error) { return "", auth.ErrBusy }

// A busy refusal is not a failed login: it must not count against the limiter,
// and it must show the translated busy text, not the wrong-password text.
func TestLoginBusyRecordsNoFailure(t *testing.T) {
	const max = 2
	_, rl, ah := newThrottleHandler(t, max)
	ah.auth = busyAuth{}
	mux := http.NewServeMux()
	mux.Handle("POST /login", rl.LoginRateLimit()(http.HandlerFunc(ah.Login)))

	for range 3 * max {
		rr := postForm(mux, "/login", loginForm("victim@example.com", "right"))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status %d, want 503", rr.Code)
		}
		body := rr.Body.String()
		if strings.Contains(body, "Invalid email or password") {
			t.Fatal("busy shown as a wrong password")
		}
		if !strings.Contains(body, i18n.T("en", "auth.serverBusy")) {
			t.Fatal("busy message missing")
		}
	}
	if rl.IsLimited("203.0.113.50") {
		t.Fatal("busy refusals counted as failures")
	}
}
