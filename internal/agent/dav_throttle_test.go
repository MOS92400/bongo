package agent

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/authlimit"
	"github.com/bongo-project/bongo/internal/store"
)

type davKeyGetter map[string][]byte

func (m davKeyGetter) Get(key []byte) ([]byte, error) {
	v, ok := m[string(key)]
	if !ok {
		return nil, store.ErrNotFound
	}
	return v, nil
}

func newDAVTestAuth(t *testing.T, accounts map[string]string) *auth.LocalAuth {
	t.Helper()
	mm, err := store.NewMetadataManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewMetadataManager: %v", err)
	}
	t.Cleanup(func() { mm.Close() })

	kv := davKeyGetter{}
	i := 0
	for email, pw := range accounts {
		i++
		id := fmt.Sprintf("uid%d", i)
		hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		data, err := proto.Marshal(&bongov1.UserProfile{Email: email, PasswordHash: hash})
		if err != nil {
			t.Fatal(err)
		}
		kv[fmt.Sprintf("/user/%s/profile", id)] = data
		if _, err := mm.System.DB().Exec(
			"INSERT INTO users (id, username, display_name, enabled, created_at) VALUES (?, ?, ?, 1, 0)",
			id, email, email,
		); err != nil {
			t.Fatal(err)
		}
	}
	return auth.NewLocalAuth(kv, mm)
}

func davAttempt(a davAuthenticator, lim *authlimit.Limiter, user, pass string) int {
	return davAttemptRec(a, lim, user, pass).Code
}

func davAttemptRec(a davAuthenticator, lim *authlimit.Limiter, user, pass string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/dav/", nil)
	r.RemoteAddr = "203.0.113.50:4321"
	r.SetBasicAuth(user, pass)
	w := httptest.NewRecorder()
	davBasicAuth(w, r, a, lim, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	return w
}

// A success as another account must not reset the per-IP counter.
func TestDAVBasicAuthOtherAccountSuccessDoesNotClearThrottle(t *testing.T) {
	a := newDAVTestAuth(t, map[string]string{"attacker@example.com": "mine", "victim@example.com": "secret"})
	lim := authlimit.New(davMaxAuthFailures, time.Minute)

	for range davMaxAuthFailures - 1 {
		if code := davAttempt(a, lim, "victim@example.com", "guess"); code != http.StatusUnauthorized {
			t.Fatalf("guess status = %d, want 401", code)
		}
	}
	if code := davAttempt(a, lim, "attacker@example.com", "mine"); code != http.StatusOK {
		t.Fatalf("attacker's own login status = %d, want 200", code)
	}
	if code := davAttempt(a, lim, "victim@example.com", "guess"); code != http.StatusTooManyRequests {
		t.Fatalf("fifth guess status = %d, want 429", code)
	}
	if code := davAttempt(a, lim, "victim@example.com", "secret"); code != http.StatusTooManyRequests {
		t.Fatalf("throttled IP status = %d, want 429", code)
	}
}

// Positive control: a user's own success forgives their own earlier typos.
func TestDAVBasicAuthOwnSuccessForgivesOwnFailures(t *testing.T) {
	a := newDAVTestAuth(t, map[string]string{"alice@example.com": "right"})
	lim := authlimit.New(davMaxAuthFailures, time.Minute)

	for range davMaxAuthFailures - 1 {
		davAttempt(a, lim, "Alice@example.com", "typo")
	}
	if code := davAttempt(a, lim, "alice@example.com", "right"); code != http.StatusOK {
		t.Fatalf("login status = %d, want 200", code)
	}
	for range davMaxAuthFailures - 1 {
		if code := davAttempt(a, lim, "alice@example.com", "typo"); code != http.StatusUnauthorized {
			t.Fatalf("typo status = %d, want 401 (own failures forgiven)", code)
		}
	}
}

// busyDAVAuth stands in for a saturated password-check gate while busy is set.
type busyDAVAuth struct {
	*auth.LocalAuth
	busy atomic.Bool
}

func (b *busyDAVAuth) AuthenticateDAV(user, pass string) (string, *bongov1.UserProfile, string, error) {
	if b.busy.Load() {
		return "", nil, "", auth.ErrBusy
	}
	return b.LocalAuth.AuthenticateDAV(user, pass)
}

// A busy node answers 503 with Retry-After and no challenge, counts no
// failure, and accepts the right password once the gate clears.
func TestDAVBasicAuthBusyIsNotAFailure(t *testing.T) {
	a := &busyDAVAuth{LocalAuth: newDAVTestAuth(t, map[string]string{"alice@example.com": "right"})}
	lim := authlimit.New(davMaxAuthFailures, time.Minute)
	a.busy.Store(true)

	for range 3 * davMaxAuthFailures {
		w := davAttemptRec(a, lim, "alice@example.com", "right")
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("busy status = %d, want 503", w.Code)
		}
		if got := w.Header().Get("Retry-After"); got != "5" {
			t.Fatalf("Retry-After = %q, want 5", got)
		}
		if got := w.Header().Get("WWW-Authenticate"); got != "" {
			t.Fatalf("WWW-Authenticate = %q, want none on a busy answer", got)
		}
	}
	if lim.Blocked("203.0.113.50") {
		t.Fatal("busy refusals counted as failed logins")
	}

	a.busy.Store(false)
	if code := davAttempt(a, lim, "alice@example.com", "right"); code != http.StatusOK {
		t.Fatalf("login after the gate cleared = %d, want 200", code)
	}
	if code := davAttempt(a, lim, "alice@example.com", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("bad password after busy = %d, want 401", code)
	}
}
