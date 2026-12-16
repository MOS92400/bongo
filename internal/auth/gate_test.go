package auth

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/store"
)

// saturate takes every password-check slot and returns a release func. The
// wait is short so a refused attempt returns quickly.
func saturate(t *testing.T) func() {
	t.Helper()
	SetAuthLimit(1, 10*time.Millisecond)
	g := bcryptGate.Load()
	if !g.acquire() {
		t.Fatal("could not take the only slot")
	}
	var once sync.Once
	release := func() { once.Do(g.release) }
	t.Cleanup(func() { release(); SetAuthLimit(0, 0) })
	return release
}

func TestBusyIsUniformAcrossBranches(t *testing.T) {
	e := newAppEnv(t)
	t.Cleanup(e.apps.Wait)
	e.user(t, "u1", "a@example.com", "pw")
	app := e.create(t, "u1", "phone")
	e.apps.Wait()
	saturate(t)

	// Shaped like an app password, but no record under any user.
	shaped := "abcdef-ghjkmn-pqrstu-vwxyza"
	cases := []struct{ name, user, pw string }{
		{"unknown user", "nobody@example.com", "pw"},
		{"unknown user, app-shaped", "nobody@example.com", shaped},
		{"known user, wrong password", "a@example.com", "nope"},
		{"known user, right password", "a@example.com", "pw"},
		{"known user, app password", "a@example.com", app},
		{"known user, app-shaped without record", "a@example.com", shaped},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, feature := range []string{store.FeatureIMAP, store.FeaturePOP3, store.FeatureSubmission, store.FeatureDAV} {
				if _, _, _, err := e.la.AuthenticateProtocol(feature, c.user, c.pw); !errors.Is(err, ErrBusy) {
					t.Fatalf("%s: AuthenticateProtocol err=%v, want ErrBusy", feature, err)
				}
			}
			if _, _, _, err := e.la.AuthenticateProtocolUncached(store.FeatureDAV, c.user, c.pw); !errors.Is(err, ErrBusy) {
				t.Fatalf("uncached err=%v, want ErrBusy", err)
			}
			if _, _, err := e.la.AuthenticateProfile(c.user, c.pw); !errors.Is(err, ErrBusy) {
				t.Fatalf("AuthenticateProfile err=%v, want ErrBusy", err)
			}
		})
	}
	if e.compare.Load() != 0 {
		t.Fatalf("%d comparisons ran with no slot", e.compare.Load())
	}
}

func TestBusyNeverCaches(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "pw")
	release := saturate(t)
	if _, _, _, err := e.la.AuthenticateProtocol(store.FeatureIMAP, "a@example.com", "pw"); !errors.Is(err, ErrBusy) {
		t.Fatalf("err=%v, want ErrBusy", err)
	}
	if n := e.la.verified.len(); n != 0 {
		t.Fatalf("a busy refusal left %d cache entries", n)
	}
	release()
	if _, err := e.imap("a@example.com", "pw"); err != nil {
		t.Fatalf("login after the slot freed: %v", err)
	}
}

func TestCacheHitTakesNoSlot(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "pw")
	if _, err := e.imap("a@example.com", "pw"); err != nil {
		t.Fatal(err)
	}
	saturate(t)
	if n, err := e.imap("a@example.com", "pw"); err != nil || n != 0 {
		t.Fatalf("cached credential on a busy node: n=%d err=%v", n, err)
	}
	// A wrong password for the same account is busy, not "bad credentials".
	if _, err := e.imap("a@example.com", "nope"); !errors.Is(err, ErrBusy) {
		t.Fatalf("err=%v, want ErrBusy", err)
	}
}

func TestGateWaitsForASlot(t *testing.T) {
	g := newGate(1, time.Second)
	if !g.acquire() {
		t.Fatal("first acquire failed")
	}
	done := make(chan bool)
	go func() { done <- g.acquire() }()
	time.Sleep(20 * time.Millisecond)
	g.release()
	if !<-done {
		t.Fatal("a waiter did not get the freed slot")
	}
}

func TestGateRefusesAfterTheWait(t *testing.T) {
	g := newGate(1, 20*time.Millisecond)
	g.acquire()
	start := time.Now()
	if g.acquire() {
		t.Fatal("acquired a taken slot")
	}
	if d := time.Since(start); d < 15*time.Millisecond || d > time.Second {
		t.Fatalf("waited %v", d)
	}
}

func TestCacheEvictionIsBounded(t *testing.T) {
	c := newVerifiedCache()
	c.max = 100
	for i := range 1000 {
		c.add(c.key("u", credAccount, "", string(rune('a'+i%26))+string(rune(i))), []byte("h"))
	}
	if n := c.len(); n != 100 {
		t.Fatalf("cache holds %d entries, want 100", n)
	}
	if c.order.Len() != len(c.entries) {
		t.Fatalf("order list (%d) and map (%d) diverged", c.order.Len(), len(c.entries))
	}
}
