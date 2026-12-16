package auth

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"

	"github.com/bongo-project/bongo/internal/ldapauth"
	"github.com/bongo-project/bongo/internal/store"
)

// dav runs one AuthenticateDAV and returns the user id, the app password id
// and how many bcrypt comparisons it cost.
func (e *appEnv) dav(email, password string) (string, string, int, error) {
	e.compare.Store(0)
	id, _, appID, err := e.la.AuthenticateDAV(email, password)
	return id, appID, int(e.compare.Load()), err
}

// mustDAV asserts a DAV login succeeds with exactly want comparisons.
func (e *appEnv) mustDAV(t *testing.T, email, password string, want int) string {
	t.Helper()
	_, appID, n, err := e.dav(email, password)
	if err != nil {
		t.Fatalf("DAV login %s: %v", email, err)
	}
	if n != want {
		t.Fatalf("DAV login %s: %d bcrypt comparisons, want %d", email, n, want)
	}
	return appID
}

// mustRefuseDAV asserts a DAV login fails with exactly want comparisons.
func (e *appEnv) mustRefuseDAV(t *testing.T, email, password string, want int) {
	t.Helper()
	_, _, n, err := e.dav(email, password)
	if !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("DAV login %s: err=%v, want ErrBadCredentials", email, err)
	}
	if n != want {
		t.Fatalf("refused DAV login %s: %d bcrypt comparisons, want %d", email, n, want)
	}
}

// fakeClock drives the cache's expiry.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (e *appEnv) clock() *fakeClock {
	c := &fakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	e.la.verified.now = c.now
	return c
}

func (e *appEnv) setPassword(t *testing.T, id, password string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	e.mutateProfile(t, id, func(p *bongov1.UserProfile) { p.PasswordHash = hash })
}

func TestDAVCacheSkipsRepeatComparison(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "pw")
	e.mustDAV(t, "a@example.com", "pw", 1)
	for range 3 {
		e.mustDAV(t, "a@example.com", "pw", 0)
	}
	if n := e.la.verified.len(); n != 1 {
		t.Fatalf("cache holds %d entries, want 1", n)
	}
}

func TestDAVCacheWrongPasswordAfterSuccess(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "pw")
	e.mustDAV(t, "a@example.com", "pw", 1)
	for _, wrong := range []string{"nope", "pw ", "Pw", ""} {
		e.mustRefuseDAV(t, "a@example.com", wrong, 1)
	}
	e.mustDAV(t, "a@example.com", "pw", 0)
}

func TestDAVCacheNeverCachesFailure(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "pw")
	for range 3 {
		e.mustRefuseDAV(t, "a@example.com", "nope", 1)
	}
	if n := e.la.verified.len(); n != 0 {
		t.Fatalf("a failure left %d cache entries", n)
	}
}

func TestDAVCachePasswordChangeInvalidates(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "old-pw")
	e.mustDAV(t, "a@example.com", "old-pw", 1)
	e.mustDAV(t, "a@example.com", "old-pw", 0)

	e.setPassword(t, "u1", "new-pw")
	e.mustRefuseDAV(t, "a@example.com", "old-pw", 1)
	e.mustDAV(t, "a@example.com", "new-pw", 1)
	e.mustDAV(t, "a@example.com", "new-pw", 0)

	// The same password set again is a new hash (new salt): still a miss.
	e.setPassword(t, "u1", "new-pw")
	e.mustDAV(t, "a@example.com", "new-pw", 1)
}

func TestDAVCacheAppPasswordRevoked(t *testing.T) {
	e := newAppEnv(t)
	t.Cleanup(e.apps.Wait) // the async touch must finish before Pebble closes
	e.user(t, "u1", "a@example.com", "pw")
	app := e.create(t, "u1", "phone")
	if id := e.mustDAV(t, "a@example.com", app, 1); id != app[:6] {
		t.Fatalf("app password id %q, want %q", id, app[:6])
	}
	if id := e.mustDAV(t, "a@example.com", app, 0); id != app[:6] {
		t.Fatalf("cached hit lost the app password id: %q", id)
	}
	e.apps.Wait()
	if err := e.apps.Revoke("u1", app[:6]); err != nil {
		t.Fatal(err)
	}
	// No record: the password is judged against the account hash, and fails.
	e.mustRefuseDAV(t, "a@example.com", app, 1)
	e.apps.Wait()
}

func TestDAVCacheAppPasswordRotated(t *testing.T) {
	e := newAppEnv(t)
	t.Cleanup(e.apps.Wait)
	e.user(t, "u1", "a@example.com", "pw")
	app := e.create(t, "u1", "phone")
	e.mustDAV(t, "a@example.com", app, 1)
	e.mustDAV(t, "a@example.com", app, 0)
	e.apps.Wait()

	// The record under the same lookup id gets a different hash.
	rec, found, err := e.recs.Get("u1", app[:6])
	if err != nil || !found {
		t.Fatalf("record: found=%v err=%v", found, err)
	}
	other := FormatAppPassword(app[:6] + "zzzzzzyyyyyyxxxxxx")
	_, secret, _ := ParseAppPassword(other)
	rec.PasswordHash, err = bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.recs.Put("u1", rec); err != nil {
		t.Fatal(err)
	}
	e.mustRefuseDAV(t, "a@example.com", app, 1)
	e.mustDAV(t, "a@example.com", other, 1)
	e.apps.Wait()
}

func TestDAVCacheRefusalsStillApply(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(t *testing.T, e *appEnv)
		// compares is the cost of the refused attempt: a hit is 0, a missing
		// login or profile is the dummy comparison.
		compares int
	}{
		{"account disabled", func(t *testing.T, e *appEnv) {
			e.mutateProfile(t, "u1", func(p *bongov1.UserProfile) { p.Disabled = true })
		}, 0},
		{"DAV switched off", func(t *testing.T, e *appEnv) {
			e.mutateProfile(t, "u1", func(p *bongov1.UserProfile) { p.DisabledFeatures = []string{store.FeatureDAV} })
		}, 0},
		{"app passwords required", func(t *testing.T, e *appEnv) {
			e.mutateProfile(t, "u1", func(p *bongov1.UserProfile) { p.TotpEnabled, p.RequireAppPasswords = true, true })
		}, 1}, // the epoch changed: the entry is dropped and the hash compared
		{"turned into a resource", func(t *testing.T, e *appEnv) {
			e.mutateProfile(t, "u1", func(p *bongov1.UserProfile) { p.Kind = "room" })
		}, 0},
		{"profile deleted", func(t *testing.T, e *appEnv) {
			delete(e.kv.data, "/user/u1/profile")
		}, 1},
		{"login disabled in the index", func(t *testing.T, e *appEnv) {
			if _, err := e.mm.System.DB().Exec(`UPDATE users SET enabled = 0 WHERE id = ?`, "u1"); err != nil {
				t.Fatal(err)
			}
		}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newAppEnv(t)
			e.user(t, "u1", "a@example.com", "pw")
			e.mustDAV(t, "a@example.com", "pw", 1)
			e.mustDAV(t, "a@example.com", "pw", 0)
			tt.mutate(t, e)
			e.mustRefuseDAV(t, "a@example.com", "pw", tt.compares)
		})
	}
}

func TestDAVCacheExpiresFromTheComparison(t *testing.T) {
	e := newAppEnv(t)
	clk := e.clock()
	e.user(t, "u1", "a@example.com", "pw")
	e.mustDAV(t, "a@example.com", "pw", 1)
	clk.advance(4 * time.Minute)
	e.mustDAV(t, "a@example.com", "pw", 0) // a hit does not extend the TTL
	clk.advance(time.Minute)
	e.mustDAV(t, "a@example.com", "pw", 1)
	clk.advance(verifiedCacheTTL - time.Second)
	e.mustDAV(t, "a@example.com", "pw", 0)
}

func TestDAVCacheBound(t *testing.T) {
	e := newAppEnv(t)
	clk := e.clock()
	e.la.verified.max = 3
	users := []string{"a", "b", "c", "d"}
	for i, u := range users {
		e.user(t, "u-"+u, u+"@example.com", "pw-"+u)
		e.mustDAV(t, u+"@example.com", "pw-"+u, 1)
		clk.advance(time.Second)
		if n := e.la.verified.len(); n > 3 || n != min(i+1, 3) {
			t.Fatalf("after %d logins the cache holds %d entries", i+1, n)
		}
	}
	// The oldest went; the newer ones are still cached.
	e.mustDAV(t, "b@example.com", "pw-b", 0)
	e.mustDAV(t, "d@example.com", "pw-d", 0)
	e.mustDAV(t, "a@example.com", "pw-a", 1)
}

func TestVerifiedCacheDropsExpiredFromTheFront(t *testing.T) {
	c := newVerifiedCache()
	clk := &fakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	c.now, c.max = clk.now, 3
	b := []byte("stored")
	keys := make([][sha256.Size]byte, 4)
	for i := range keys {
		keys[i] = c.key(fmt.Sprintf("u%d", i), credAccount, "", "pw")
	}
	c.add(keys[0], b)
	clk.advance(verifiedCacheTTL) // keys[0] expires
	c.add(keys[1], b)
	c.add(keys[2], b)
	c.add(keys[3], b) // room only because keys[0] expired: nothing live goes
	for _, k := range keys[1:] {
		if !c.hit(k, b) {
			t.Fatal("a live entry was evicted while an expired one was there")
		}
	}
	if c.hit(keys[0], b) {
		t.Fatal("expired entry served")
	}
	if n := c.len(); n != 3 {
		t.Fatalf("%d entries, want 3", n)
	}
}

func TestProtocolLoginsShareTheCache(t *testing.T) {
	features := []string{store.FeatureIMAP, store.FeaturePOP3, store.FeatureSubmission, store.FeatureDAV}
	for _, f := range features {
		t.Run(f, func(t *testing.T) {
			e := newAppEnv(t)
			t.Cleanup(e.apps.Wait)
			e.user(t, "u1", "a@example.com", "pw")
			app := e.create(t, "u1", "phone")
			for _, pw := range []string{"pw", app} {
				for i, want := range []int32{1, 0, 0} {
					e.compare.Store(0)
					if _, _, _, err := e.la.AuthenticateProtocol(f, "a@example.com", pw); err != nil {
						t.Fatal(err)
					}
					if n := e.compare.Load(); n != want {
						t.Fatalf("%s login %d: %d comparisons, want %d", f, i, n, want)
					}
				}
				// A DAV login on the same credential rides on the entry too.
				e.mustDAV(t, "a@example.com", pw, 0)
			}
			e.apps.Wait()
		})
	}
}

func TestUncachedEntryPointAlwaysCompares(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "pw")
	e.mustDAV(t, "a@example.com", "pw", 1)
	e.mustDAV(t, "a@example.com", "pw", 0)
	for range 2 {
		e.compare.Store(0)
		if _, _, _, err := e.la.AuthenticateProtocolUncached(store.FeatureDAV, "a@example.com", "pw"); err != nil {
			t.Fatal(err)
		}
		if n := e.compare.Load(); n != 1 {
			t.Fatalf("uncached login: %d comparisons, want 1", n)
		}
	}
	before := e.la.verified.len()
	e.user(t, "u2", "b@example.com", "pw2")
	if _, _, _, err := e.la.AuthenticateProtocolUncached(store.FeatureDAV, "b@example.com", "pw2"); err != nil {
		t.Fatal(err)
	}
	if n := e.la.verified.len(); n != before {
		t.Fatalf("uncached login filled the cache: %d entries, want %d", n, before)
	}
}

func (e *appEnv) imap(email, password string) (int, error) {
	e.compare.Store(0)
	_, _, _, err := e.la.AuthenticateProtocol(store.FeatureIMAP, email, password)
	return int(e.compare.Load()), err
}

func TestLoginCacheEndsOnPasswordChange(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "old")
	if n, err := e.imap("a@example.com", "old"); err != nil || n != 1 {
		t.Fatalf("first: n=%d err=%v", n, err)
	}
	if n, err := e.imap("a@example.com", "old"); err != nil || n != 0 {
		t.Fatalf("second: n=%d err=%v", n, err)
	}
	e.setPassword(t, "u1", "new")
	if n, err := e.imap("a@example.com", "old"); !errors.Is(err, ErrBadCredentials) || n != 1 {
		t.Fatalf("old password after change: n=%d err=%v", n, err)
	}
	if n, err := e.imap("a@example.com", "new"); err != nil || n != 1 {
		t.Fatalf("new password: n=%d err=%v", n, err)
	}
}

func TestLoginCacheEndsOnAppPasswordRevoke(t *testing.T) {
	e := newAppEnv(t)
	t.Cleanup(e.apps.Wait)
	e.user(t, "u1", "a@example.com", "pw")
	app := e.create(t, "u1", "phone")
	if n, err := e.imap("a@example.com", app); err != nil || n != 1 {
		t.Fatalf("first: n=%d err=%v", n, err)
	}
	if n, err := e.imap("a@example.com", app); err != nil || n != 0 {
		t.Fatalf("second: n=%d err=%v", n, err)
	}
	e.apps.Wait()
	if err := e.apps.Revoke("u1", app[:6]); err != nil {
		t.Fatal(err)
	}
	n, err := e.imap("a@example.com", app)
	if !errors.Is(err, ErrBadCredentials) || n != 1 {
		t.Fatalf("revoked app password: n=%d err=%v, want a fresh comparison and a refusal", n, err)
	}
	e.apps.Wait()
}

func TestLoginCacheEndsOnDisabledAccount(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "pw")
	if _, err := e.imap("a@example.com", "pw"); err != nil {
		t.Fatal(err)
	}
	if n, err := e.imap("a@example.com", "pw"); err != nil || n != 0 {
		t.Fatalf("second: n=%d err=%v", n, err)
	}
	e.mutateProfile(t, "u1", func(p *bongov1.UserProfile) { p.Disabled = true })
	if _, err := e.imap("a@example.com", "pw"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("disabled account served from the cache: %v", err)
	}
	e.mutateProfile(t, "u1", func(p *bongov1.UserProfile) { p.Disabled = false })
	if _, err := e.imap("a@example.com", "pw"); err != nil {
		t.Fatalf("re-enabled account: %v", err)
	}
}

func TestLoginCacheEndsOnSessionEpoch(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "pw")
	if _, err := e.imap("a@example.com", "pw"); err != nil {
		t.Fatal(err)
	}
	if n, err := e.imap("a@example.com", "pw"); err != nil || n != 0 {
		t.Fatalf("second: n=%d err=%v", n, err)
	}
	// Enforcing app passwords changes the protocol epoch: the account
	// password is refused, and its entry is dropped on that attempt.
	e.mutateProfile(t, "u1", func(p *bongov1.UserProfile) { p.RequireAppPasswords, p.TotpEnabled = true, true })
	n, err := e.imap("a@example.com", "pw")
	if !errors.Is(err, ErrBadCredentials) || n != 1 {
		t.Fatalf("enforced: n=%d err=%v, want a fresh comparison and a refusal", n, err)
	}
	// Back to the old epoch: the entry made under the enforced epoch must not
	// vouch for it, and the original is gone.
	e.mutateProfile(t, "u1", func(p *bongov1.UserProfile) { p.RequireAppPasswords, p.TotpEnabled = false, false })
	if n, err := e.imap("a@example.com", "pw"); err != nil || n != 1 {
		t.Fatalf("after enforcement off: n=%d err=%v, want a fresh comparison", n, err)
	}
}

func TestDAVCacheWebLoginNotCached(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "pw")
	e.mustDAV(t, "a@example.com", "pw", 1)
	for range 2 {
		authN, profileN, aerr, perr := e.webAttempt("a@example.com", "pw")
		if aerr != nil || perr != nil || authN != 1 || profileN != 1 {
			t.Fatalf("web: authN=%d profileN=%d err=%v/%v", authN, profileN, aerr, perr)
		}
	}
}

func TestDAVCacheUsersDoNotShareEntries(t *testing.T) {
	e := newAppEnv(t)
	e.user(t, "u1", "a@example.com", "same")
	e.user(t, "u2", "b@example.com", "same")
	e.mustDAV(t, "a@example.com", "same", 1)
	e.mustDAV(t, "b@example.com", "same", 1)
	if n := e.la.verified.len(); n != 2 {
		t.Fatalf("cache holds %d entries, want one per user", n)
	}
	e.mustDAV(t, "a@example.com", "same", 0)
	e.mustDAV(t, "b@example.com", "same", 0)
}

func TestVerifiedCacheKeySeparatesFields(t *testing.T) {
	c := newVerifiedCache()
	tests := []struct{ user, kind, cred, secret string }{
		{"u1", credAccount, "", "pw"},
		{"u2", credAccount, "", "pw"},
		{"u1", credAppPassword, "", "pw"},
		{"u1", credAppPassword, "abcdef", "pw"},
		{"u1", credAppPassword, "abcdefp", "w"},
		{"u1p", credAccount, "", "w"},
		{"u1", credAccount, "", "pw2"},
	}
	seen := map[[sha256.Size]byte]int{}
	for i, tt := range tests {
		k := c.key(tt.user, tt.kind, tt.cred, tt.secret)
		if j, dup := seen[k]; dup {
			t.Fatalf("tuples %d and %d share a key", j, i)
		}
		seen[k] = i
	}
	// The HMAC key is per process: another cache keys the same tuple apart.
	if newVerifiedCache().key("u1", credAccount, "", "pw") == c.key("u1", credAccount, "", "pw") {
		t.Fatal("two caches share an HMAC key")
	}
}

func TestDAVCacheHoldsNoPlaintext(t *testing.T) {
	e := newAppEnv(t)
	t.Cleanup(e.apps.Wait)
	e.user(t, "u1", "a@example.com", "correct horse battery")
	app := e.create(t, "u1", "phone")
	_, secret, _ := ParseAppPassword(app)
	e.mustDAV(t, "a@example.com", "correct horse battery", 1)
	e.mustDAV(t, "a@example.com", app, 1)
	e.apps.Wait()

	c := e.la.verified
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) != 2 {
		t.Fatalf("%d entries", len(c.entries))
	}
	dump := fmt.Sprintf("%v %+v", c.entries, c.order.Front().Value)
	for _, s := range []string{"correct horse battery", app, secret} {
		plain := sha256.Sum256([]byte(s))
		for k, v := range c.entries {
			for _, b := range [][]byte{k[:], v.Value.(*verifiedEntry).bindingDigest[:]} {
				if bytes.Contains(b, []byte(s)) || bytes.Equal(b, plain[:]) {
					t.Fatalf("entry reveals %q", s)
				}
			}
		}
		if bytes.Contains([]byte(dump), []byte(s)) || bytes.Contains([]byte(dump), fmt.Appendf(nil, "%x", s)) {
			t.Fatalf("entries print %q", s)
		}
	}
}

func TestDAVCacheDirectoryAccountsNotCached(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	e.ldapUser(t, "u-alice", "alice@example.com")
	before := len(e.srv.Ops())
	for range 2 {
		e.mustDAV(t, "alice@example.com", "alice-pw", 1)
		after := len(e.srv.Ops())
		if after == before {
			t.Fatal("a directory login was answered without asking the directory")
		}
		before = after
	}
	if n := e.la.verified.len(); n != 0 {
		t.Fatalf("directory password cached: %d entries", n)
	}
}

func TestDAVCacheConcurrent(t *testing.T) {
	e := newAppEnv(t)
	e.la.verified.max = 4
	for i := range 8 {
		e.user(t, fmt.Sprintf("u%d", i), fmt.Sprintf("u%d@example.com", i), "pw")
	}
	var wg sync.WaitGroup
	for i := range 8 {
		for range 4 {
			wg.Go(func() {
				if _, _, _, err := e.la.AuthenticateDAV(fmt.Sprintf("u%d@example.com", i), "pw"); err != nil {
					t.Error(err)
				}
				if _, _, _, err := e.la.AuthenticateDAV(fmt.Sprintf("u%d@example.com", i), "bad"); err == nil {
					t.Error("wrong password accepted")
				}
			})
		}
	}
	wg.Wait()
	if n := e.la.verified.len(); n > 4 {
		t.Fatalf("cache over its bound: %d", n)
	}
}

func TestDAVCacheSkipsSecretsLongerThanBcryptReads(t *testing.T) {
	e := newAppEnv(t)
	pw := strings.Repeat("p", bcryptMaxPassword)
	e.user(t, "u1", "a@example.com", pw)
	e.mustDAV(t, "a@example.com", pw, 1)
	e.mustDAV(t, "a@example.com", pw, 0)
	// bcrypt ignores everything after byte 72, so each of these verifies; none
	// may take a cache slot.
	for _, suffix := range []string{"a", "b", "c", "dd", strings.Repeat("x", 100)} {
		for range 2 {
			e.mustDAV(t, "a@example.com", pw+suffix, 1)
		}
	}
	if n := e.la.verified.len(); n != 1 {
		t.Fatalf("cache holds %d entries, want 1 (the 72-byte password)", n)
	}
}

func TestDAVCacheInsertSweepsExpired(t *testing.T) {
	e := newAppEnv(t)
	clk := e.clock()
	e.user(t, "u1", "a@example.com", "pw-a")
	e.user(t, "u2", "b@example.com", "pw-b")
	e.mustDAV(t, "a@example.com", "pw-a", 1)
	keyA := e.la.verified.key("u1", credAccount, "", "pw-a")
	clk.advance(verifiedCacheTTL)
	e.mustDAV(t, "b@example.com", "pw-b", 1)

	c := e.la.verified
	c.mu.Lock()
	_, stillThere := c.entries[keyA]
	n := len(c.entries)
	c.mu.Unlock()
	if stillThere || n != 1 {
		t.Fatalf("expired entry kept after an insert: present=%v entries=%d", stillThere, n)
	}
}

func TestDAVCacheAppPasswordIDInKey(t *testing.T) {
	e := newAppEnv(t)
	t.Cleanup(e.apps.Wait)
	e.user(t, "u1", "a@example.com", "pw")
	first := e.create(t, "u1", "phone")
	e.apps.Wait()
	id1, secret, _ := ParseAppPassword(first)

	// A second record with another lookup id, the same secret and the same
	// hash bytes: only the id tells the two credentials apart in the key.
	rec, found, err := e.recs.Get("u1", id1)
	if err != nil || !found {
		t.Fatalf("record: found=%v err=%v", found, err)
	}
	id2 := "aaaaaa"
	if id1 == id2 {
		id2 = "bbbbbb"
	}
	dup := &bongov1.AppPassword{Id: id2, Label: "tablet", PasswordHash: rec.PasswordHash, CreatedAt: rec.CreatedAt}
	if err := e.recs.Put("u1", dup); err != nil {
		t.Fatal(err)
	}
	second := FormatAppPassword(id2 + secret)

	if got := e.mustDAV(t, "a@example.com", first, 1); got != id1 {
		t.Fatalf("first: id %q", got)
	}
	if got := e.mustDAV(t, "a@example.com", second, 1); got != id2 {
		t.Fatalf("second: id %q", got)
	}
	if n := e.la.verified.len(); n != 2 {
		t.Fatalf("cache holds %d entries, want one per app password", n)
	}

	if err := e.apps.Revoke("u1", id1); err != nil {
		t.Fatal(err)
	}
	e.mustRefuseDAV(t, "a@example.com", first, 1)
	if got := e.mustDAV(t, "a@example.com", second, 0); got != id2 {
		t.Fatalf("second after revoke: id %q", got)
	}
	e.apps.Wait()
}

func TestDAVCacheAppPasswordOfDroppedDirectoryUser(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	t.Cleanup(e.apps.Wait)
	e.ldapUser(t, "u-alice", "alice@example.com")
	pw := e.create(t, "u-alice", "phone")
	e.mustDAV(t, "alice@example.com", pw, 1)
	e.mustDAV(t, "alice@example.com", pw, 0)

	// The cached comparison does not skip the directory liveness check.
	ents := dirEntries()
	ents[1].Attrs["disabled"] = []string{"true"}
	e.srv.SetEntries(ents)
	clock := time.Now().Add(ldapauth.CacheTTL + time.Minute)
	e.dir.SetClock(func() time.Time { return clock })
	e.mustRefuseDAV(t, "alice@example.com", pw, 0)
	e.apps.Wait()
}
