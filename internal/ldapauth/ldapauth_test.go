package ldapauth

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/config"
	"github.com/bongo-project/bongo/internal/ldapauth/ldaptest"
)

const (
	svcDN   = "cn=svc,dc=example,dc=com"
	svcPass = "svc-secret-pw"
	baseDN  = "ou=people,dc=example,dc=com"
	aliceDN = "uid=alice,ou=people,dc=example,dc=com"
	adminDN = "cn=admins,ou=groups,dc=example,dc=com"
)

func people() []ldaptest.Entry {
	return []ldaptest.Entry{
		{DN: svcDN, Password: svcPass},
		{DN: aliceDN, Password: "alice-pw", Attrs: map[string][]string{
			"mail": {"alice@example.com"}, "displayName": {"Alice A"}, "objectClass": {"person"},
		}},
		{DN: "uid=bob,ou=people,dc=example,dc=com", Password: "bob-pw", Attrs: map[string][]string{
			"mail": {"bob@example.com"}, "objectClass": {"person"}, "disabled": {"true"},
		}},
		{DN: "uid=dup1,ou=people,dc=example,dc=com", Password: "x1", Attrs: map[string][]string{
			"mail": {"dup@example.com"}, "objectClass": {"person"},
		}},
		{DN: "uid=dup2,ou=people,dc=example,dc=com", Password: "x2", Attrs: map[string][]string{
			"mail": {"dup@example.com"}, "objectClass": {"person"},
		}},
		{DN: adminDN, Attrs: map[string][]string{"member": {aliceDN}, "objectClass": {"group"}}},
	}
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newDir(t *testing.T, srv *ldaptest.Server, mod func(*config.LDAPConfig)) (*Directory, *logBuf) {
	t.Helper()
	cfg := config.LDAPConfig{
		URL: srv.URL, CAFile: srv.CAFile, BindDN: svcDN, BindPassword: svcPass,
		UserBase: baseDN, UserFilter: "(&(objectClass=person)(!(disabled=true)))",
	}
	if mod != nil {
		mod(&cfg)
	}
	lb := &logBuf{}
	d, err := New(cfg, slog.New(slog.NewTextHandler(lb, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	return d, lb
}

func countPrefix(ops []string, prefix string) int {
	n := 0
	for _, o := range ops {
		if strings.HasPrefix(o, prefix) {
			n++
		}
	}
	return n
}

func TestVerify(t *testing.T) {
	tests := []struct {
		name, login, pw string
		wantErr         error
	}{
		{"ok", "alice@example.com", "alice-pw", nil},
		{"ok mixed case login", "Alice@Example.com", "alice-pw", nil},
		{"wrong password", "alice@example.com", "nope", ErrBadCredentials},
		{"unknown", "carol@example.com", "x", ErrBadCredentials},
		{"disabled by filter", "bob@example.com", "bob-pw", ErrBadCredentials},
		{"ambiguous", "dup@example.com", "x1", ErrBadCredentials},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := ldaptest.New(t, people())
			d, _ := newDir(t, srv, nil)
			e, err := d.Verify(tt.login, tt.pw)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err == nil && (e.DN != aliceDN || e.DisplayName != "Alice A") {
				t.Fatalf("entry = %+v", e)
			}
		})
	}
}

// A server that ignores the filter returns its only user entry for any login.
// Verify must check that entry's mail attribute itself, so another entry's
// password never opens the login's account.
func TestVerifyRequiresMailEqualToLogin(t *testing.T) {
	const bobDN = "uid=bob,ou=people,dc=example,dc=com"
	tests := []struct {
		name, mail string
	}{
		{"exact mail", "bob@a.test"},
		{"mail with spaces and other case", " BOB@a.test "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := ldaptest.New(t, []ldaptest.Entry{
				{DN: svcDN, Password: svcPass},
				{DN: bobDN, Password: "bob-pw", Attrs: map[string][]string{
					"mail": {tt.mail}, "objectClass": {"person"},
				}},
			}, ldaptest.WithIgnoreFilter())
			d, _ := newDir(t, srv, nil)

			e, err := d.Verify("alice@a.test", "bob-pw")
			if !errors.Is(err, ErrBadCredentials) {
				t.Fatalf("login onto another entry: err = %v, want ErrBadCredentials (entry %+v)", err, e)
			}
			if e != (Entry{}) {
				t.Fatalf("login onto another entry returned an entry: %+v", e)
			}
			if n := countPrefix(srv.Ops(), "bind:"+bobDN); n != 0 {
				t.Fatalf("bound as the other entry %d times: %v", n, srv.Ops())
			}

			// The same server answers the entry's own login, so the refusal
			// above is not vacuous.
			e, err = d.Verify("bob@a.test", "bob-pw")
			if err != nil || e.DN != bobDN {
				t.Fatalf("own login: entry %+v, err %v", e, err)
			}
		})
	}
}

func TestVerifyRefusesBeforeAnyNetwork(t *testing.T) {
	tests := []struct{ name, login, pw string }{
		{"filter injection", "*)(uid=*", "pw"},
		{"filter injection with address", "a)(uid=*@example.com", "pw"},
		{"nul", "a\x00@example.com", "pw"},
		{"control", "a\n@example.com", "pw"},
		{"too long", strings.Repeat("a", 330) + "@example.com", "pw"},
		{"no domain", "alice", "pw"},
		{"empty password", "alice@example.com", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := ldaptest.New(t, people())
			d, _ := newDir(t, srv, nil)
			if _, err := d.Verify(tt.login, tt.pw); !errors.Is(err, ErrBadCredentials) {
				t.Fatalf("err = %v", err)
			}
			if ops := srv.Ops(); len(ops) != 0 {
				t.Fatalf("server saw %v", ops)
			}
		})
	}
}

func TestVerifyEscapesLogin(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, _ := newDir(t, srv, nil)
	_, err := d.Verify("a*@example.com", "pw")
	if !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("err = %v", err)
	}
	var found bool
	for _, o := range srv.Ops() {
		if strings.HasPrefix(o, "search:") {
			found = true
			if !strings.Contains(o, `(mail=a\2a@example.com)`) {
				t.Fatalf("search not escaped: %s", o)
			}
		}
	}
	if !found {
		t.Fatal("no search sent")
	}
}

func TestVerifySequenceIdenticalForBadCredentials(t *testing.T) {
	shape := func(login, pw string) []string {
		srv := ldaptest.New(t, people())
		d, _ := newDir(t, srv, nil)
		if _, err := d.Verify(login, pw); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("%s: err = %v", login, err)
		}
		var kinds []string
		for _, o := range srv.Ops() {
			if k := strings.SplitN(o, ":", 2)[0]; k != "unbind" { // the close races the log
				kinds = append(kinds, k)
			}
		}
		return kinds
	}
	want := shape("alice@example.com", "wrong")
	for _, login := range []string{"carol@example.com", "bob@example.com"} {
		got := shape(login, "wrong")
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: ops %v differ from wrong-password ops %v", login, got, want)
		}
	}
	if strings.Join(want, ",") != "bind,search,bind" {
		t.Fatalf("unexpected sequence %v", want)
	}
}

func TestUnknownUserBindsTimingDNNeverServiceDN(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, _ := newDir(t, srv, nil)
	_, _ = d.Verify("carol@example.com", "guess")
	ops := srv.Ops()
	if got := countPrefix(ops, "bind:"+svcDN); got != 1 {
		t.Fatalf("service DN bound %d times: %v", got, ops)
	}
	for _, o := range ops {
		if o == "bind:"+svcDN+":pw" {
			continue
		}
		if strings.HasPrefix(o, "bind:") && !strings.Contains(o, "bongo-timing-equaliser") {
			t.Fatalf("unexpected bind %s", o)
		}
	}
}

func TestEmptyPasswordSendsNoBind(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, _ := newDir(t, srv, nil)
	if _, err := d.Verify("alice@example.com", ""); !errors.Is(err, ErrBadCredentials) {
		t.Fatal(err)
	}
	if n := len(srv.Ops()); n != 0 {
		t.Fatalf("ops = %v", srv.Ops())
	}
}

func TestStartTLS(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		srv := ldaptest.New(t, people(), ldaptest.WithStartTLS())
		d, _ := newDir(t, srv, nil)
		if _, err := d.Verify("alice@example.com", "alice-pw"); err != nil {
			t.Fatal(err)
		}
		if ops := srv.Ops(); len(ops) == 0 || ops[0] != "starttls" {
			t.Fatalf("ops = %v", ops)
		}
	})
	t.Run("refused sends no bind", func(t *testing.T) {
		srv := ldaptest.New(t, people(), ldaptest.WithStartTLS())
		srv.RefuseStartTLS()
		d, lb := newDir(t, srv, nil)
		if _, err := d.Verify("alice@example.com", "alice-pw"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("err = %v", err)
		}
		for _, o := range srv.Ops() {
			if strings.HasPrefix(o, "bind:") || strings.HasPrefix(o, "search:") {
				t.Fatalf("sent %s without TLS", o)
			}
		}
		if !strings.Contains(lb.String(), "step=tls") {
			t.Fatalf("log: %s", lb.String())
		}
	})
}

func TestUntrustedCertificateIsUnavailable(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, _ := newDir(t, srv, func(c *config.LDAPConfig) { c.CAFile = "" })
	if _, err := d.Verify("alice@example.com", "alice-pw"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if len(srv.Ops()) != 0 {
		t.Fatalf("ops = %v", srv.Ops())
	}
}

func TestServerDown(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, lb := newDir(t, srv, nil)
	srv.Close()
	if _, err := d.Verify("alice@example.com", "alice-pw"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(lb.String(), "ldap: directory unavailable") || !strings.Contains(lb.String(), "host=127.0.0.1") {
		t.Fatalf("log: %s", lb.String())
	}
}

func TestAdminGroup(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, _ := newDir(t, srv, func(c *config.LDAPConfig) { c.AdminGroup = adminDN })
	e, err := d.Verify("alice@example.com", "alice-pw")
	if err != nil || !e.Admin {
		t.Fatalf("alice: %+v %v", e, err)
	}
	var group string
	for _, o := range srv.Ops() {
		if strings.HasPrefix(o, "search:"+adminDN+":base:") {
			group = o
		}
	}
	if !strings.HasSuffix(group, "(member="+`uid=alice,ou=people,dc=example,dc=com`+")") {
		t.Fatalf("group search = %q", group)
	}
	// Without the group, not an admin.
	srv.SetEntries(append(people()[:5:5], ldaptest.Entry{DN: adminDN, Attrs: map[string][]string{"member": {"uid=other"}}}))
	d2, _ := newDir(t, srv, func(c *config.LDAPConfig) { c.AdminGroup = adminDN })
	e, err = d2.Verify("alice@example.com", "alice-pw")
	if err != nil || e.Admin {
		t.Fatalf("not a member: %+v %v", e, err)
	}
}

func TestLookupCache(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, _ := newDir(t, srv, nil)
	clock := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	d.SetClock(func() time.Time { return clock })

	e, found, err := d.Lookup("alice@example.com")
	if err != nil || !found || e.DN != aliceDN {
		t.Fatalf("first: %+v %v %v", e, found, err)
	}
	srv.ResetOps()

	// Live from the cache before five minutes, even when the directory
	// changed or went away.
	srv.SetEntries(people()[:1])
	clock = clock.Add(CacheTTL - time.Second)
	if _, found, err := d.Lookup("alice@example.com"); err != nil || !found {
		t.Fatalf("cached: %v %v", found, err)
	}
	if len(srv.Ops()) != 0 {
		t.Fatalf("cache hit went to the server: %v", srv.Ops())
	}

	// After the TTL the disable is seen.
	clock = clock.Add(2 * time.Second)
	if _, found, err := d.Lookup("alice@example.com"); err != nil || found {
		t.Fatalf("after ttl: found=%v err=%v", found, err)
	}

	// An expired entry with the server down is an error, not a stale yes.
	clock = clock.Add(CacheTTL + time.Second)
	srv.Close()
	if _, _, err := d.Lookup("alice@example.com"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("down: %v", err)
	}
}

func TestLookupDoesNotCacheUnknownOrFailed(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, _ := newDir(t, srv, nil)
	if _, err := d.Verify("carol@example.com", "x"); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := d.Verify("alice@example.com", "wrong"); err == nil {
		t.Fatal("expected failure")
	}
	d.mu.Lock()
	n := len(d.cache)
	d.mu.Unlock()
	if n != 0 {
		t.Fatalf("cache holds %d entries after failed attempts", n)
	}
}

func TestLookupSingleFlight(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, _ := newDir(t, srv, nil)
	var wg sync.WaitGroup
	var ok atomic.Int32
	// Hold the in-flight slot open by taking d.mu is not possible, so start
	// many callers at once and require far fewer service binds than callers.
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, found, err := d.Lookup("alice@example.com"); err == nil && found {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 12 {
		t.Fatalf("ok = %d", ok.Load())
	}
	if n := countPrefix(srv.Ops(), "bind:"+svcDN); n > 6 {
		t.Fatalf("%d service binds for 12 callers", n)
	}
	// And a cache hit costs none.
	srv.ResetOps()
	_, _, _ = d.Lookup("alice@example.com")
	if len(srv.Ops()) != 0 {
		t.Fatalf("ops = %v", srv.Ops())
	}
}

func TestLogsHoldNoSecrets(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, lb := newDir(t, srv, nil)
	_, _ = d.Verify("dup@example.com", "user-secret-pw")
	_, _ = d.Verify("alice@example.com", "user-secret-pw")
	srv.Close()
	_, _ = d.Verify("alice@example.com", "user-secret-pw")
	_, _, _ = d.Lookup("carol@example.com")
	out := lb.String()
	if out == "" {
		t.Fatal("expected log output")
	}
	for _, bad := range []string{svcPass, "user-secret-pw", svcDN, aliceDN, "objectClass", "uid=", "alice@example.com"} {
		if strings.Contains(out, bad) {
			t.Fatalf("log contains %q:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "127.0.0.1") {
		t.Fatalf("log lacks host:\n%s", out)
	}
}

func TestNormaliseLogin(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"Alice@Example.COM", "alice@example.com", true},
		{" a+b@x.org ", "a+b@x.org", true},
		{"a*@x.org", "a*@x.org", true},
		{"a@b@c", "", false},
		{"@x.org", "", false},
		{"a@", "", false},
		{"a b@x.org", "", false},
		{"a(b)@x.org", "", false},
		{`a\b@x.org`, "", false},
	}
	for _, tt := range tests {
		got, err := NormaliseLogin(tt.in)
		if (err == nil) != tt.ok || got != tt.want {
			t.Errorf("NormaliseLogin(%q) = %q, %v", tt.in, got, err)
		}
	}
}

func TestStalledStartTLSHandshakeTimesOut(t *testing.T) {
	const timeout = 300 * time.Millisecond
	srv := ldaptest.New(t, people(), ldaptest.WithStallAfterStartTLS())
	d, lb := newDir(t, srv, func(c *config.LDAPConfig) { c.RequestTimeout = timeout.String() })
	start := time.Now()
	_, err := d.Verify("alice@example.com", "alice-pw")
	elapsed := time.Since(start)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	// Generous slack for a loaded machine; without the deadline the call
	// never returns at all.
	if elapsed > timeout+5*time.Second {
		t.Fatalf("Verify took %v with a %v request timeout", elapsed, timeout)
	}
	if !strings.Contains(lb.String(), "step=tls") {
		t.Fatalf("log: %s", lb.String())
	}
	for _, o := range srv.Ops() {
		if strings.HasPrefix(o, "bind:") || strings.HasPrefix(o, "search:") {
			t.Fatalf("sent %s without TLS", o)
		}
	}
	// The semaphore slot was released: every slot can be taken again.
	for range maxConcurrent {
		release, err := d.acquire()
		if err != nil {
			t.Fatalf("slot still held: %v", err)
		}
		defer release()
	}
}

func TestMissingUserBaseIsNotFoundAndLogged(t *testing.T) {
	srv := ldaptest.New(t, people())
	d, lb := newDir(t, srv, func(c *config.LDAPConfig) { c.UserBase = "ou=nobody,dc=example,dc=com" })
	if _, err := d.Verify("alice@example.com", "alice-pw"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("Verify err = %v, want ErrBadCredentials", err)
	}
	if _, found, err := d.Lookup("alice@example.com"); err != nil || found {
		t.Fatalf("Lookup found=%v err=%v, want not found", found, err)
	}
	log := lb.String()
	if !strings.Contains(log, "ldap: user base not found") || !strings.Contains(log, "step=search") || !strings.Contains(log, "host=127.0.0.1") {
		t.Fatalf("log: %s", log)
	}
	if strings.Contains(log, "ou=nobody") {
		t.Fatalf("log names the base DN: %s", log)
	}
}
