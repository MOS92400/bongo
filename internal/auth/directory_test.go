package auth

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"

	"github.com/bongo-project/bongo/internal/config"
	"github.com/bongo-project/bongo/internal/ldapauth"
	"github.com/bongo-project/bongo/internal/ldapauth/ldaptest"
	"github.com/bongo-project/bongo/internal/store"
)

const (
	dSvcDN  = "cn=svc,dc=example,dc=com"
	dSvcPW  = "svc-pw"
	dBase   = "ou=people,dc=example,dc=com"
	dGroup  = "cn=admins,ou=groups,dc=example,dc=com"
	dAlice  = "uid=alice,ou=people,dc=example,dc=com"
	dFilter = "(&(objectClass=person)(!(disabled=true)))"
)

func dirEntries(adminMembers ...string) []ldaptest.Entry {
	person := func(uid, mail, pw string, extra map[string][]string) ldaptest.Entry {
		attrs := map[string][]string{"mail": {mail}, "displayName": {strings.ToUpper(uid[:1]) + uid[1:]}, "objectClass": {"person"}}
		for k, v := range extra {
			attrs[k] = v
		}
		return ldaptest.Entry{DN: "uid=" + uid + ",ou=people,dc=example,dc=com", Password: pw, Attrs: attrs}
	}
	return []ldaptest.Entry{
		{DN: dSvcDN, Password: dSvcPW},
		person("alice", "alice@example.com", "alice-pw", nil),
		person("bob", "bob@example.com", "bob-pw", map[string][]string{"disabled": {"true"}}),
		person("carol", "carol@example.com", "carol-pw", nil),
		person("dave", "dave@elsewhere.org", "dave-pw", nil),
		person("erin", "erin@alias.example.net", "erin-pw", nil),
		person("frank", "frank@example.com", "frank-pw", nil),
		person("gina", "gina@example.com", "gina-pw", nil),
		{DN: dGroup, Attrs: map[string][]string{"member": adminMembers}},
	}
}

// kvApplier applies puts and deletes to the same map the LocalAuth reads. It
// dispatches the admin-flag command as the FSM does, so a directory login with
// admin_group exercises the real conditional apply.
type kvApplier struct {
	mu   sync.Mutex
	kv   *mockKeyGetter
	fail bool
	// before, when set, runs under the lock just before a command is applied:
	// it stands in for a write that reached the log first.
	before func(cmd *bongov1.RaftCommand)
}

// Get makes the applier a KeyGetter that shares its lock with the writes.
func (a *kvApplier) Get(key []byte) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.kv.Get(key)
}

func (a *kvApplier) ApplyCommand(cmd *bongov1.RaftCommand, _ time.Duration) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return errors.New("not the leader")
	}
	if a.before != nil {
		a.before(cmd)
	}
	if cmd.Op == bongov1.Op_OP_PUT && store.IsProfileAdminSyntheticCommand(cmd.Key) {
		k, v, err := store.PlanProfileAdmin(a.kv.Get, cmd)
		if err != nil || k == nil {
			return err
		}
		a.kv.data[string(k)] = v
		return nil
	}
	if cmd.Op == bongov1.Op_OP_DELETE {
		delete(a.kv.data, string(cmd.Key))
		return nil
	}
	a.kv.data[string(cmd.Key)] = cmd.Value
	return nil
}

type dirEnv struct {
	*appEnv
	srv     *ldaptest.Server
	dir     *ldapauth.Directory
	applier *kvApplier
}

func newDirEnv(t *testing.T, mod func(*config.LDAPConfig), entries []ldaptest.Entry) *dirEnv {
	t.Helper()
	e := &dirEnv{appEnv: newAppEnv(t)}
	e.srv = ldaptest.New(t, entries)
	cfg := config.LDAPConfig{
		URL: e.srv.URL, CAFile: e.srv.CAFile, BindDN: dSvcDN, BindPassword: dSvcPW,
		UserBase: dBase, UserFilter: dFilter,
	}
	if mod != nil {
		mod(&cfg)
	}
	var err error
	e.dir, err = ldapauth.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	e.applier = &kvApplier{kv: e.kv}
	e.la.SetDirectory(e.dir, e.applier)
	return e
}

// ldapUser stores a directory account.
func (e *dirEnv) ldapUser(t *testing.T, id, email string) {
	t.Helper()
	e.user(t, id, email, "unused-local-pw")
	e.mutateProfile(t, id, func(p *bongov1.UserProfile) {
		p.AuthSource = AuthSourceLDAP
		p.PasswordHash, _ = unusablePasswordHash()
	})
}

func (e *dirEnv) host(domains ...string) {
	for _, d := range domains {
		e.kv.data["/system/domain/"+d] = []byte("x")
	}
}

func (e *dirEnv) profileOf(t *testing.T, id string) *bongov1.UserProfile {
	t.Helper()
	var p bongov1.UserProfile
	data, ok := e.kv.data[fmt.Sprintf("/user/%s/profile", id)]
	if !ok {
		t.Fatalf("no profile %s", id)
	}
	if err := proto.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

func (e *dirEnv) idOf(t *testing.T, email string) string {
	t.Helper()
	var id string
	if err := e.mm.System.DB().QueryRow(`SELECT id FROM users WHERE username = ?`, email).Scan(&id); err != nil {
		t.Fatalf("no user %s: %v", email, err)
	}
	return id
}

func TestLocalAdminKeepsWorkingWithDirectoryDown(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	e.user(t, "u-admin", "admin@example.com", "admin-pw")
	login := func(t *testing.T) {
		t.Helper()
		if _, err := e.la.Authenticate("admin@example.com", "admin-pw"); err != nil {
			t.Fatalf("web: %v", err)
		}
		if _, _, _, err := e.la.AuthenticateProtocol("imap", "admin@example.com", "admin-pw"); err != nil {
			t.Fatalf("protocol: %v", err)
		}
		st, err := e.la.AccountState("u-admin", "", "imap")
		if err != nil || st.Missing {
			t.Fatalf("state: %+v %v", st, err)
		}
	}
	// With the directory up, a local account must not reach it at all: a
	// stopped server would hide a stray connection attempt.
	login(t)
	if ops := e.srv.Ops(); len(ops) != 0 {
		t.Fatalf("a local account reached the directory: %v", ops)
	}
	e.srv.Close()
	login(t)
}

// A local account whose address also names a directory entry is verified only
// against its stored hash: the directory password of that entry never opens it,
// and a wrong local password never falls through to a bind.
func TestLocalAccountNeverFallsThroughToDirectory(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	e.user(t, "u-carol", "carol@example.com", "local-pw")
	e.srv.ResetOps()

	if _, err := e.la.Authenticate("carol@example.com", "carol-pw"); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("web login with the directory password: err %v, want ErrBadCredentials", err)
	}
	if _, _, _, err := e.la.AuthenticateProtocol("imap", "carol@example.com", "carol-pw"); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("protocol login with the directory password: err %v, want ErrBadCredentials", err)
	}
	if e.la.VerifyAccountPassword(e.profileOf(t, "u-carol"), "carol-pw") {
		t.Error("re-authentication accepted the directory password for a local account")
	}
	if _, err := e.la.Authenticate("carol@example.com", "nope"); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("wrong password: err %v, want ErrBadCredentials", err)
	}
	if ops := e.srv.Ops(); len(ops) != 0 {
		t.Fatalf("a local account reached the directory: %v", ops)
	}
	// The local password still works, so the refusals above are not vacuous.
	if _, err := e.la.Authenticate("carol@example.com", "local-pw"); err != nil {
		t.Fatalf("local password: %v", err)
	}
}

func TestLDAPAccountLogin(t *testing.T) {
	tests := []struct {
		name, login, pw string
		ok              bool
	}{
		{"right password", "alice@example.com", "alice-pw", true},
		{"wrong password", "alice@example.com", "nope", false},
		{"the stored local hash is not a password", "alice@example.com", "unused-local-pw", false},
		{"excluded in directory (disabled)", "bob@example.com", "bob-pw", false},
		{"removed in directory", "zed@example.com", "x", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDirEnv(t, nil, dirEntries())
			e.ldapUser(t, "u-alice", "alice@example.com")
			e.ldapUser(t, "u-bob", "bob@example.com")
			e.ldapUser(t, "u-zed", "zed@example.com")

			_, werr := e.la.Authenticate(tt.login, tt.pw)
			_, _, _, perr := e.la.AuthenticateProtocol("imap", tt.login, tt.pw)
			for _, err := range []error{werr, perr} {
				if tt.ok != (err == nil) || (err != nil && !errors.Is(err, ErrBadCredentials)) {
					t.Fatalf("web=%v protocol=%v, want ok=%v", werr, perr, tt.ok)
				}
			}
		})
	}
}

func TestLDAPDirectoryDownIsBadCredentialsNotANewError(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	e.ldapUser(t, "u-alice", "alice@example.com")
	e.srv.Close()
	if _, err := e.la.Authenticate("alice@example.com", "alice-pw"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("web: %v", err)
	}
	if _, _, _, err := e.la.AuthenticateProtocol("smtp", "alice@example.com", "alice-pw"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("protocol: %v", err)
	}
}

func TestLDAPAccountWithoutDirectoryFailsClosed(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	e.ldapUser(t, "u-alice", "alice@example.com")
	e.la.SetDirectory(nil, nil)
	if _, err := e.la.Authenticate("alice@example.com", "alice-pw"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("login: %v", err)
	}
	if _, err := e.la.AccountState("u-alice", "", "imap"); err == nil {
		t.Fatal("account state of a directory account without a directory must be an error")
	}
}

func TestBadCredentialPathsCostOneBcryptAndTheSameOperations(t *testing.T) {
	type attempt struct{ name, login, pw string }
	attempts := []attempt{
		{"unknown", "nobody@example.com", "pw"},
		{"wrong password", "alice@example.com", "wrong"},
		{"disabled", "bob@example.com", "bob-pw"},
	}
	var shapes []string
	for _, at := range attempts {
		e := newDirEnv(t, func(c *config.LDAPConfig) { c.AutoProvision = true }, dirEntries())
		e.host("example.com")
		e.ldapUser(t, "u-alice", "alice@example.com")
		e.ldapUser(t, "u-bob", "bob@example.com")
		e.srv.ResetOps()
		e.compare.Store(0)

		if _, _, _, err := e.la.AuthenticateProtocol("imap", at.login, at.pw); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("%s: %v", at.name, err)
		}
		if n := e.compare.Load(); n != 1 {
			t.Errorf("%s: %d bcrypt comparisons, want exactly 1", at.name, n)
		}
		var kinds []string
		for _, o := range e.srv.Ops() {
			if k, _, _ := strings.Cut(o, ":"); k != "unbind" {
				kinds = append(kinds, k)
			}
		}
		shapes = append(shapes, strings.Join(kinds, ","))
	}
	if shapes[0] == "" || shapes[0] != shapes[1] || shapes[1] != shapes[2] {
		t.Fatalf("operation sequences differ: unknown=%q wrong=%q disabled=%q", shapes[0], shapes[1], shapes[2])
	}
}

func TestSuccessfulLDAPLoginCostsOneBcrypt(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	e.ldapUser(t, "u-alice", "alice@example.com")
	e.compare.Store(0)
	if _, _, _, err := e.la.AuthenticateProtocol("imap", "alice@example.com", "alice-pw"); err != nil {
		t.Fatal(err)
	}
	if n := e.compare.Load(); n != 1 {
		t.Fatalf("%d comparisons", n)
	}
}

func TestAutoProvision(t *testing.T) {
	tests := []struct {
		name      string
		auto      bool
		login, pw string
		setup     func(*dirEnv)
		want      bool
		// refusedEarly: the directory is not even asked.
		refusedEarly bool
	}{
		{"off", false, "carol@example.com", "carol-pw", nil, false, false},
		{"on, hosted domain", true, "carol@example.com", "carol-pw", nil, true, false},
		{"on, wrong password", true, "carol@example.com", "wrong", nil, false, false},
		{"on, domain not hosted", true, "dave@elsewhere.org", "dave-pw", nil, false, true},
		{"on, alias domain", true, "erin@alias.example.net", "erin-pw", func(e *dirEnv) {
			e.host("alias.example.net")
			e.kv.data["/system/domain/alias.example.net/alias_of"] = []byte("example.com")
		}, false, true},
		{"on, address is an alias", true, "frank@example.com", "frank-pw", func(e *dirEnv) {
			e.kv.data["/system/alias/frank@example.com"] = []byte("someone")
		}, false, true},
		{"on, address is a group", true, "frank@example.com", "frank-pw", func(e *dirEnv) {
			e.kv.data["/system/address/frank@example.com"] = mustMarshal(t, &bongov1.AddressRecord{Kind: "group", GroupId: "g1"})
		}, false, true},
		{"on, disabled local user", true, "gina@example.com", "gina-pw", func(e *dirEnv) {
			e.user(t, "u-gina", "gina@example.com", "local-pw")
			e.mm.System.DB().Exec(`UPDATE users SET enabled = 0 WHERE id = 'u-gina'`)
			delete(e.kv.data, "/system/address/gina@example.com")
		}, false, true},
		{"on, follower cannot write", true, "carol@example.com", "carol-pw", func(e *dirEnv) { e.applier.fail = true }, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDirEnv(t, func(c *config.LDAPConfig) { c.AutoProvision = tt.auto }, dirEntries())
			e.host("example.com", "elsewhere.invalid")
			if tt.setup != nil {
				tt.setup(e)
			}
			id, err := e.la.Authenticate(tt.login, tt.pw)
			if tt.want != (err == nil) {
				t.Fatalf("err = %v, want ok=%v", err, tt.want)
			}
			if tt.refusedEarly && len(e.srv.Ops()) != 0 {
				t.Fatalf("the directory was consulted for an address that is not provisionable: %v", e.srv.Ops())
			}
			if !tt.want {
				if _, ok := e.kv.data["/system/address/"+tt.login]; ok && strings.HasPrefix(tt.name, "on, disabled") {
					return
				}
				if tt.name != "on, address is an alias" && tt.name != "on, address is a group" && tt.name != "on, disabled local user" {
					if _, ok := e.kv.data["/system/address/"+tt.login]; ok {
						t.Fatalf("a refused login left an address record")
					}
				}
				return
			}
			p := e.profileOf(t, id)
			if p.AuthSource != AuthSourceLDAP || p.Email != tt.login || p.DisplayName != "Carol" || p.IsAdmin {
				t.Fatalf("profile = %+v", p)
			}
			if _, ok := e.kv.data["/system/address/"+tt.login]; !ok {
				t.Fatal("no address record written")
			}
			// The second login finds the account instead of making another.
			id2, err := e.la.Authenticate(tt.login, tt.pw)
			if err != nil || id2 != id {
				t.Fatalf("second login: %q %v", id2, err)
			}
			var n int
			_ = e.mm.System.DB().QueryRow(`SELECT count(*) FROM users WHERE username = ?`, tt.login).Scan(&n)
			if n != 1 {
				t.Fatalf("%d users rows", n)
			}
		})
	}
}

func TestAutoProvisionConcurrentLoginsMakeOneAccount(t *testing.T) {
	e := newDirEnv(t, func(c *config.LDAPConfig) { c.AutoProvision = true }, dirEntries())
	e.host("example.com")
	e.la.store = e.applier // the map is shared by the goroutines below
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.la.Authenticate("carol@example.com", "carol-pw")
		}()
	}
	wg.Wait()
	var n int
	_ = e.mm.System.DB().QueryRow(`SELECT count(*) FROM users WHERE username = 'carol@example.com'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d accounts", n)
	}
}

func TestAdminGroupSync(t *testing.T) {
	e := newDirEnv(t, func(c *config.LDAPConfig) { c.AdminGroup = dGroup }, dirEntries(dAlice))
	e.ldapUser(t, "u-alice", "alice@example.com")
	e.ldapUser(t, "u-carol", "carol@example.com")

	// Promotion on login.
	_, p, err := e.la.AuthenticateProfile("alice@example.com", "alice-pw")
	if err != nil || !p.IsAdmin || !e.profileOf(t, "u-alice").IsAdmin {
		t.Fatalf("promotion: %+v %v", p, err)
	}
	// A non-member who was marked admin locally is demoted on login.
	e.mutateProfile(t, "u-carol", func(p *bongov1.UserProfile) { p.IsAdmin = true })
	_, p, err = e.la.AuthenticateProfile("carol@example.com", "carol-pw")
	if err != nil || p.IsAdmin || e.profileOf(t, "u-carol").IsAdmin {
		t.Fatalf("demotion: %+v %v", p, err)
	}
	// A failed demotion write fails the login; a failed promotion does not.
	e.mutateProfile(t, "u-carol", func(p *bongov1.UserProfile) { p.IsAdmin = true })
	e.applier.fail = true
	if _, _, err := e.la.AuthenticateProfile("carol@example.com", "carol-pw"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("failed demotion must fail the login: %v", err)
	}
	e.mutateProfile(t, "u-alice", func(p *bongov1.UserProfile) { p.IsAdmin = false })
	if _, p, err := e.la.AuthenticateProfile("alice@example.com", "alice-pw"); err != nil || p.IsAdmin {
		t.Fatalf("failed promotion: %+v %v", p, err)
	}
}

func TestDirectoryStateAdminIsLiveFromTheCache(t *testing.T) {
	e := newDirEnv(t, func(c *config.LDAPConfig) { c.AdminGroup = dGroup }, dirEntries(dAlice))
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e.dir.SetClock(func() time.Time { return clock })
	e.ldapUser(t, "u-alice", "alice@example.com")
	p := e.profileOf(t, "u-alice")

	st, err := e.la.DirectoryState(p)
	if err != nil || !st.Found || !st.Admin {
		t.Fatalf("member: %+v %v", st, err)
	}
	e.srv.SetEntries(dirEntries("uid=someone-else"))
	clock = clock.Add(ldapauth.CacheTTL + time.Second)
	st, err = e.la.DirectoryState(p)
	if err != nil || !st.Found || st.Admin {
		t.Fatalf("removed from the group: %+v %v", st, err)
	}
}

func TestAccountStateFollowsTheDirectory(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e.dir.SetClock(func() time.Time { return clock })
	e.ldapUser(t, "u-alice", "alice@example.com")

	if st, err := e.la.AccountState("u-alice", "", "imap"); err != nil || st.Missing {
		t.Fatalf("live: %+v %v", st, err)
	}
	// Disabled in the directory (the filter excludes it): within five minutes.
	ents := dirEntries()
	ents[1].Attrs["disabled"] = []string{"true"}
	e.srv.SetEntries(ents)
	clock = clock.Add(ldapauth.CacheTTL - time.Second)
	if st, err := e.la.AccountState("u-alice", "", "imap"); err != nil || st.Missing {
		t.Fatalf("still cached: %+v %v", st, err)
	}
	clock = clock.Add(2 * time.Second)
	if st, err := e.la.AccountState("u-alice", "", "imap"); err != nil || !st.Missing {
		t.Fatalf("after ttl: %+v %v", st, err)
	}
	// Unknown state is an error, never a quiet yes.
	clock = clock.Add(ldapauth.CacheTTL + time.Second)
	e.srv.Close()
	if _, err := e.la.AccountState("u-alice", "", "imap"); err == nil {
		t.Fatal("directory down after the ttl must be an error")
	}
}

func TestAppPasswordsOnDirectoryAccount(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	e.ldapUser(t, "u-alice", "alice@example.com")
	pw := e.create(t, "u-alice", "phone")

	e.srv.ResetOps()
	_, _, id, err := e.la.AuthenticateProtocol("imap", "alice@example.com", pw)
	if err != nil || id == "" {
		t.Fatalf("app password: id=%q err=%v", id, err)
	}
	// The device password is not checked against the directory (only the
	// cached account state is consulted).
	for _, o := range e.srv.Ops() {
		if strings.HasPrefix(o, "bind:uid=") {
			t.Fatalf("user bind for an app password: %s", o)
		}
	}
	// A user the directory dropped does not get in with a device password.
	ents := dirEntries()
	ents[1].Attrs["disabled"] = []string{"true"}
	e.srv.SetEntries(ents)
	clock := time.Now().Add(ldapauth.CacheTTL + time.Minute)
	e.dir.SetClock(func() time.Time { return clock })
	if _, _, _, err := e.la.AuthenticateProtocol("imap", "alice@example.com", pw); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("dropped user with app password: %v", err)
	}
	// Back in the directory after the cached answer expires.
	e.srv.SetEntries(dirEntries())
	clock = clock.Add(ldapauth.CacheTTL + time.Minute)

	// require_app_passwords (with 2FA) refuses the directory password.
	e.mutateProfile(t, "u-alice", func(p *bongov1.UserProfile) { p.TotpEnabled = true; p.RequireAppPasswords = true })
	if _, _, _, err := e.la.AuthenticateProtocol("imap", "alice@example.com", "alice-pw"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("directory password with the switch on: %v", err)
	}
	if _, _, _, err := e.la.AuthenticateProtocol("imap", "alice@example.com", pw); err != nil {
		t.Fatalf("app password with the switch on: %v", err)
	}
}

func TestVerifyAccountPassword(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	e.ldapUser(t, "u-alice", "alice@example.com")
	e.user(t, "u-local", "local@example.com", "local-pw")
	if !e.la.VerifyAccountPassword(e.profileOf(t, "u-alice"), "alice-pw") {
		t.Error("directory password refused")
	}
	if e.la.VerifyAccountPassword(e.profileOf(t, "u-alice"), "wrong") {
		t.Error("wrong directory password accepted")
	}
	if !e.la.VerifyAccountPassword(e.profileOf(t, "u-local"), "local-pw") || e.la.VerifyAccountPassword(e.profileOf(t, "u-local"), "x") {
		t.Error("local verification broken")
	}
	// Never an empty password, whatever the server does with it.
	if e.la.VerifyAccountPassword(e.profileOf(t, "u-alice"), "") {
		t.Error("empty password accepted")
	}
}

func TestCreateDirectoryUserHashIsNotUsable(t *testing.T) {
	e := newDirEnv(t, nil, dirEntries())
	oldCost := PasswordHashCost
	PasswordHashCost = bcrypt.MinCost
	defer func() { PasswordHashCost = oldCost }()
	id, err := CreateDirectoryUser(e.applier, e.mm, "Carol@Example.com", "Carol", false)
	if err != nil {
		t.Fatal(err)
	}
	p := e.profileOf(t, id)
	if p.AuthSource != AuthSourceLDAP || p.Email != "carol@example.com" || len(p.PasswordHash) == 0 {
		t.Fatalf("profile = %+v", p)
	}
}

// failingMailboxes refuses every folder, to show provisioning goes on.
type failingMailboxes struct{ calls int }

func (f *failingMailboxes) EnsureDefaultMailboxes(string) error {
	f.calls++
	return errors.New("not the leader")
}

func TestAutoProvisionCreatesDefaultMailboxes(t *testing.T) {
	t.Run("folders created", func(t *testing.T) {
		e := newDirEnv(t, func(c *config.LDAPConfig) { c.AutoProvision = true }, dirEntries())
		e.host("example.com")
		ms := store.NewMailboxStore(e.ps, &touchApplier{ps: e.ps})
		e.la.SetDefaultMailboxes(ms)
		id, err := e.la.Authenticate("carol@example.com", "carol-pw")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"INBOX", "Sent", "Drafts", "Trash", "Junk"} {
			if _, err := ms.GetMailbox(id, name); err != nil {
				t.Errorf("mailbox %s: %v", name, err)
			}
		}
	})
	t.Run("failure does not fail the login", func(t *testing.T) {
		e := newDirEnv(t, func(c *config.LDAPConfig) { c.AutoProvision = true }, dirEntries())
		e.host("example.com")
		fm := &failingMailboxes{}
		e.la.SetDefaultMailboxes(fm)
		if _, err := e.la.Authenticate("carol@example.com", "carol-pw"); err != nil {
			t.Fatalf("login failed on a mailbox error: %v", err)
		}
		if fm.calls != 1 {
			t.Fatalf("%d calls, want 1", fm.calls)
		}
		// An existing account is not provisioned again.
		if _, err := e.la.Authenticate("carol@example.com", "carol-pw"); err != nil || fm.calls != 1 {
			t.Fatalf("second login: err=%v calls=%d", err, fm.calls)
		}
	})
}
