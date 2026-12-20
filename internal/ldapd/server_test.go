package ldapd

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/security"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

type fakeUser struct {
	id, password, appPassword, domain string
	disabled                          bool
}

type fakeBackend struct {
	mu       sync.Mutex
	users    map[string]*fakeUser // by address
	listing  map[string][]Entry   // by domain
	stateErr error
	features []string
	lists    atomic.Int32
	busy     atomic.Bool // password-check gate saturated
}

func (f *fakeBackend) AuthenticateProtocolUncached(feature, username, password string) (string, *bongov1.UserProfile, string, error) {
	if f.busy.Load() {
		return "", nil, "", auth.ErrBusy
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.features = append(f.features, feature)
	u := f.users[strings.ToLower(username)]
	if u == nil || u.disabled {
		return "", nil, "", errors.New("no")
	}
	profile := &bongov1.UserProfile{PasswordHash: []byte("hash-" + u.id)}
	switch {
	case password == u.password:
		return u.id, profile, "", nil
	case u.appPassword != "" && password == u.appPassword:
		return u.id, profile, "APPPWD", nil
	}
	return "", nil, "", errors.New("no")
}

func (f *fakeBackend) AccountState(userID, _ string, feature string) (auth.AccountState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stateErr != nil {
		return auth.AccountState{}, f.stateErr
	}
	f.features = append(f.features, feature)
	for _, u := range f.users {
		if u.id == userID {
			return auth.AccountState{
				Disabled: u.disabled,
				Epoch:    auth.ProtocolEpoch(&bongov1.UserProfile{PasswordHash: []byte("hash-" + u.id)}),
			}, nil
		}
	}
	return auth.AccountState{Missing: true}, nil
}

func (f *fakeBackend) DomainOf(userID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.id == userID {
			return u.domain, nil
		}
	}
	return "", nil
}

func (f *fakeBackend) Entries(domain string) ([]Entry, error) {
	f.lists.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Entry(nil), f.listing[domain]...), nil
}

func (f *fakeBackend) setDisabled(addr string) {
	f.mu.Lock()
	f.users[addr].disabled = true
	f.mu.Unlock()
}

func newBackend() *fakeBackend {
	return &fakeBackend{
		users: map[string]*fakeUser{
			"alice@example.org": {id: "u-alice", password: "alice-pw", appPassword: "app-pw", domain: "example.org"},
			"bob@example.org":   {id: "u-bob", password: "bob-pw", domain: "example.org"},
			"dave@other.net":    {id: "u-dave", password: "dave-pw", domain: "other.net"},
		},
		listing: map[string][]Entry{
			"example.org": {
				{Address: "alice@example.org", DisplayName: "Alice Smith"},
				{Address: "bob@example.org", DisplayName: "Bob Jones"},
				{Address: "carol@example.org", DisplayName: "Carol White"},
				{Address: "info@example.org"},
				// A source that leaks another domain is cut by the cache.
				{Address: "leak@other.net", DisplayName: "Leak"},
			},
			"other.net": {{Address: "dave@other.net", DisplayName: "Dave Other"}},
		},
	}
}

type testServer struct {
	srv      *Server
	backend  *fakeBackend
	implicit string
	starttls string
	logs     *syncBuffer
	tlsCfg   *tls.Config
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func startServer(t *testing.T, set Settings) *testServer {
	t.Helper()
	return startServerWith(t, set, nil)
}

// startServerWith serves dir instead of the fake backend's listing when it is
// not nil.
func startServerWith(t *testing.T, set Settings, dir Directory) *testServer {
	t.Helper()
	cfg, err := security.SelfSignedTLSConfig([]string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	be := newBackend()
	if dir == nil {
		dir = be
	}
	srv := NewServer(be, dir, cfg, set, logger)
	if err := srv.Listen("127.0.0.1:0", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return &testServer{srv: srv, backend: be, implicit: srv.ImplicitAddr(), starttls: srv.StartTLSAddr(), logs: logs, tlsCfg: cfg}
}

func clientTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- loopback test with a self-signed certificate
}

func (ts *testServer) dialTLS(t *testing.T) *ldap.Conn {
	t.Helper()
	c, err := ldap.DialURL("ldaps://"+ts.implicit, ldap.DialWithTLSConfig(clientTLS()))
	if err != nil {
		t.Fatalf("dial ldaps: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (ts *testServer) dialPlain(t *testing.T) *ldap.Conn {
	t.Helper()
	c, err := ldap.DialURL("ldap://" + ts.starttls)
	if err != nil {
		t.Fatalf("dial ldap: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (ts *testServer) bound(t *testing.T, user, pw string) *ldap.Conn {
	t.Helper()
	c := ts.dialTLS(t)
	if err := c.Bind(user, pw); err != nil {
		t.Fatalf("bind %s: %v", user, err)
	}
	return c
}

func code(err error) uint16 {
	var le *ldap.Error
	if errors.As(err, &le) {
		return le.ResultCode
	}
	return 0xffff
}

func search(c *ldap.Conn, base string, scope, size int, filter string, typesOnly bool, attrs ...string) (*ldap.SearchResult, error) {
	return c.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, size, 0, typesOnly, filter, attrs, nil))
}

func mails(sr *ldap.SearchResult) []string {
	var out []string
	for _, e := range sr.Entries {
		out = append(out, e.GetAttributeValue("mail"))
	}
	return out
}

func TestBind(t *testing.T) {
	ts := startServer(t, Settings{})
	tests := []struct {
		name, user, pw string
		want           uint16
	}{
		{"address and password", "alice@example.org", "alice-pw", ldap.LDAPResultSuccess},
		{"address folded", "Alice@Example.ORG", "alice-pw", ldap.LDAPResultSuccess},
		{"mail DN and app password", "mail=alice@example.org,ou=people,dc=example,dc=org", "app-pw", ldap.LDAPResultSuccess},
		{"mail DN upper-case attribute", "MAIL=bob@example.org", "bob-pw", ldap.LDAPResultSuccess},
		{"wrong password", "alice@example.org", "nope", ldap.LDAPResultInvalidCredentials},
		{"unknown user", "ghost@example.org", "x", ldap.LDAPResultInvalidCredentials},
		{"name that is not an address", "alice", "alice-pw", ldap.LDAPResultInvalidCredentials},
		{"cn DN", "cn=alice,dc=example,dc=org", "alice-pw", ldap.LDAPResultInvalidCredentials},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := ts.dialTLS(t)
			err := c.Bind(tc.user, tc.pw)
			if got := code(err); (tc.want == 0 && err != nil) || (tc.want != 0 && got != tc.want) {
				t.Fatalf("bind err = %v, want code %d", err, tc.want)
			}
		})
	}
	// The dav switch is the one every bind and state check names.
	ts.backend.mu.Lock()
	defer ts.backend.mu.Unlock()
	for _, f := range ts.backend.features {
		if f != store.FeatureDAV {
			t.Fatalf("feature %q used, want %q", f, store.FeatureDAV)
		}
	}
}

func TestBindAnonymousAndUnauthenticated(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.dialTLS(t)
	_, err := c.SimpleBind(&ldap.SimpleBindRequest{AllowEmptyPassword: true})
	if code(err) != ldap.LDAPResultInappropriateAuthentication {
		t.Fatalf("anonymous bind: %v", err)
	}
	_, err = c.SimpleBind(&ldap.SimpleBindRequest{Username: "alice@example.org", AllowEmptyPassword: true})
	if code(err) != ldap.LDAPResultUnwillingToPerform {
		t.Fatalf("unauthenticated bind: %v", err)
	}
	// And a search without a bind is refused, rootDSE included.
	for _, base := range []string{"", "dc=example,dc=org"} {
		_, err = search(c, base, ldap.ScopeWholeSubtree, 0, "(objectClass=*)", false)
		if code(err) != ldap.LDAPResultInsufficientAccessRights {
			t.Fatalf("unbound search of %q: %v", base, err)
		}
	}
}

func TestFailedRebindLeavesConnectionUnbound(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	if err := c.Bind("alice@example.org", "wrong"); code(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("rebind: %v", err)
	}
	if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(objectClass=*)", false); code(err) != ldap.LDAPResultInsufficientAccessRights {
		t.Fatalf("search after failed rebind: %v", err)
	}
}

func TestSASLRefused(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.dialTLS(t)
	err := c.ExternalBind()
	if code(err) != ldap.LDAPResultAuthMethodNotSupported {
		t.Fatalf("SASL bind: %v", err)
	}
}

func TestBindLimiter(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.dialTLS(t)
	for range maxAuthFailures {
		if err := c.Bind("alice@example.org", "bad"); code(err) != ldap.LDAPResultInvalidCredentials {
			t.Fatalf("bad bind: %v", err)
		}
	}
	// Blocked: the right password answers exactly like a wrong one.
	if err := c.Bind("alice@example.org", "alice-pw"); code(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind while blocked: %v", err)
	}
	if !strings.Contains(ts.logs.String(), "throttled") {
		t.Fatal("throttling not logged")
	}
}

// A saturated password-check gate answers busy (51), counts no failure and
// logs no failed bind; once it clears, the right password succeeds.
func TestBindBusyIsNotAFailure(t *testing.T) {
	ts := startServer(t, Settings{})
	ts.backend.busy.Store(true)
	c := ts.dialTLS(t)
	for range 3 * maxAuthFailures {
		if err := c.Bind("alice@example.org", "alice-pw"); code(err) != ldap.LDAPResultBusy {
			t.Fatalf("busy bind: %v, want code %d", err, ldap.LDAPResultBusy)
		}
	}
	if ts.srv.limiter.Blocked("127.0.0.1") {
		t.Fatal("busy refusals counted as failed binds")
	}
	if strings.Contains(ts.logs.String(), "bind failed") {
		t.Fatal("busy refusal logged as a failed bind")
	}
	ts.backend.busy.Store(false)
	if err := c.Bind("alice@example.org", "alice-pw"); err != nil {
		t.Fatalf("bind after the gate cleared: %v", err)
	}
}

func TestAppPasswordDoesNotForgiveFailures(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.dialTLS(t)
	for range maxAuthFailures - 1 {
		_ = c.Bind("alice@example.org", "bad")
	}
	if err := c.Bind("alice@example.org", "app-pw"); err != nil {
		t.Fatal(err)
	}
	_ = c.Bind("alice@example.org", "bad")
	if err := c.Bind("alice@example.org", "alice-pw"); code(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("an app password login forgave the failures: %v", err)
	}
}

func TestPlainConnectionRefusedBeforeStartTLS(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.dialPlain(t)
	if err := c.Bind("alice@example.org", "alice-pw"); code(err) != ldap.LDAPResultConfidentialityRequired {
		t.Fatalf("plain bind: %v", err)
	}
	if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(objectClass=*)", false); code(err) != ldap.LDAPResultConfidentialityRequired {
		t.Fatalf("plain search: %v", err)
	}
	if err := c.StartTLS(clientTLS()); err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	if err := c.Bind("alice@example.org", "alice-pw"); err != nil {
		t.Fatalf("bind after StartTLS: %v", err)
	}
	sr, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=alice@example.org)", false)
	if err != nil || len(sr.Entries) != 1 {
		t.Fatalf("search after StartTLS: %v %v", sr, err)
	}
}

// The client library will not send a StartTLS on an encrypted connection, so
// the refusal is checked with a raw request.
func TestStartTLSWhenAlreadyEncryptedIsOperationsError(t *testing.T) {
	ts := startServer(t, Settings{})
	c := rawTLS(t, ts)
	start := msgFrame(1, enc(tagExtRequest, encTaggedOctet(tagExtRequestName, oidStartTLS)))
	if _, err := c.Write(start); err != nil {
		t.Fatal(err)
	}
	id, tag, rc := readResult(t, bufio.NewReader(c))
	if id != 1 || tag != tagExtResponse || rc != resOperationsError {
		t.Fatalf("reply id %d tag %x code %d", id, tag, rc)
	}
}

// readResult reads one server message and returns its id, operation tag and
// result code (the first ENUMERATED of an LDAPResult).
func readResult(t *testing.T, br *bufio.Reader) (id int64, tag byte, rc int64) {
	t.Helper()
	f, err := ReadFrame(br)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	_, body, _, err := tlv(f)
	if err != nil {
		t.Fatal(err)
	}
	_, idVal, body, err := tlv(body)
	if err != nil {
		t.Fatal(err)
	}
	id, _ = parseInt(idVal)
	tag, op, _, err := tlv(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, v, _, err := tlv(op); err == nil {
		rc, _ = parseInt(v)
	}
	return id, tag, rc
}

func TestRootDSE(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	sr, err := search(c, "", ldap.ScopeBaseObject, 0, "(objectClass=*)", false)
	if err != nil || len(sr.Entries) != 1 {
		t.Fatalf("rootDSE: %v %v", sr, err)
	}
	e := sr.Entries[0]
	if e.GetAttributeValue("supportedLDAPVersion") != "3" || e.GetAttributeValue("namingContexts") != "dc=example,dc=org" {
		t.Fatalf("rootDSE attrs: %v", e.Attributes)
	}
	if len(e.GetAttributeValues("supportedExtension")) != 0 {
		t.Fatal("StartTLS advertised over LDAPS")
	}

	// StartTLS is never advertised: the rootDSE needs a bind, which needs
	// TLS, so not even the StartTLS port lists it.
	p := ts.dialPlain(t)
	if err := p.StartTLS(clientTLS()); err != nil {
		t.Fatal(err)
	}
	if err := p.Bind("alice@example.org", "alice-pw"); err != nil {
		t.Fatal(err)
	}
	sr, err = search(p, "", ldap.ScopeBaseObject, 0, "(objectClass=*)", false)
	if err != nil || len(sr.Entries[0].GetAttributeValues("supportedExtension")) != 0 {
		t.Fatalf("rootDSE after StartTLS: %v %v", sr, err)
	}
	// A subtree search with an empty base is not the rootDSE (see
	// TestEmptyBaseSearchesPeople).
	sr, err = search(c, "", ldap.ScopeWholeSubtree, 0, "(objectClass=*)", false)
	if err != nil || len(sr.Entries) == 0 || sr.Entries[0].DN == "" {
		t.Fatalf("empty base subtree: %v %v", sr, err)
	}
}

func TestSearchScopedToBoundDomain(t *testing.T) {
	ts := startServer(t, Settings{})
	a := ts.bound(t, "alice@example.org", "alice-pw")
	sr, err := search(a, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(objectClass=inetOrgPerson)", false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alice@example.org", "bob@example.org", "carol@example.org", "info@example.org"}
	if got := mails(sr); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("mails = %v, want %v", got, want)
	}
	if sr.Entries[0].DN != "mail=alice@example.org,ou=people,dc=example,dc=org" {
		t.Fatalf("DN = %q", sr.Entries[0].DN)
	}

	// The same bases and the same filter for the other domain's user.
	d := ts.bound(t, "dave@other.net", "dave-pw")
	sr, err = search(d, "dc=other,dc=net", ldap.ScopeWholeSubtree, 0, "(mail=*)", false)
	if err != nil || len(sr.Entries) != 1 || sr.Entries[0].GetAttributeValue("mail") != "dave@other.net" {
		t.Fatalf("other domain: %v %v", mails(sr), err)
	}

	// Another domain's DN as base is the same answer as a missing one.
	for _, base := range []string{"dc=other,dc=net", "ou=people,dc=other,dc=net", "dc=org", "ou=other,dc=example,dc=org", "mail=alice@example.org,ou=people,dc=example,dc=org", "garbage", "dc=example+ou=people,dc=org"} {
		if _, err := search(a, base, ldap.ScopeWholeSubtree, 0, "(mail=*)", false); code(err) != ldap.LDAPResultNoSuchObject {
			t.Fatalf("base %q: %v", base, err)
		}
	}
	for _, base := range []string{"ou=people,dc=example,dc=org", "DC=Example, DC=ORG"} {
		if sr, err := search(a, base, ldap.ScopeSingleLevel, 0, "(mail=bob*)", false); err != nil || len(sr.Entries) != 1 {
			t.Fatalf("base %q: %v %v", base, sr, err)
		}
	}
	// Base-object searches on the containers return no entries.
	sr, err = search(a, "dc=example,dc=org", ldap.ScopeBaseObject, 0, "(objectClass=*)", false)
	if err != nil || len(sr.Entries) != 0 {
		t.Fatalf("base scope: %v %v", sr, err)
	}
}

func TestDomainComesFromTheProfileNotTheBase(t *testing.T) {
	ts := startServer(t, Settings{})
	a := ts.bound(t, "alice@example.org", "alice-pw")
	// The user moves domain between requests: the next search follows.
	ts.backend.mu.Lock()
	ts.backend.users["alice@example.org"].domain = "other.net"
	ts.backend.mu.Unlock()
	if _, err := search(a, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=*)", false); code(err) != ldap.LDAPResultNoSuchObject {
		t.Fatalf("old domain base after move: %v", err)
	}
	sr, err := search(a, "dc=other,dc=net", ldap.ScopeWholeSubtree, 0, "(mail=*)", false)
	if err != nil || len(sr.Entries) != 1 {
		t.Fatalf("new domain: %v %v", sr, err)
	}
}

func TestSizeLimit(t *testing.T) {
	ts := startServer(t, Settings{SizeLimit: 3})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	sr, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(objectClass=*)", false)
	if code(err) != ldap.LDAPResultSizeLimitExceeded || len(sr.Entries) != 3 {
		t.Fatalf("server limit: entries %d err %v", len(sr.Entries), err)
	}
	sr, err = search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 2, "(objectClass=*)", false)
	if code(err) != ldap.LDAPResultSizeLimitExceeded || len(sr.Entries) != 2 {
		t.Fatalf("client limit: entries %d err %v", len(sr.Entries), err)
	}
	// A client limit above the server's does not raise it.
	sr, err = search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 100, "(objectClass=*)", false)
	if code(err) != ldap.LDAPResultSizeLimitExceeded || len(sr.Entries) != 3 {
		t.Fatalf("client limit above: entries %d err %v", len(sr.Entries), err)
	}
	// Exactly the limit is not an overflow.
	sr, err = search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(|(mail=alice*)(mail=bob*)(mail=info*))", false)
	if err != nil || len(sr.Entries) != 3 {
		t.Fatalf("exact limit: entries %d err %v", len(sr.Entries), err)
	}
}

func TestFilterBehaviourOverTheWire(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	tests := []struct {
		filter string
		want   int
	}{
		{"(cn=alice smith)", 1},
		{"(displayName=*smith*)", 1},
		{"(|(mail=alice@example.org)(foo>=1))", 1},
		{"(!(foo=1))", 0},
		{"(&(sn=jones)(givenName=bob))", 1},
		{"(!(mail=alice*))", 3},
		{"(givenName=*)", 3},
		{"(cn~=bob jones)", 1},
		{"(telephoneNumber=1)", 0},
		{"(sn>=a)", 0},
	}
	for _, tc := range tests {
		sr, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, tc.filter, false)
		if err != nil || len(sr.Entries) != tc.want {
			t.Errorf("%s: %d entries, err %v, want %d", tc.filter, len(sr.Entries), err, tc.want)
		}
	}
}

func TestFilterCapsOverTheWire(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	deep := "(mail=a)"
	for range 11 {
		deep = "(!" + deep + ")"
	}
	wide := "(|" + strings.Repeat("(mail=a)", 70) + ")"
	longValue := "(mail=" + strings.Repeat("a", 300) + ")"
	for name, f := range map[string]string{"deep": deep, "wide": wide, "long": longValue} {
		if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, f, false); code(err) != ldap.LDAPResultUnwillingToPerform {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The connection is still usable.
	if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=alice*)", false); err != nil {
		t.Fatal(err)
	}
}

func TestAttributeSelection(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	base := "dc=example,dc=org"
	f := "(mail=alice@example.org)"

	sr, err := search(c, base, ldap.ScopeWholeSubtree, 0, f, false)
	if err != nil {
		t.Fatal(err)
	}
	e := sr.Entries[0]
	for attr, want := range map[string]string{"cn": "Alice Smith", "displayName": "Alice Smith", "mail": "alice@example.org", "givenName": "Alice", "sn": "Smith"} {
		if got := e.GetAttributeValue(attr); got != want {
			t.Errorf("%s = %q, want %q", attr, got, want)
		}
	}
	if oc := e.GetAttributeValues("objectClass"); strings.Join(oc, ",") != "top,person,organizationalPerson,inetOrgPerson" {
		t.Errorf("objectClass = %v", oc)
	}
	if len(e.Attributes) != 6 {
		t.Errorf("%d attributes, want 6", len(e.Attributes))
	}

	sr, _ = search(c, base, ldap.ScopeWholeSubtree, 0, f, false, "mail", "userPassword", "telephoneNumber")
	if len(sr.Entries[0].Attributes) != 1 || sr.Entries[0].GetAttributeValue("mail") == "" {
		t.Errorf("selected attrs: %v", sr.Entries[0].Attributes)
	}
	sr, _ = search(c, base, ldap.ScopeWholeSubtree, 0, f, false, "1.1")
	if len(sr.Entries) != 1 || len(sr.Entries[0].Attributes) != 0 {
		t.Errorf("1.1: %v", sr.Entries)
	}
	sr, _ = search(c, base, ldap.ScopeWholeSubtree, 0, f, false, "*")
	if len(sr.Entries[0].Attributes) != 6 {
		t.Errorf("*: %v", sr.Entries[0].Attributes)
	}
	sr, _ = search(c, base, ldap.ScopeWholeSubtree, 0, f, true, "mail", "cn")
	if len(sr.Entries[0].Attributes) != 2 || len(sr.Entries[0].Attributes[0].Values) != 0 {
		t.Errorf("typesOnly: %v", sr.Entries[0].Attributes)
	}
	// A no-name entry still has the mandatory sn.
	sr, _ = search(c, base, ldap.ScopeWholeSubtree, 0, "(mail=info@example.org)", false)
	if sr.Entries[0].GetAttributeValue("sn") != "info" || sr.Entries[0].GetAttributeValue("cn") != "info@example.org" {
		t.Errorf("nameless entry: %v", sr.Entries[0].Attributes)
	}
}

func TestOtherOperationsAnswerWithoutCrashing(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	dn := "mail=bob@example.org,ou=people,dc=example,dc=org"

	add := ldap.NewAddRequest(dn, nil)
	add.Attribute("cn", []string{"x"})
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("cn", []string{"x"})
	checks := map[string]error{
		"add":    c.Add(add),
		"modify": c.Modify(mod),
		"delete": c.Del(ldap.NewDelRequest(dn, nil)),
		"modDN":  c.ModifyDN(ldap.NewModifyDNRequest(dn, "mail=z@example.org", true, "")),
	}
	_, err := c.Compare(dn, "cn", "x")
	checks["compare"] = err
	for name, err := range checks {
		if code(err) != ldap.LDAPResultUnwillingToPerform {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := c.WhoAmI(nil); code(err) != ldap.LDAPResultProtocolError {
		t.Errorf("unknown extended operation: %v", err)
	}
	if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=alice*)", false); err != nil {
		t.Fatalf("connection unusable after refused operations: %v", err)
	}
}

func TestControls(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	req := func(controls ...ldap.Control) error {
		_, err := c.Search(ldap.NewSearchRequest("dc=example,dc=org", ldap.ScopeWholeSubtree, 0, 0, 0, false, "(mail=alice*)", nil, controls))
		return err
	}
	if err := req(ldap.NewControlPaging(10)); err != nil {
		t.Fatalf("non-critical paged results: %v", err)
	}
	if err := req(ldap.NewControlString("1.2.3.4", true, "")); code(err) != ldap.LDAPResultUnavailableCriticalExtension {
		t.Fatalf("critical control: %v", err)
	}
}

func TestSessionEndsWhenAccountChanges(t *testing.T) {
	tests := []struct {
		name   string
		change func(*fakeBackend)
	}{
		{"disabled", func(b *fakeBackend) { b.setDisabled("alice@example.org") }},
		{"state read fails", func(b *fakeBackend) { b.mu.Lock(); b.stateErr = errors.New("pebble down"); b.mu.Unlock() }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts := startServer(t, Settings{})
			c := ts.bound(t, "alice@example.org", "alice-pw")
			if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=alice*)", false); err != nil {
				t.Fatal(err)
			}
			tc.change(ts.backend)
			if sr, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=alice*)", false); err == nil {
				t.Fatalf("search after change succeeded: %v", sr)
			}
		})
	}
}

func TestDirectoryListingIsCached(t *testing.T) {
	ts := startServer(t, Settings{RequestsPerSecond: 1000})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	for range 20 {
		if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=a*)", false); err != nil {
			t.Fatal(err)
		}
	}
	if n := ts.backend.lists.Load(); n != 1 {
		t.Fatalf("source listed %d times for 20 searches, want 1", n)
	}
}

func TestRequestRateLimit(t *testing.T) {
	ts := startServer(t, Settings{RequestsPerSecond: 1})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	busy := 0
	for range 8 {
		_, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=a*)", false)
		if code(err) == ldap.LDAPResultBusy {
			busy++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if busy == 0 {
		t.Fatal("no request was refused as busy")
	}
}

func TestPerIPConnectionCap(t *testing.T) {
	ts := startServer(t, Settings{MaxConnectionsPerIP: 2})
	a := ts.bound(t, "alice@example.org", "alice-pw")
	b := ts.bound(t, "bob@example.org", "bob-pw")
	// The third connection from the same address is closed before TLS.
	c, err := ldap.DialURL("ldaps://"+ts.implicit, ldap.DialWithTLSConfig(clientTLS()))
	if err == nil {
		defer c.Close()
		err = c.Bind("dave@other.net", "dave-pw")
	}
	if err == nil {
		t.Fatal("third connection from one address was served")
	}
	// The first two are unaffected.
	for _, conn := range []*ldap.Conn{a, b} {
		if _, err := search(conn, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=a*)", false); err != nil {
			t.Fatal(err)
		}
	}
}

func rawTLS(t *testing.T, ts *testServer) *tls.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", ts.implicit, clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// expectClosed waits for the server to close c. The 20 second guard is only a
// backstop against a hang, not an assertion about speed.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	_, err := io.Copy(io.Discard, c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection was not closed")
	}
}

func TestIdleTimeoutClosesConnection(t *testing.T) {
	ts := startServer(t, Settings{IdleTimeout: 200 * time.Millisecond})
	expectClosed(t, rawTLS(t, ts))
}

func TestRequestTimeoutClosesStalledFrame(t *testing.T) {
	ts := startServer(t, Settings{RequestTimeout: 200 * time.Millisecond})
	c := rawTLS(t, ts)
	// A header promising 16 bytes, then silence.
	if _, err := c.Write([]byte{0x30, 0x10, 0x02}); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
}

func TestAbandonIsHarmless(t *testing.T) {
	ts := startServer(t, Settings{})
	c := rawTLS(t, ts)
	bind := msgFrame(1, enc(tagBindRequest, encInt(3), encOctet("alice@example.org"), encTaggedOctet(tagSimpleAuth, "alice-pw")))
	abandon := msgFrame(2, encIntTag(tagAbandonRequest, 1))
	rootDSE := msgFrame(3, searchOp("", scopeBase, 0, present("objectClass")))
	if _, err := c.Write(append(append(bind, abandon...), rootDSE...)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	var ids []int32
	for {
		f, err := ReadFrame(br)
		if err != nil {
			t.Fatal(err)
		}
		m, err := DecodeMessage(f)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.ID)
		if m.Tag == tagSearchDone {
			break
		}
	}
	// Bind response, the rootDSE entry and its done: nothing for the abandon.
	for _, id := range ids {
		if id == 2 {
			t.Fatalf("abandon was answered: %v", ids)
		}
	}
}

func TestProtocolViolationsDisconnect(t *testing.T) {
	ts := startServer(t, Settings{})
	tests := []struct {
		name  string
		frame []byte
	}{
		{"unknown application tag", msgFrame(1, enc(0x7e, encOctet("x")))},
		{"response tag from a client", msgFrame(1, enc(tagSearchDone, encInt(0)))},
		{"message id zero", msgFrame(0, enc(tagUnbindRequest))},
		{"indefinite length", []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00}},
		{"not BER", []byte("GET / HTTP/1.1\r\n\r\n")},
		{"oversize frame", []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}},
		{"too deep", msgFrame(1, enc(tagModifyRequest, nested(15)))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := rawTLS(t, ts)
			if _, err := c.Write(tc.frame); err != nil {
				t.Fatal(err)
			}
			// A Notice of Disconnection may come first; then EOF.
			br := bufio.NewReader(c)
			_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
			if _, err := br.Peek(1); err == nil {
				id, tag, rc := readResult(t, br)
				if id != 0 || tag != tagExtResponse || rc != resProtocolError {
					t.Fatalf("first reply is not a protocol-error notice: id %d tag %x code %d", id, tag, rc)
				}
			}
			expectClosed(t, c)
		})
	}
	// The server survived all of it.
	c := ts.bound(t, "alice@example.org", "alice-pw")
	if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=a*)", false); err != nil {
		t.Fatal(err)
	}
}

func TestBytesAfterStartTLSAreRefused(t *testing.T) {
	ts := startServer(t, Settings{})
	c, err := net.Dial("tcp", ts.starttls)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := msgFrame(1, enc(tagExtRequest, encTaggedOctet(tagExtRequestName, oidStartTLS)))
	// Plaintext piggybacked on the StartTLS request: the connection ends and
	// the bind in it is never executed.
	bind := msgFrame(2, enc(tagBindRequest, encInt(3), encOctet("alice@example.org"), encTaggedOctet(tagSimpleAuth, "alice-pw")))
	if _, err := c.Write(append(start, bind...)); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	if strings.Contains(ts.logs.String(), "bind succeeded") {
		t.Fatal("injected bind was executed")
	}
}

func TestLogsCarryNoSecretsOrSearchText(t *testing.T) {
	ts := startServer(t, Settings{})
	c := ts.dialTLS(t)
	_ = c.Bind("mail=alice@example.org,ou=people,dc=example,dc=org", "super-secret-pw-1")
	_ = c.Bind("swapped-secret-name", "alice-pw")
	if err := c.Bind("alice@example.org", "alice-pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(cn=needle-search-text*)", false); err != nil {
		t.Fatal(err)
	}
	logs := ts.logs.String()
	for _, secret := range []string{"super-secret-pw-1", "alice-pw", "needle-search-text", "swapped-secret-name", "ou=people", "dc=example"} {
		if strings.Contains(logs, secret) {
			t.Errorf("log contains %q:\n%s", secret, logs)
		}
	}
	for _, want := range []string{`"user_id":"u-alice"`, `"entries"`, `"filter_nodes"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %s:\n%s", want, logs)
		}
	}
}

func TestShutdownClosesConnections(t *testing.T) {
	ts := startServer(t, Settings{})
	c := rawTLS(t, ts)
	if err := ts.srv.Close(); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
}

func TestSessionPanicIsContained(t *testing.T) {
	// A Directory that panics: the connection ends, the server lives.
	ts := startServerWith(t, Settings{}, panicDir{})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	_, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=a*)", false)
	if err == nil {
		t.Fatal("search succeeded")
	}
	if !strings.Contains(ts.logs.String(), "session panic recovered") {
		t.Fatal("panic not logged")
	}
	// The listener still accepts and binds (a bind reads no directory).
	ts.bound(t, "bob@example.org", "bob-pw")
}

type panicDir struct{}

func (panicDir) DomainOf(string) (string, error) { panic(fmt.Sprintf("boom %d", 1)) }
func (panicDir) Entries(string) ([]Entry, error) { return nil, nil }

// Apple Mail and Outlook allow an empty search base: one-level and subtree
// searches of "" are searches of the bound user's people unit.
func TestEmptyBaseSearchesPeople(t *testing.T) {
	ts := startServer(t, Settings{})
	tests := []struct {
		name, user, pw string
		scope          int
		filter         string
		want           []string
	}{
		{"subtree", "alice@example.org", "alice-pw", ldap.ScopeWholeSubtree, "(objectClass=inetOrgPerson)",
			[]string{"alice@example.org", "bob@example.org", "carol@example.org", "info@example.org"}},
		{"one level", "alice@example.org", "alice-pw", ldap.ScopeSingleLevel, "(|(cn=bob*)(mail=bob*))", []string{"bob@example.org"}},
		{"other domain's user", "dave@other.net", "dave-pw", ldap.ScopeWholeSubtree, "(mail=*)", []string{"dave@other.net"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := ts.bound(t, tc.user, tc.pw)
			sr, err := search(c, "", tc.scope, 0, tc.filter, false)
			if err != nil {
				t.Fatal(err)
			}
			if got := mails(sr); strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("mails = %v, want %v", got, tc.want)
			}
			// The same answer as the explicit people unit.
			at := strings.IndexByte(tc.user, '@')
			base := "ou=people," + domainDN(tc.user[at+1:])
			explicit, err := search(c, base, tc.scope, 0, tc.filter, false)
			if err != nil || strings.Join(mails(explicit), ",") != strings.Join(mails(sr), ",") {
				t.Fatalf("explicit base %q: %v %v", base, mails(explicit), err)
			}
		})
	}
	// Base scope on "" stays the rootDSE.
	c := ts.bound(t, "alice@example.org", "alice-pw")
	sr, err := search(c, "", ldap.ScopeBaseObject, 0, "(objectClass=*)", false)
	if err != nil || len(sr.Entries) != 1 || sr.Entries[0].DN != "" || sr.Entries[0].GetAttributeValue("supportedLDAPVersion") != "3" {
		t.Fatalf("rootDSE: %v %v", sr, err)
	}
}

func TestDefaultMaxConnections(t *testing.T) {
	if got := (Settings{}).withDefaults().MaxConnections; got != 200 {
		t.Fatalf("default max connections = %d, want 200", got)
	}
	if got := (Settings{MaxConnections: 7}).withDefaults().MaxConnections; got != 7 {
		t.Fatalf("explicit max connections = %d, want 7", got)
	}
}

// An unbound connection waits at most the request timeout, not the idle
// timeout; a bound one keeps the idle timeout.
func TestUnboundConnectionUsesRequestTimeout(t *testing.T) {
	const reqTimeout = 300 * time.Millisecond
	ts := startServer(t, Settings{IdleTimeout: time.Hour, RequestTimeout: reqTimeout})

	expectClosed(t, rawTLS(t, ts)) // never binds: closed long before an hour

	// After a failed bind the connection is unbound again.
	c := ts.dialTLS(t)
	if err := c.Bind("alice@example.org", "wrong"); code(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind: %v", err)
	}
	time.Sleep(3 * reqTimeout)
	if err := c.Bind("alice@example.org", "alice-pw"); err == nil {
		t.Fatal("unbound connection outlived the request timeout")
	}

	// A bound connection survives several request timeouts of silence.
	b := ts.bound(t, "alice@example.org", "alice-pw")
	time.Sleep(3 * reqTimeout)
	if _, err := search(b, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=a*)", false); err != nil {
		t.Fatalf("bound connection closed early: %v", err)
	}
}

// rawBound opens a TLS connection and binds alice over it, returning the
// reader positioned after the bind response.
func rawBound(t *testing.T, ts *testServer) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	c := rawTLS(t, ts)
	bind := msgFrame(1, enc(tagBindRequest, encInt(3), encOctet("alice@example.org"), encTaggedOctet(tagSimpleAuth, "alice-pw")))
	if _, err := c.Write(bind); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, tag, rc := readResult(t, br); tag != tagBindResponse || rc != resSuccess {
		t.Fatalf("bind: tag %x code %d", tag, rc)
	}
	_ = c.SetReadDeadline(time.Time{})
	return c, br
}

// Abandon is charged to the token bucket: a flood of them ends the
// connection like any other flood.
func TestAbandonFloodIsRateLimited(t *testing.T) {
	ts := startServer(t, Settings{RequestsPerSecond: 1})
	c, _ := rawBound(t, ts)
	var flood []byte
	for i := range 3 * maxConsecutiveBusy {
		flood = append(flood, msgFrame(int64(i+2), encIntTag(tagAbandonRequest, 1))...)
	}
	if _, err := c.Write(flood); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	if strings.Contains(ts.logs.String(), "panic") {
		t.Fatal("panic logged")
	}
}

// Abandon does not count as activity: a bound client that sends nothing else
// is closed at the idle timeout.
func TestAbandonDoesNotKeepConnectionAlive(t *testing.T) {
	const idle = 400 * time.Millisecond
	ts := startServer(t, Settings{IdleTimeout: idle, RequestsPerSecond: 1000})
	c, br := rawBound(t, ts)
	closed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, br)
		close(closed)
	}()
	start := time.Now()
	tick := time.NewTicker(idle / 8)
	defer tick.Stop()
	backstop := time.After(20 * time.Second)
	for id := int64(2); ; id++ {
		select {
		case <-closed:
			if d := time.Since(start); d < idle/2 {
				t.Fatalf("closed after %v, well before the %v idle timeout", d, idle)
			}
			return
		case <-backstop:
			t.Fatal("Abandon frames kept the connection alive")
		case <-tick.C:
			_, _ = c.Write(msgFrame(id, encIntTag(tagAbandonRequest, 1)))
		}
	}
}

// panicOnceDir panics in its first listing and works afterwards.
type panicOnceDir struct {
	*fakeBackend
	calls atomic.Int32
}

func (d *panicOnceDir) Entries(domain string) ([]Entry, error) {
	if d.calls.Add(1) == 1 {
		panic("listing boom")
	}
	return d.fakeBackend.Entries(domain)
}

func TestDirectoryPanicDoesNotWedgeDomain(t *testing.T) {
	ts := startServerWith(t, Settings{}, &panicOnceDir{fakeBackend: newBackend()})
	c := ts.bound(t, "alice@example.org", "alice-pw")
	if _, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=a*)", false); code(err) != ldap.LDAPResultUnavailable {
		t.Fatalf("search during a panicking fill: %v, want unavailable", err)
	}
	// The same connection and a new one both get the listing.
	for _, conn := range []*ldap.Conn{c, ts.bound(t, "bob@example.org", "bob-pw")} {
		sr, err := search(conn, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=a*)", false)
		if err != nil || len(sr.Entries) != 1 {
			t.Fatalf("search after the panic: %v %v", sr, err)
		}
	}
}

// hangDir never returns from Entries until released.
type hangDir struct {
	*fakeBackend
	release chan struct{}
	started chan struct{}
	once    sync.Once
}

func (d *hangDir) Entries(string) ([]Entry, error) {
	d.once.Do(func() { close(d.started) })
	<-d.release
	return nil, nil
}

func TestDirectoryHangAnswersUnavailableAndCloseReturns(t *testing.T) {
	const reqTimeout = 500 * time.Millisecond
	dir := &hangDir{fakeBackend: newBackend(), release: make(chan struct{}), started: make(chan struct{})}
	defer close(dir.release)
	ts := startServerWith(t, Settings{RequestTimeout: reqTimeout}, dir)

	conns := []*ldap.Conn{ts.bound(t, "alice@example.org", "alice-pw"), ts.bound(t, "bob@example.org", "bob-pw")}
	errs := make(chan error, len(conns))
	start := time.Now()
	for _, c := range conns {
		go func() {
			_, err := search(c, "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=a*)", false)
			errs <- err
		}()
	}
	for range conns {
		if err := <-errs; code(err) != ldap.LDAPResultUnavailable {
			t.Fatalf("search during a hanging fill: %v, want unavailable", err)
		}
	}
	// Slack, not a tight bound: well under the 5 minute idle timeout, and
	// not before the configured request timeout.
	if d := time.Since(start); d < reqTimeout || d > reqTimeout+10*time.Second {
		t.Fatalf("answered after %v, request timeout %v", d, reqTimeout)
	}
	<-dir.started

	// A later search starts afresh and is bounded the same way.
	if _, err := search(conns[0], "dc=example,dc=org", ldap.ScopeWholeSubtree, 0, "(mail=b*)", false); code(err) != ldap.LDAPResultUnavailable {
		t.Fatalf("later search: %v, want unavailable", err)
	}

	closed := make(chan error, 1)
	go func() { closed <- ts.srv.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Close did not return while the source hangs")
	}
}
