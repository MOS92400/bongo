package handlers

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/config"
	"github.com/bongo-project/bongo/internal/ldapauth"
	"github.com/bongo-project/bongo/internal/ldapauth/ldaptest"
	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/web/middleware"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

const (
	ldapUserID = "u-ldap"
	ldapMail   = "dora@example.com"
	ldapPass   = "dora-directory-pw"
)

// psLoader lets a PebbleStore serve as the handlers' ProfileLoader.
type psLoader struct{ *store.PebbleStore }

func (p psLoader) GetKey(key []byte) ([]byte, error) { return p.Get(key) }

type ldapEnv struct {
	ps       *store.PebbleStore
	la       *auth.LocalAuth
	apps     *auth.AppPasswords
	security *SecurityHandler
	srv      *ldaptest.Server
}

// newLDAPEnv builds a real LocalAuth over a real directory client talking to
// the in-process fake, a directory account for dora and the security handler
// wired the way the agent wires it.
func newLDAPEnv(t *testing.T, totpOn bool) *ldapEnv {
	t.Helper()
	apps, ps := newAppPasswords(t)
	mm, err := store.NewMetadataManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mm.Close() })

	srv := ldaptest.New(t, []ldaptest.Entry{
		{DN: "cn=svc,dc=example,dc=com", Password: "svc-pw"},
		{DN: "uid=dora,ou=people,dc=example,dc=com", Password: ldapPass, Attrs: map[string][]string{
			"mail": {ldapMail}, "displayName": {"Dora"}, "objectClass": {"person"},
		}},
	})
	dir, err := ldapauth.New(config.LDAPConfig{
		URL: srv.URL, CAFile: srv.CAFile, BindDN: "cn=svc,dc=example,dc=com", BindPassword: "svc-pw",
		UserBase: "ou=people,dc=example,dc=com",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	la := auth.NewLocalAuth(ps, mm)
	la.SetAppPasswords(apps)
	la.SetDirectory(dir, pebbleApplier{ps})

	p := &bongov1.UserProfile{Email: ldapMail, AuthSource: auth.AuthSourceLDAP, PasswordHash: []byte("not-a-bcrypt-hash")}
	if totpOn {
		p.TotpEnabled, p.TotpSecret = true, reauthTOTPSecret
	}
	raw, err := proto.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.Set([]byte("/user/"+ldapUserID+"/profile"), raw); err != nil {
		t.Fatal(err)
	}
	// The users row is what the login looks the address up by.
	if _, err := mm.System.DB().Exec(`INSERT INTO users (id, username, display_name, enabled, created_at, modified_at) VALUES (?, ?, 'Dora', 1, 0, 0)`, ldapUserID, ldapMail); err != nil {
		t.Fatal(err)
	}

	sh := NewSecurityHandler(psLoader{ps}, pebbleApplier{ps}, la, throttleSessionSecret)
	sh.SetAppPasswords(apps)
	sh.SetPasswordVerifier(la)
	return &ldapEnv{ps: ps, la: la, apps: apps, security: sh, srv: srv}
}

func (e *ldapEnv) post(h http.HandlerFunc, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/settings/security", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = throttleTestIP
	req = req.WithContext(middleware.WithUserContext(req.Context(), ldapUserID, ldapMail))
	rr := httptest.NewRecorder()
	h(rr, req)
	return rr
}

func (e *ldapEnv) profile(t *testing.T) *bongov1.UserProfile {
	t.Helper()
	raw, err := e.ps.Get([]byte("/user/" + ldapUserID + "/profile"))
	if err != nil {
		t.Fatal(err)
	}
	var p bongov1.UserProfile
	if err := proto.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestChangePasswordRefusedForDirectoryAccount(t *testing.T) {
	e := newLDAPEnv(t, false)
	before := e.profile(t)
	rr := e.post(e.security.ChangePassword, url.Values{
		"current_password": {ldapPass}, "new_password": {"brand-new-pass"}, "confirm_password": {"brand-new-pass"},
	})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "managed by your directory") {
		t.Fatalf("body: %q", rr.Body.String())
	}
	if !proto.Equal(before, e.profile(t)) {
		t.Fatal("the profile was written")
	}
	// No bind was attempted for it: the refusal comes first.
	for _, o := range e.srv.Ops() {
		if strings.HasPrefix(o, "bind:uid=") {
			t.Fatalf("user bind on a refused change: %s", o)
		}
	}
}

// failFirstLoader fails the first n profile reads, then serves the store.
type failFirstLoader struct {
	psLoader
	n int
}

func (l *failFirstLoader) GetKey(key []byte) ([]byte, error) {
	if l.n > 0 {
		l.n--
		return nil, errors.New("read failed")
	}
	return l.psLoader.GetKey(key)
}

// The refusal holds on the profile re-read under the lock, so a failed first
// read does not let a local hash be set on a directory account.
func TestChangePasswordRefusedForDirectoryAccountWhenFirstReadFails(t *testing.T) {
	e := newLDAPEnv(t, false)
	e.security.profiles = &failFirstLoader{psLoader: psLoader{e.ps}, n: 1}
	before := e.profile(t)
	rr := e.post(e.security.ChangePassword, url.Values{
		"current_password": {ldapPass}, "new_password": {"brand-new-pass"}, "confirm_password": {"brand-new-pass"},
	})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403 (Location %q)", rr.Code, rr.Header().Get("Location"))
	}
	if !proto.Equal(before, e.profile(t)) {
		t.Fatal("the profile was written")
	}
}

func TestLoginDirectoryAccountWithTwoFactor(t *testing.T) {
	e := newLDAPEnv(t, true)
	h := NewAuthHandler(e.la, throttleSessionSecret)
	h.SetProfileLoader(psLoader{e.ps})
	h.SetRaftApplier(pebbleApplier{e.ps})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", h.Login)
	mux.HandleFunc("POST /login/2fa", h.TwoFactorVerify)

	pendingFor := func(t *testing.T, password string) *http.Cookie {
		t.Helper()
		rr := postForm(mux, "/login", loginForm(ldapMail, password))
		pc := cookieByName(rr, "bongo_2fa_pending")
		if pc != nil && rr.Header().Get("Location") != "/login/2fa" {
			t.Fatalf("pending cookie with Location %q", rr.Header().Get("Location"))
		}
		return pc
	}
	noSession := func(t *testing.T, rr *httptest.ResponseRecorder) {
		t.Helper()
		for _, c := range rr.Result().Cookies() {
			if c.Value != "" && !strings.Contains(c.Name, "pending") {
				t.Fatalf("session cookie %s set", c.Name)
			}
		}
	}

	t.Run("wrong directory password", func(t *testing.T) {
		if pc := pendingFor(t, "wrong"); pc != nil {
			t.Fatal("a wrong directory password reached the second factor")
		}
	})
	t.Run("right password, wrong code", func(t *testing.T) {
		pc := pendingFor(t, ldapPass)
		if pc == nil {
			t.Fatal("no pending cookie after the directory password")
		}
		wrong := "000000"
		if wrong == totpNow(t) {
			wrong = "111111"
		}
		rr := postForm(mux, "/login/2fa", url.Values{"code": {wrong}}, pc)
		noSession(t, rr)
		if loc := rr.Header().Get("Location"); loc == "/summary" {
			t.Fatalf("wrong code redirected to %q", loc)
		}
	})
	t.Run("right password, right code", func(t *testing.T) {
		pc := pendingFor(t, ldapPass)
		if pc == nil {
			t.Fatal("no pending cookie after the directory password")
		}
		rr := postForm(mux, "/login/2fa", url.Values{"code": {totpNow(t)}}, pc)
		if rr.Header().Get("Location") != "/summary" {
			t.Fatalf("2FA = %d %q", rr.Code, rr.Header().Get("Location"))
		}
		if got := sessionEmail(t, rr); got != ldapMail {
			t.Fatalf("session email = %q", got)
		}
	})
}

func TestSecurityPageHidesPasswordFormForDirectoryAccount(t *testing.T) {
	e := newLDAPEnv(t, false)
	req := httptest.NewRequest(http.MethodGet, "/settings/security", nil)
	req = req.WithContext(middleware.WithUserContext(req.Context(), ldapUserID, ldapMail))
	rr := httptest.NewRecorder()
	e.security.SecuritySettings(rr, req)
	body := rr.Body.String()
	if rr.Code != http.StatusOK || strings.Contains(body, `action="/settings/security/password"`) {
		t.Fatalf("status %d, password form present: %v", rr.Code, strings.Contains(body, "/settings/security/password"))
	}
	if !strings.Contains(strings.ToLower(body), "managed by your directory") {
		t.Fatal("no note that the directory manages the password")
	}
}

func TestReauthenticationThroughTheDirectory(t *testing.T) {
	t.Run("app password", func(t *testing.T) {
		e := newLDAPEnv(t, false)
		if rr := e.post(e.security.CreateAppPassword, url.Values{"label": {"phone"}, "password": {"wrong"}}); strings.Contains(rr.Body.String(), "id=\"new-app-password\"") {
			t.Fatal("wrong directory password created an app password")
		}
		if n, _ := e.apps.List(ldapUserID); len(n) != 0 {
			t.Fatalf("%d app passwords after a wrong password", len(n))
		}
		rr := e.post(e.security.CreateAppPassword, url.Values{"label": {"phone"}, "password": {ldapPass}})
		if rr.Code != http.StatusOK && rr.Code != http.StatusSeeOther {
			t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
		}
		if n, _ := e.apps.List(ldapUserID); len(n) != 1 {
			t.Fatalf("%d app passwords, want 1", len(n))
		}
	})
	t.Run("second factor", func(t *testing.T) {
		e := newLDAPEnv(t, true)
		if rr := e.post(e.security.DisableTOTP, url.Values{"password": {"wrong"}, "totp_code": {totpNow(t)}}); rr.Code != http.StatusSeeOther {
			t.Fatalf("wrong password: %d", rr.Code)
		}
		if !e.profile(t).TotpEnabled {
			t.Fatal("2FA disabled with a wrong password")
		}
		e.post(e.security.DisableTOTP, url.Values{"password": {ldapPass}, "totp_code": {totpNow(t)}})
		if e.profile(t).TotpEnabled {
			t.Fatal("the directory password did not authorise disabling 2FA")
		}
	})
	t.Run("fails closed without a verifier", func(t *testing.T) {
		e := newLDAPEnv(t, false)
		e.security.SetPasswordVerifier(nil)
		e.post(e.security.CreateAppPassword, url.Values{"label": {"phone"}, "password": {ldapPass}})
		if n, _ := e.apps.List(ldapUserID); len(n) != 0 {
			t.Fatal("a directory account re-authenticated against its random local hash")
		}
	})
}

// staticDirectory stands in for *auth.LocalAuth on the admin pages.
type staticDirectory struct{ has, adminManaged bool }

func (d staticDirectory) HasDirectory() bool            { return d.has }
func (d staticDirectory) AdminManagedByDirectory() bool { return d.adminManaged }

func newLDAPAdmin(t *testing.T, dir DirectoryInfo) (*AdminHandler, *directApplierTags) {
	t.Helper()
	h, ps, _, applier := newQuotaTestEnv(t)
	h.SetDirectory(dir)
	adminPebble[h] = ps
	return h, applier
}

// adminPebble maps a test handler to its Pebble store, for scans the handler
// itself does not expose.
var adminPebble = map[*AdminHandler]*store.PebbleStore{}

func userIDByEmail(t *testing.T, h *AdminHandler, email string) string {
	t.Helper()
	it, err := adminPebble[h].PrefixScan([]byte("/user/"))
	if err != nil {
		t.Fatal(err)
	}
	defer it.Close()
	for it.Next() {
		k := string(it.Key())
		if !strings.HasSuffix(k, "/profile") {
			continue
		}
		v, _ := it.Value()
		var p bongov1.UserProfile
		if proto.Unmarshal(v, &p) == nil && p.Email == email {
			return strings.TrimSuffix(strings.TrimPrefix(k, "/user/"), "/profile")
		}
	}
	t.Fatalf("no profile for %s", email)
	return ""
}

func adminPost(h http.HandlerFunc, path string, form url.Values, params map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := middleware.WithUserContext(req.Context(), "admin-id", "admin@example.com")
	ctx = middleware.WithAdminScopeContext(ctx, globalAdminScope())
	req = req.WithContext(ctx)
	for k, v := range params {
		req = withChiParam(req, k, v)
	}
	rr := httptest.NewRecorder()
	h(rr, req)
	return rr
}

func TestAdminResetPasswordRefusedForDirectoryAccount(t *testing.T) {
	h, applier := newLDAPAdmin(t, staticDirectory{has: true})
	putStoredProfile(t, applier, "u-dir", &bongov1.UserProfile{Email: "dir@example.com", AuthSource: auth.AuthSourceLDAP, PasswordHash: []byte("x")})
	before := readStoredProfile(t, h, "u-dir")

	w := httptest.NewRecorder()
	h.ResetPassword(w, resetRequest("u-dir"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", w.Code)
	}
	if !proto.Equal(before, readStoredProfile(t, h, "u-dir")) {
		t.Fatal("the profile was written")
	}
}

func TestAdminUserFormForDirectoryAccount(t *testing.T) {
	h, applier := newLDAPAdmin(t, staticDirectory{has: true, adminManaged: true})
	putStoredProfile(t, applier, "u-dir", &bongov1.UserProfile{Email: "dir@example.com", AuthSource: auth.AuthSourceLDAP, PasswordHash: []byte("x"), IsAdmin: true})
	req := withChiParam(httptest.NewRequest(http.MethodGet, "/admin/users/u-dir", nil), "userID", "u-dir")
	ctx := middleware.WithUserContext(req.Context(), "admin-id", "admin@example.com")
	req = req.WithContext(middleware.WithAdminScopeContext(ctx, globalAdminScope()))
	rr := httptest.NewRecorder()
	h.ShowUser(rr, req)
	body := rr.Body.String()
	if strings.Contains(body, "/reset-password") {
		t.Error("reset-password button shown for a directory account")
	}
	if !strings.Contains(body, "disabled") || !strings.Contains(body, "Set by the administrator group") {
		t.Error("admin checkbox is not locked with a note")
	}
}

func TestAdminIsAdminToggleRefusedWithAdminGroup(t *testing.T) {
	tests := []struct {
		name     string
		dir      staticDirectory
		source   string
		form     url.Values
		wantCode int
		wantAdm  bool
	}{
		{"directory account, admin group, grant", staticDirectory{has: true, adminManaged: true}, auth.AuthSourceLDAP,
			url.Values{"display_name": {"X"}, "is_admin": {"1"}}, http.StatusUnprocessableEntity, false},
		{"directory account, admin group, no change", staticDirectory{has: true, adminManaged: true}, auth.AuthSourceLDAP,
			url.Values{"display_name": {"X"}}, http.StatusSeeOther, false},
		{"directory account, no admin group, local flag", staticDirectory{has: true}, auth.AuthSourceLDAP,
			url.Values{"display_name": {"X"}, "is_admin": {"1"}}, http.StatusSeeOther, true},
		{"local account, admin group configured", staticDirectory{has: true, adminManaged: true}, "",
			url.Values{"display_name": {"X"}, "is_admin": {"1"}}, http.StatusSeeOther, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, applier := newLDAPAdmin(t, tt.dir)
			putStoredProfile(t, applier, "u-1", &bongov1.UserProfile{Email: "one@example.com", AuthSource: tt.source, PasswordHash: []byte("x")})
			rr := adminPost(h.UpdateUser, "/admin/users/u-1", tt.form, map[string]string{"userID": "u-1"})
			if rr.Code != tt.wantCode {
				t.Fatalf("status %d (%s), want %d", rr.Code, rr.Body.String(), tt.wantCode)
			}
			if got := readStoredProfile(t, h, "u-1").IsAdmin; got != tt.wantAdm {
				t.Fatalf("IsAdmin = %v, want %v", got, tt.wantAdm)
			}
		})
	}
}

func TestAdminCreateDirectoryAccount(t *testing.T) {
	t.Run("directory configured", func(t *testing.T) {
		h, _ := newLDAPAdmin(t, staticDirectory{has: true})
		rr := adminPost(h.CreateUser, "/admin/users", url.Values{
			"email": {"new@example.com"}, "display_name": {"New"}, "auth_source": {"ldap"},
		}, nil)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
		}
		id := userIDByEmail(t, h, "new@example.com")
		p := readStoredProfile(t, h, id)
		if p.AuthSource != auth.AuthSourceLDAP || len(p.PasswordHash) == 0 {
			t.Fatalf("profile = %+v", p)
		}
		if raw, err := adminPebble[h].Get([]byte("/system/address/new@example.com")); err != nil || len(raw) == 0 {
			t.Fatalf("no address record: %v", err)
		}
	})
	t.Run("no directory", func(t *testing.T) {
		h, _ := newLDAPAdmin(t, nil)
		rr := adminPost(h.CreateUser, "/admin/users", url.Values{
			"email": {"new@example.com"}, "display_name": {"New"}, "auth_source": {"ldap"},
		}, nil)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status %d, want 400", rr.Code)
		}
	})
	t.Run("local still needs a password", func(t *testing.T) {
		h, _ := newLDAPAdmin(t, staticDirectory{has: true})
		rr := adminPost(h.CreateUser, "/admin/users", url.Values{"email": {"new@example.com"}}, nil)
		if rr.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status %d, want 422", rr.Code)
		}
	})
}

func TestAdminNewUserFormOffersAuthenticationOnlyWithDirectory(t *testing.T) {
	for _, tt := range []struct {
		name string
		dir  DirectoryInfo
		want bool
	}{
		{"directory", staticDirectory{has: true}, true},
		{"none", nil, false},
		{"configured but off", staticDirectory{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newLDAPAdmin(t, tt.dir)
			req := httptest.NewRequest(http.MethodGet, "/admin/users/new", nil)
			ctx := middleware.WithUserContext(req.Context(), "admin-id", "admin@example.com")
			req = req.WithContext(middleware.WithAdminScopeContext(ctx, globalAdminScope()))
			rr := httptest.NewRecorder()
			h.NewUserForm(rr, req)
			if got := strings.Contains(rr.Body.String(), `name="auth_source"`); got != tt.want {
				t.Fatalf("auth_source select present = %v, want %v", got, tt.want)
			}
		})
	}
}
