package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/bongo-project/bongo/internal/auth"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// resetPost posts a form to the reset route, keeping the route context and
// admin identity resetRequest installs.
func resetPost(t *testing.T, h *AdminHandler, userID string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	base := resetRequest(userID)
	r := httptest.NewRequest(http.MethodPost, base.URL.Path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(base.Context())
	w := httptest.NewRecorder()
	h.ResetPassword(w, r)
	return w
}

func TestResetPasswordSetMode(t *testing.T) {
	const userID = "u-set"
	typed := "Typed by admin 1"
	h, _, _, applier := newQuotaTestEnv(t)
	logger, recs, mu := newRecordingLogger()
	h.logger = logger
	old, _ := bcrypt.GenerateFromPassword([]byte("old"), bcrypt.MinCost)
	putStoredProfile(t, applier, userID, &bongov1.UserProfile{
		Email: "s@example.com", PasswordHash: old, SessionGeneration: 1, ClientCertificates: twoCerts(),
	})

	w := resetPost(t, h, userID, url.Values{"mode": {"set"}, "new_password": {typed}, "confirm_password": {typed}})
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Error("Cache-Control is not no-store")
	}
	if strings.Contains(w.Body.String(), typed) || strings.Contains(w.Body.String(), `id="temp-password"`) {
		t.Error("typed password echoed or shown as a generated one")
	}
	after := readStoredProfile(t, h, userID)
	if err := bcrypt.CompareHashAndPassword(after.PasswordHash, []byte(typed)); err != nil {
		t.Errorf("stored hash is not the typed password: %v", err)
	}
	if after.SessionGeneration != 2 || len(after.ClientCertificates) != 0 {
		t.Errorf("generation %d, certificates %d", after.SessionGeneration, len(after.ClientCertificates))
	}
	assertNoLogAtInfoOrAbove(t, recs, mu, typed)
	mu.Lock()
	defer mu.Unlock()
	for _, r := range *recs {
		if strings.Contains(r.text, typed) {
			t.Errorf("log holds the typed password: %s", r.text)
		}
	}
}

func TestResetPasswordRefusals(t *testing.T) {
	long := strings.Repeat("€", 25) // 75 bytes
	tests := []struct {
		name    string
		form    url.Values
		wantMsg string
	}{
		{"mismatch", url.Values{"mode": {"set"}, "new_password": {"abcdefgh1"}, "confirm_password": {"abcdefgh2"}}, "do not match"},
		{"empty confirm", url.Values{"mode": {"set"}, "new_password": {"abcdefgh1"}, "confirm_password": {""}}, "do not match"},
		{"confirm missing", url.Values{"mode": {"set"}, "new_password": {"abcdefgh1"}}, "do not match"},
		{"short", url.Values{"mode": {"set"}, "new_password": {"abc"}, "confirm_password": {"abc"}}, "at least 8"},
		{"over 72 bytes", url.Values{"mode": {"set"}, "new_password": {long}, "confirm_password": {long}}, "72 bytes"},
		{"empty", url.Values{"mode": {"set"}}, "at least 8"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			const userID = "u-refuse"
			h, _, _, applier := newQuotaTestEnv(t)
			old, _ := bcrypt.GenerateFromPassword([]byte("old"), bcrypt.MinCost)
			putStoredProfile(t, applier, userID, &bongov1.UserProfile{Email: "r@example.com", PasswordHash: old, SessionGeneration: 3})

			w := resetPost(t, h, userID, tc.form)
			if w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status %d, want 422", w.Code)
			}
			if !strings.Contains(w.Body.String(), tc.wantMsg) {
				t.Errorf("body lacks %q", tc.wantMsg)
			}
			if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Error("validation failure is cacheable")
			}
			if pw := tc.form.Get("new_password"); pw != "" && strings.Contains(w.Body.String(), pw) {
				t.Error("refused password echoed")
			}
			after := readStoredProfile(t, h, userID)
			if string(after.PasswordHash) != string(old) || after.SessionGeneration != 3 {
				t.Error("a refused password changed the profile")
			}
		})
	}
}

func TestResetPasswordUnsupportedAccountsRefuseBeforeValidation(t *testing.T) {
	tests := []struct {
		name    string
		profile *bongov1.UserProfile
	}{
		{"resource", &bongov1.UserProfile{Email: "room@example.com", Kind: "resource"}},
		{"shared", &bongov1.UserProfile{Email: "shared@example.com", Kind: auth.SharedKind}},
		{"directory", &bongov1.UserProfile{Email: "dir@example.com", AuthSource: auth.AuthSourceLDAP}},
	}
	for _, tc := range tests {
		for _, mode := range []string{"set", "generate"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				h, _, _, applier := newQuotaTestEnv(t)
				putStoredProfile(t, applier, "u-x", tc.profile)
				// A refused password must not change the refusal: still 400.
				w := resetPost(t, h, "u-x", url.Values{"mode": {mode}, "new_password": {"x"}, "confirm_password": {"y"}})
				if w.Code != http.StatusBadRequest {
					t.Errorf("status %d, want 400", w.Code)
				}
			})
		}
	}
}

func TestResetPasswordDomainAdminScopeBothModes(t *testing.T) {
	env := newAdminScopeTestEnv(t)
	for _, mode := range []string{"set", "generate"} {
		w := postToHandler(t, env.h, env.h.ResetPassword, http.MethodPost, "/x",
			url.Values{"mode": {mode}, "new_password": {"long enough pw"}, "confirm_password": {"long enough pw"}},
			map[string]string{"userID": env.d2UserID},
			func(r *http.Request) *http.Request { return withDomainAdmin1(r, env.domainAdmin1ID) })
		if w.Code != http.StatusForbidden && w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 403 or 404", mode, w.Code)
		}
	}
}

func TestGeneratedPasswordPanelIsNotAFlash(t *testing.T) {
	const userID = "u-panel"
	h, _, _, applier := newQuotaTestEnv(t)
	logger, recs, mu := newRecordingLogger()
	h.logger = logger
	old, _ := bcrypt.GenerateFromPassword([]byte("old"), bcrypt.MinCost)
	putStoredProfile(t, applier, userID, &bongov1.UserProfile{Email: "p@example.com", PasswordHash: old})

	w := resetPost(t, h, userID, nil)
	body := w.Body.String()
	m := regexp.MustCompile(`<code id="temp-password"[^>]*>([0-9a-f]{16})</code>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("generated password not shown: %s", body)
	}
	i := strings.Index(body, "password-reveal")
	if i < 0 {
		t.Fatal("no password-reveal panel")
	}
	start := strings.LastIndex(body[:i], "<div")
	end := strings.Index(body[i:], `id="temp-password"`)
	panel := body[start : i+end]
	if regexp.MustCompile(`class="[^"]*\bflash`).MatchString(panel) {
		t.Errorf("panel carries a flash class: %s", panel)
	}
	if !strings.Contains(body[i:], "data-copy-previous") {
		t.Error("no copy button")
	}
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Error("not no-store")
	}
	assertNoLogAtInfoOrAbove(t, recs, mu, m[1])
}

func TestAdminCreateUserPasswordRefusals(t *testing.T) {
	long := strings.Repeat("a", 73)
	tests := []struct {
		name        string
		pw, confirm string
		wantMsg     string
	}{
		{"mismatch", "abcdefgh1", "abcdefgh2", "do not match"},
		{"empty confirm", "abcdefgh1", "", "do not match"},
		{"short", "abc", "abc", "at least 8"},
		{"empty", "", "", "at least 8"},
		{"over 72 bytes", long, long, "72 bytes"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newAdminScopeTestEnv(t)
			w := postToHandler(t, env.h, env.h.CreateUser, http.MethodPost, "/admin/users",
				url.Values{"username": {"fresh"}, "domain": {testDomain1}, "display_name": {"Fresh Name"}, "password": {tc.pw}, "password_confirm": {tc.confirm}},
				nil, func(r *http.Request) *http.Request { return withGlobalAdmin(r, env.globalAdminID) })
			if w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status %d, want 422: %s", w.Code, w.Body.String())
			}
			body := w.Body.String()
			if !strings.Contains(body, tc.wantMsg) {
				t.Errorf("body lacks %q", tc.wantMsg)
			}
			if !strings.Contains(body, "Fresh Name") || !strings.Contains(body, `value="fresh"`) {
				t.Error("form fields were not kept")
			}
			if tc.pw != "" && strings.Contains(body, `value="`+tc.pw) {
				t.Error("password written back into the form")
			}
			if !strings.Contains(body, `autocomplete="new-password"`) || !strings.Contains(body, `name="password_confirm"`) {
				t.Error("form lacks autocomplete or confirmation field")
			}
			var n int
			if err := env.md.System.DB().QueryRow("SELECT COUNT(*) FROM users WHERE username = ?", "fresh@"+testDomain1).Scan(&n); err != nil || n != 0 {
				t.Errorf("user created despite refusal (n=%d, err=%v)", n, err)
			}
		})
	}
}

func TestAdminCreateUserAcceptsConfirmedPassword(t *testing.T) {
	env := newAdminScopeTestEnv(t)
	w := postToHandler(t, env.h, env.h.CreateUser, http.MethodPost, "/admin/users",
		url.Values{"email": {"good@" + testDomain1}, "password": {"a good password"}, "password_confirm": {"a good password"}},
		nil, func(r *http.Request) *http.Request { return withGlobalAdmin(r, env.globalAdminID) })
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
}
