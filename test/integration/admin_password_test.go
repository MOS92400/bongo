//go:build integration

package integration

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/bongo-project/bongo/internal/config"
)

// A password the admin typed on the reset form is the one the user signs in
// with over the web and IMAP, and the old one stops working.
func TestAdminTypedPasswordResetLogsInOverWebAndIMAP(t *testing.T) {
	cfg := config.Defaults()
	cfg.Server.Role = "dev"
	cfg.Server.BindAddr = "127.0.0.1"
	sharedAssignFreePorts(t, cfg)
	cfg.SMTP.Enabled = true
	cfg.IMAP.Enabled = true
	a, cancel, _ := sharedStartAgent(t, cfg)
	defer cancel()
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", cfg.Web.Port)

	const (
		email    = "typedreset@localhost"
		oldPass  = "old-password-1"
		typed    = "Typed by the admin 42"
		tooShort = "short"
	)
	userID := createPOP3User(t, a, email, oldPass)
	admin := loginAs(t, baseURL, "admin@localhost", "admin")
	reset := func(form url.Values) (int, string) {
		resp, err := admin.PostForm(baseURL+"/admin/users/"+userID+"/reset-password", form)
		if err != nil {
			t.Fatalf("reset: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, body := reset(url.Values{"mode": {"set"}, "new_password": {tooShort}, "confirm_password": {tooShort}}); code != http.StatusUnprocessableEntity || !strings.Contains(body, "at least 8 characters") {
		t.Fatalf("short reset = %d, want 422 with a message", code)
	}
	code, body := reset(url.Values{"mode": {"set"}, "new_password": {typed}, "confirm_password": {typed}})
	if code != http.StatusOK {
		t.Fatalf("typed reset = %d", code)
	}
	if strings.Contains(body, typed) {
		t.Error("typed password echoed in the response")
	}

	// Web: the typed password signs in, the old one does not.
	if c := loginAs(t, baseURL, email, typed); c == nil {
		t.Fatal("no client")
	}
	// A failed login sets no session, so a signed-in page still sends the client to the
	// login page whatever shape the login response takes.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	nr := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := nr.PostForm(baseURL+"/login", url.Values{"email": {email}, "password": {oldPass}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = nr.Get(baseURL + "/settings/security")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || !strings.Contains(loc, "/login") {
		t.Errorf("old password still signs in over the web: /settings/security = %d %q", resp.StatusCode, loc)
	}

	// IMAP.
	c, err := imapclient.DialInsecure(a.IMAP.PlainAddr(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Login(email, typed).Wait(); err != nil {
		t.Fatalf("IMAP login with the typed password: %v", err)
	}
	c2, err := imapclient.DialInsecure(a.IMAP.PlainAddr(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if err := c2.Login(email, oldPass).Wait(); err == nil {
		t.Error("IMAP login with the old password succeeded")
	}
}
