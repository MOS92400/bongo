package agent

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/config"
	"github.com/bongo-project/bongo/internal/store"
)

// Web and IMAP spam reports share one Reporter and so one hourly budget per
// user. The budget is spent over IMAP, then a web report must be refused by
// the same limiter and leave the trained category alone. A second Reporter
// built for either side gives it a fresh budget and the web report trains,
// while every per-package test (each builds its own Reporter) stays green.
func TestSpamReportsShareOneBudgetAcrossWebAndIMAP(t *testing.T) {
	cfg := config.Defaults()
	isolatePorts(t, cfg)
	cfg.Server.Role = "dev"
	cfg.SMTP.Enabled = false
	cfg.POP3.Enabled = false
	cfg.IMAP.Enabled = true
	a := runWiringAgent(t, cfg, testLogger(), nil)

	const password = "pass1234"
	userID, err := auth.CreateUser(a, a.Metadata, "reporter@localhost", "Reporter", password, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Mailboxes.EnsureDefaultMailboxes(userID); err != nil {
		t.Fatal(err)
	}

	c, err := imapclient.DialInsecure(a.IMAP.PlainAddr(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Login("reporter@localhost", password).Wait(); err != nil {
		t.Fatal(err)
	}
	msg := "From: Seller <seller@example.com>\r\nTo: reporter@localhost\r\nSubject: Offer\r\n" +
		"Message-Id: <offer@example.com>\r\n\r\ncheap pills limited offer today\r\n"
	app := c.Append("INBOX", int64(len(msg)), nil)
	if _, err := app.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	appended, err := app.Wait()
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	uid := appended.UID
	msgs, err := a.Mailboxes.ListMessages(userID, "INBOX")
	if err != nil || len(msgs) != 1 {
		t.Fatalf("inbox = %d messages, %v; want 1", len(msgs), err)
	}
	guid := msgs[0].MailGuid
	marker := func() string {
		v, err := a.Store.Get(store.BayesMessageKey(userID, guid))
		if err != nil {
			return ""
		}
		return string(v)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	setKeyword := func(kw string) {
		t.Helper()
		flags := &imap.StoreFlags{Op: imap.StoreFlagsSet, Silent: true, Flags: []imap.Flag{imap.Flag(kw)}}
		if err := c.Store(imap.UIDSetNum(uid), flags, nil).Close(); err != nil {
			t.Fatalf("STORE %s: %v", kw, err)
		}
	}

	// Spend the whole budget over IMAP: each flip reclassifies the message and
	// takes one token. The last flip is ham.
	for i := range trainsPerUserPerHour {
		kw := "$Junk"
		if i%2 == 1 {
			kw = "$NotJunk"
		}
		setKeyword(kw)
	}
	if got := marker(); got != store.BayesHam {
		t.Fatalf("after %d IMAP reports marker = %q, want %q (IMAP reports did not train)", trainsPerUserPerHour, got, store.BayesHam)
	}
	setKeyword("$Junk")
	if got := marker(); got != store.BayesHam {
		t.Fatalf("IMAP report past the budget trained: marker = %q", got)
	}

	// The web report draws on the same budget, so it moves the message but
	// does not train.
	base := "http://127.0.0.1:" + strconv.Itoa(cfg.Web.Port)
	web := loginClient(t, base, "reporter@localhost", password)
	req, err := http.NewRequest(http.MethodPost, base+"/mail/INBOX/"+strconv.FormatUint(uint64(uid), 10)+"/spam", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", base)
	req.Header.Set("HX-Request", "true")
	resp, err := web.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		t.Fatalf("web spam report status = %d", resp.StatusCode)
	}
	if junk, _ := a.Mailboxes.ListMessages(userID, "Junk"); len(junk) != 1 {
		t.Fatalf("Junk holds %d messages after the web report, want 1 (the report did not run)", len(junk))
	}
	if got := marker(); got != store.BayesHam {
		t.Fatalf("web report trained past the shared budget: marker = %q, want %q", got, store.BayesHam)
	}
}
