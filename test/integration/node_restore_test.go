//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	smtplib "net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/bongo-project/bongo/internal/agent"
	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/cluster"
	"github.com/bongo-project/bongo/internal/config"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// nodeRestoreSecret and nodeRestoreName are what the runbook (docs/node-restore.md)
// says a restored node must keep: server.name is the Raft node ID and
// web.session_secret signs sessions and control requests.
const (
	nodeRestoreSecret = "node-restore-test-secret-0123456789"
	nodeRestoreName   = "node-restore-node"
)

func nodeRestoreConfig(t *testing.T, dataDir string) *config.Config {
	t.Helper()
	return nodeRestoreConfigRaft(t, dataDir, t.TempDir())
}

// nodeRestoreConfigRaft is nodeRestoreConfig with the Raft data directory
// chosen by the caller: a restore starts on an empty one, an upgrade reuses the
// directory the old binary wrote.
func nodeRestoreConfigRaft(t *testing.T, dataDir, raftDir string) *config.Config {
	t.Helper()
	cfg := config.Defaults()
	cfg.Web.SessionSecret = nodeRestoreSecret
	cfg.Server.Role = "server"
	cfg.Server.Name = nodeRestoreName
	cfg.Server.BindAddr = "127.0.0.1"
	cfg.Server.AdvertiseAddr = "127.0.0.1"
	cfg.Web.PlainHTTP = true
	cfg.Storage.DataDir = dataDir
	cfg.Cluster.Raft.DataDir = raftDir
	cfg.Cluster.Gossip.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAA=="
	cfg.SMTP.Enabled = true
	cfg.IMAP.Enabled = true
	sharedAssignFreePorts(t, cfg)
	return cfg
}

// stopNode cancels the node and waits for Run to return, so the Pebble lock is
// released and the clean-shutdown marker is written before anything is copied.
func stopNode(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Logf("agent Run returned: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("agent Run did not return within 30s of cancel; goroutines:\n%s", goroutineDump())
	}
}

func runTar(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("tar", args...).CombinedOutput(); err != nil { // #nosec G204 G702 -- fixed binary, test-owned paths
		t.Fatalf("tar %v: %v\n%s", args, err, out)
	}
}

// A server-role node refuses IMAP AUTH in the clear, so the test uses the
// implicit-TLS port with the self-signed certificate.
func tlsAddr(cfg *config.Config) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.IMAP.PortTLS))
}

func dialIMAPS(addr string) (*imapclient.Client, error) {
	return imapclient.DialTLS(addr, &imapclient.Options{TLSConfig: &tls.Config{InsecureSkipVerify: true}}) // #nosec G402 -- loopback test with the self-signed certificate
}

type imapMsgState struct {
	body  string
	flags []string
}

// imapState reads every folder of an account: folder -> Message-ID -> bytes
// and sorted flags (\Recent is session state and left out).
func imapState(t *testing.T, addr, user, pass string) map[string]map[string]imapMsgState {
	t.Helper()
	c, err := dialIMAPS(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Login(user, pass).Wait(); err != nil {
		t.Fatalf("IMAP login %s: %v", user, err)
	}
	boxes, err := c.List("", "*", nil).Collect()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]imapMsgState{}
	for _, mb := range boxes {
		sel, err := c.Select(mb.Mailbox, nil).Wait()
		if err != nil {
			t.Fatalf("SELECT %q: %v", mb.Mailbox, err)
		}
		msgs := map[string]imapMsgState{}
		if sel.NumMessages > 0 {
			section := &imap.FetchItemBodySection{Peek: true}
			res, err := c.Fetch(imap.SeqSet{{Start: 1, Stop: 0}}, &imap.FetchOptions{Flags: true, BodySection: []*imap.FetchItemBodySection{section}}).Collect()
			if err != nil {
				t.Fatalf("FETCH %q: %v", mb.Mailbox, err)
			}
			for _, m := range res {
				body := string(m.FindBodySection(section))
				match := messageIDHeader.FindStringSubmatch(body)
				if match == nil {
					t.Fatalf("%q: a message has no Message-ID", mb.Mailbox)
				}
				var flags []string
				for _, f := range m.Flags {
					if f != imap.Flag(`\Recent`) {
						flags = append(flags, string(f))
					}
				}
				slices.Sort(flags)
				msgs[match[1]] = imapMsgState{body: body, flags: flags}
			}
		}
		out[mb.Mailbox] = msgs
	}
	return out
}

func davGet(t *testing.T, url, user, pass string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.SetBasicAuth(user, pass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", url, resp.StatusCode)
	}
	return string(b)
}

func davPut(t *testing.T, url, user, pass, contentType, body string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, url, strings.NewReader(body))
	req.SetBasicAuth(user, pass)
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("PUT %s: %d %s", url, resp.StatusCode, b)
	}
}

// webPage returns a signed-in page and fails unless it answers 200.
func webPage(t *testing.T, c *http.Client, url string) string {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", url, resp.StatusCode)
	}
	return string(b)
}

// assertIMAPStateEqual compares two imapState results: same folders, counts,
// bytes and flags.
func assertIMAPStateEqual(t *testing.T, user string, got, want map[string]map[string]imapMsgState) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %d folders, want %d", user, len(got), len(want))
	}
	for folder, wantMsgs := range want {
		if len(got[folder]) != len(wantMsgs) {
			t.Errorf("%s/%s: %d messages, want %d", user, folder, len(got[folder]), len(wantMsgs))
		}
		for id, w := range wantMsgs {
			g := got[folder][id]
			if g.body != w.body {
				t.Errorf("%s/%s %s: bytes differ", user, folder, id)
			}
			if !slices.Equal(g.flags, w.flags) {
				t.Errorf("%s/%s %s: flags %v, want %v", user, folder, id, g.flags, w.flags)
			}
		}
	}
}

// TestNodeRestoreEndToEnd is the test behind docs/node-restore.md. It seeds a
// node (two accounts, mail in several folders with flags, a calendar event, a
// contact, an accepted calendar share and a web-editable setting), stops it,
// copies its data directory with tar, deletes the original and starts a second
// node on empty directories, new ports and the extracted copy. Everything is
// then read back over IMAP, CalDAV, CardDAV and the web. A second restore of
// the same archive leaves out the derived indexes and the clean-shutdown
// marker, to prove the start rebuilds them.
func TestNodeRestoreEndToEnd(t *testing.T) {
	const (
		alice, alicePass = "alice@localhost", "alice-pass-1"
		bob, bobPass     = "bob@localhost", "bob-pass-1"
	)
	dir1 := t.TempDir()
	cfg1 := nodeRestoreConfig(t, dir1)
	a, cancel, done := sharedStartAgent(t, cfg1)

	aliceID, err := auth.CreateUser(a, a.Metadata, alice, "Alice", alicePass, false)
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := auth.CreateUser(a, a.Metadata, bob, "Bob", bobPass, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{aliceID, bobID} {
		if err := a.Mailboxes.EnsureDefaultMailboxes(id); err != nil {
			t.Fatal(err)
		}
	}

	msg := func(to string, n int) string {
		return fmt.Sprintf("From: sender@localhost\r\nTo: %s\r\nSubject: node restore %s %d\r\nMessage-Id: <nr-%s-%d@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nbody %d\r\n",
			to, to, n, strings.Split(to, "@")[0], n, n)
	}
	seedMail := func(user, pass string) {
		for i := 1; i <= 2; i++ {
			if err := smtplib.SendMail(a.SMTP.MXAddr(), nil, "sender@localhost", []string{user}, []byte(msg(user, i))); err != nil {
				t.Fatal(err)
			}
		}
		c, err := dialIMAPS(tlsAddr(cfg1))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.Login(user, pass).Wait(); err != nil {
			t.Fatal(err)
		}
		imapWaitCount(t, c, "INBOX", 2)
		for _, f := range []string{"Projects", "Receipts"} {
			if err := c.Create(f, nil).Wait(); err != nil {
				t.Fatal(err)
			}
		}
		appendTo := func(folder string, n int, flags ...imap.Flag) {
			m := msg(user, n)
			ap := c.Append(folder, int64(len(m)), &imap.AppendOptions{Flags: flags})
			if _, err := ap.Write([]byte(m)); err != nil {
				t.Fatal(err)
			}
			if err := ap.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := ap.Wait(); err != nil {
				t.Fatal(err)
			}
		}
		appendTo("Projects", 3, imap.FlagSeen, imap.FlagFlagged)
		appendTo("Projects", 4, imap.Flag("$restoretest"))
		appendTo("Receipts", 5, imap.FlagSeen, imap.FlagAnswered)
		// Flag the first INBOX message too.
		if _, err := c.Select("INBOX", nil).Wait(); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Store(imap.SeqSetNum(1), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagSeen, imap.FlagFlagged}, Silent: true}, nil).Collect(); err != nil {
			t.Fatal(err)
		}
	}
	seedMail(alice, alicePass)
	seedMail(bob, bobPass)

	base1 := "http://127.0.0.1:" + strconv.Itoa(cfg1.Web.Port)
	day := time.Now().UTC().Format("20060102")
	event := func(uid, summary string) string {
		return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//Test//EN\r\nBEGIN:VEVENT\r\nUID:" + uid +
			"\r\nSUMMARY:" + summary + "\r\nDTSTART:" + day + "T120000Z\r\nDTEND:" + day + "T130000Z\r\nDTSTAMP:" + day + "T000000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	}
	if _, err := a.Calendars.EnsureDefault(aliceID); err != nil {
		t.Fatal(err)
	}
	teamCal, err := a.Calendars.Create(aliceID, &bongov1.Calendar{Name: "Team"})
	if err != nil {
		t.Fatal(err)
	}
	ownURL := fmt.Sprintf("%s/caldav/%s/calendars/default/own-event.ics", base1, aliceID)
	teamURL := fmt.Sprintf("%s/caldav/%s/calendars/%s/team-event.ics", base1, aliceID, teamCal)
	davPut(t, ownURL, alice, alicePass, "text/calendar", event("own-event", "Restore Own Event"))
	davPut(t, teamURL, alice, alicePass, "text/calendar", event("team-event", "Restore Shared Event"))
	cardURL := fmt.Sprintf("%s/carddav/%s/addressbooks/default/restore-contact.vcf", base1, aliceID)
	davPut(t, cardURL, alice, alicePass, "text/vcard", "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Restore Contact\r\nEMAIL:restore-contact@example.com\r\nEND:VCARD\r\n")

	// User grants start pending; Bob accepts, which is what makes it effective.
	now := time.Now()
	if err := a.ACL.SetCalendarGrant(aliceID, teamCal, bobID, store.GrantLevelRead, store.GrantStatePending, aliceID, now); err != nil {
		t.Fatal(err)
	}
	if err := a.ACL.AcceptCalendarGrant(aliceID, teamCal, bobID, now); err != nil {
		t.Fatal(err)
	}

	// A web-editable setting, kept out of the config file so the store value is
	// the one in effect.
	if err := a.SettingsService().Save(store.SettingsAreaGreylisting, "restore-admin", map[string]string{"delay": "7m"}, nil); err != nil {
		t.Fatal(err)
	}

	// Record what the protocols serve before the copy.
	wantIMAP := map[string]map[string]map[string]imapMsgState{
		alice: imapState(t, tlsAddr(cfg1), alice, alicePass),
		bob:   imapState(t, tlsAddr(cfg1), bob, bobPass),
	}
	for user, folders := range wantIMAP {
		for _, f := range []string{"INBOX", "Projects", "Receipts"} {
			if len(folders[f]) == 0 {
				t.Fatalf("seed: %s has nothing in %s", user, f)
			}
		}
	}
	wantOwnICS := davGet(t, ownURL, alice, alicePass)
	wantTeamICS := davGet(t, teamURL, alice, alicePass)
	wantVCard := davGet(t, cardURL, alice, alicePass)
	delayOf := func(a *agent.Agent) string {
		fields, err := a.SettingsService().Effective(store.SettingsAreaGreylisting)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fields {
			if f.Key == "delay" {
				if !f.FromStore {
					t.Fatalf("greylisting delay is not from the store: %+v", f)
				}
				return f.Value
			}
		}
		t.Fatal("no greylisting delay field")
		return ""
	}
	if got := delayOf(a); got != "7m" {
		t.Fatalf("seed: delay = %q", got)
	}

	// Runbook steps 1 and 2: stop the node cleanly and archive its data directory.
	stopNode(t, cancel, done)
	if _, ok, err := cluster.ReadDerivedIndexMarker(dir1); err != nil || !ok {
		t.Fatalf("clean shutdown marker: present=%v err=%v", ok, err)
	}
	archive := filepath.Join(t.TempDir(), "bongo-data.tgz")
	runTar(t, "czf", archive, "-C", dir1, ".")
	if err := os.Chmod(archive, 0o600); err != nil {
		t.Fatal(err)
	}
	// Node 2 must not be able to read node 1's paths.
	if err := os.RemoveAll(dir1); err != nil {
		t.Fatal(err)
	}

	for _, variant := range []struct {
		name        string
		dropIndexes bool
		keepMarker  bool // with dropIndexes: leave the marker in place
	}{
		{name: "whole data directory"},
		{name: "indexes and marker left out", dropIndexes: true},
		{name: "indexes left out, marker kept", dropIndexes: true, keepMarker: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			// Runbook step 3: extract into an empty directory.
			dir2 := filepath.Join(t.TempDir(), "data")
			if err := os.Mkdir(dir2, 0o700); err != nil {
				t.Fatal(err)
			}
			runTar(t, "xzpf", archive, "-C", dir2)
			if variant.dropIndexes {
				names := []string{"metadata", "search"}
				if !variant.keepMarker {
					names = append(names, cluster.DerivedIndexMarkerName)
				}
				for _, name := range names {
					if err := os.RemoveAll(filepath.Join(dir2, name)); err != nil {
						t.Fatal(err)
					}
				}
			}

			// Runbook step 4 and 5: same server.name and secret, new ports, start.
			cfg2 := nodeRestoreConfig(t, dir2)
			logs := &lockedBuffer{}
			logger := slog.New(slog.NewTextHandler(io.MultiWriter(os.Stderr, logs), &slog.HandlerOptions{Level: slog.LevelInfo}))
			b, cancel2, done2 := sharedStartAgentWith(t, cfg2, logger, nil)
			defer stopNode(t, cancel2, done2)
			// Runbook step 6: the start log says whether the indexes were kept
			// or rebuilt from Pebble and the blobs.
			if variant.dropIndexes {
				if !strings.Contains(logs.String(), "fsm: derived indexes rebuilt") || !strings.Contains(logs.String(), "mails=10") {
					t.Errorf("restore without indexes did not log a rebuild of 10 mails")
				}
			} else if !strings.Contains(logs.String(), "derived indexes complete, skipping rebuild") {
				t.Errorf("restore of the whole data directory did not keep the indexes")
			}
			base2 := "http://127.0.0.1:" + strconv.Itoa(cfg2.Web.Port)

			// IMAP: same folders, counts, flags and bytes, with the original passwords.
			for user, pass := range map[string]string{alice: alicePass, bob: bobPass} {
				assertIMAPStateEqual(t, user, imapState(t, tlsAddr(cfg2), user, pass), wantIMAP[user])
			}

			// CalDAV and CardDAV: the same objects.
			gotBase := func(u string) string { return strings.Replace(u, base1, base2, 1) }
			if got := davGet(t, gotBase(ownURL), alice, alicePass); got != wantOwnICS {
				t.Errorf("own event differs:\n%s\nwant\n%s", got, wantOwnICS)
			}
			if got := davGet(t, gotBase(teamURL), alice, alicePass); got != wantTeamICS {
				t.Errorf("team event differs")
			}
			if got := davGet(t, gotBase(cardURL), alice, alicePass); got != wantVCard {
				t.Errorf("vCard differs:\n%s\nwant\n%s", got, wantVCard)
			}

			// The web: signed-in pages show the restored items.
			now := time.Now().UTC()
			month := fmt.Sprintf("%s/calendar/%d/%d", base2, now.Year(), int(now.Month()))
			aliceWeb := loginAs(t, base2, alice, alicePass)
			if page := webPage(t, aliceWeb, base2+"/mail/INBOX"); !strings.Contains(page, "node restore alice@localhost 1") {
				t.Error("alice's INBOX page does not list the restored mail")
			}
			if page := webPage(t, aliceWeb, base2+"/mail/Projects"); !strings.Contains(page, "node restore alice@localhost 3") {
				t.Error("alice's Projects page does not list the restored mail")
			}
			if page := webPage(t, aliceWeb, month); !strings.Contains(page, "Restore Own Event") {
				t.Error("alice's calendar does not show her event")
			}
			if page := webPage(t, aliceWeb, base2+"/contacts"); !strings.Contains(page, "Restore Contact") {
				t.Error("alice's contacts page does not show the contact")
			}
			bobWeb := loginAs(t, base2, bob, bobPass)
			if page := webPage(t, bobWeb, base2+"/mail/INBOX"); !strings.Contains(page, "node restore bob@localhost 1") {
				t.Error("bob's INBOX page does not list the restored mail")
			}
			page := webPage(t, bobWeb, month)
			if !strings.Contains(page, "Restore Shared Event") {
				t.Error("bob does not see the event of the calendar alice shared with him")
			}
			if strings.Contains(page, "Restore Own Event") {
				t.Error("bob sees an event of alice's that was not shared")
			}

			// The grant came back accepted, and so did the web-editable setting.
			g, err := b.ACL.GetCalendarGrant(aliceID, teamCal, bobID)
			if err != nil || g == nil || g.State != store.GrantStateAccepted {
				t.Errorf("restored grant = %+v, %v; want accepted", g, err)
			}
			if got := delayOf(b); got != "7m" {
				t.Errorf("restored greylisting delay = %q, want 7m", got)
			}
		})
	}
}

// lockedBuffer is a bytes.Buffer safe for the agent's concurrent log writes.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
