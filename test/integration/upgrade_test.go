//go:build integration

package integration

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	smtplib "net/smtp"

	"github.com/emersion/go-imap/v2"

	"github.com/bongo-project/bongo/internal/agent"
	"github.com/bongo-project/bongo/internal/cluster"
	"github.com/bongo-project/bongo/internal/config"
	"github.com/bongo-project/bongo/internal/settings"
	"github.com/bongo-project/bongo/internal/store"
)

// upgradeFromTag is the oldest release the upgrade path is promised from
// (docs/compatibility.md, "Upgrade path").
const upgradeFromTag = "v0.17.0"

// upgradeMarkers is every one-time migration marker in the code. All of them
// were added in v0.17.0 or earlier, so the old binary writes them on its first
// boot and the upgrade must keep them. (tasks-calendar-v1 is retired: no code
// writes it any more.) TestUpgradeMarkerListIsComplete fails
// when a marker is added to the code without joining this list, so a new
// migration cannot skip the upgrade test.
var upgradeMarkers = []string{
	"/system/migration/fwdtargets",
	"/system/migrations/calendar-grants-v1",
	"/system/migrations/rules-first-match-v1",
	"/system/migrations/sharedsub-cleanup-v1",
	"/system/migrations/vtodo-blank-events-v1",
}

var markerLiteral = regexp.MustCompile(`"(/system/migrations?/[A-Za-z0-9_./-]+)"`)

// TestUpgradeMarkerListIsComplete greps the production code for marker literals
// and fails when one is missing from upgradeMarkers (or the list names one the
// code no longer has).
func TestUpgradeMarkerListIsComplete(t *testing.T) {
	found := map[string]bool{}
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path) // #nosec G304 G122 -- walking the repository's own source tree
			if err != nil {
				return err
			}
			for _, m := range markerLiteral.FindAllSubmatch(b, -1) {
				found[string(m[1])] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for m := range found {
		if !slices.Contains(upgradeMarkers, m) {
			t.Errorf("marker %s is in the code but not in upgradeMarkers: extend TestUpgradeFromV017 for it", m)
		}
	}
	for _, m := range upgradeMarkers {
		if !found[m] {
			t.Errorf("upgradeMarkers lists %s, which no code writes", m)
		}
	}
}

// buildOldBinary builds v0.17.0 from its tag in a temporary git worktree.
func buildOldBinary(t *testing.T) string {
	t.Helper()
	skip := func(format string, args ...any) {
		t.Helper()
		skipOrFailUnderCI(t, format, args...)
	}
	if _, err := exec.LookPath("git"); err != nil {
		skip("git is not available: %v", err)
	}
	topOut, err := exec.Command("git", "rev-parse", "--show-toplevel").Output() // #nosec G204 -- fixed command
	if err != nil {
		skip("not inside a git checkout: %v", err)
	}
	top := strings.TrimSpace(string(topOut))
	if err := exec.Command("git", "-C", top, "rev-parse", "-q", "--verify", "refs/tags/"+upgradeFromTag+"^{commit}").Run(); err != nil { // #nosec G204 -- constant tag
		skip("tag %s is not available (fetch tags, or use fetch-depth: 0 in CI)", upgradeFromTag)
	}

	tmp := t.TempDir()
	wt := filepath.Join(tmp, "src")
	if out, err := exec.Command("git", "-C", top, "worktree", "add", "--detach", wt, upgradeFromTag).CombinedOutput(); err != nil { // #nosec G204 -- constant tag, test-owned path
		skip("git worktree add %s: %v\n%s", upgradeFromTag, err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("git", "-C", top, "worktree", "remove", "--force", wt).Run() // #nosec G204 -- test-owned path
		_ = exec.Command("git", "-C", top, "worktree", "prune").Run()
	})

	bin := filepath.Join(tmp, "bongo-old")
	build := exec.Command("go", "build", "-o", bin, "./cmd/bongo") // #nosec G204 -- fixed command
	build.Dir = wt
	// The release's go.mod may name a newer toolchain than the one running
	// the tests: let go download it. GOFLAGS and GOWORK of this run (such as
	// -tags=integration) must not reach the old tree.
	build.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=auto")
	if out, err := build.CombinedOutput(); err != nil {
		skip("building %s failed (the toolchain it needs may be unavailable): %v\n%s", upgradeFromTag, err, out)
	}
	return bin
}

// oldNode is the old release running as a child process.
type oldNode struct {
	cmd  *exec.Cmd
	done chan error
	logs *lockedBuffer
}

func (n *oldNode) stop(t *testing.T) {
	t.Helper()
	if n.cmd.Process == nil {
		return
	}
	_ = n.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-n.done:
		n.done <- err // keep the result readable for a second stop
		if err != nil {
			t.Fatalf("old binary did not stop cleanly: %v\n%s", err, n.logs.String())
		}
	case <-time.After(60 * time.Second):
		_ = n.cmd.Process.Kill()
		t.Fatalf("old binary did not stop within 60s of SIGTERM\n%s", n.logs.String())
	}
}

func startOldNode(t *testing.T, bin, cfgPath, secret string) *oldNode {
	t.Helper()
	logs := &lockedBuffer{}
	cmd := exec.Command(bin, "serve", "--config", cfgPath) // #nosec G204 -- binary built from the pinned tag into a temp dir
	cmd.Stdout, cmd.Stderr = logs, logs
	cmd.Env = append(os.Environ(), "BONGO_WEB_SESSION_SECRET="+secret)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	n := &oldNode{cmd: cmd, done: make(chan error, 1), logs: logs}
	go func() { n.done <- cmd.Wait() }()
	t.Cleanup(func() {
		select {
		case err := <-n.done:
			n.done <- err
		default:
			_ = cmd.Process.Kill()
			<-n.done
		}
	})
	return n
}

func waitTCP(t *testing.T, n *oldNode, addr string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-n.done:
			n.done <- err
			t.Fatalf("old binary exited early: %v\n%s", err, n.logs.String())
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("old binary never listened on %s\n%s", addr, n.logs.String())
}

func oldHCL(cfg *config.Config) string {
	return fmt.Sprintf(`server {
  role           = "server"
  name           = %q
  bind_addr      = "127.0.0.1"
  advertise_addr = "127.0.0.1"
  control_addr   = %q
}
cluster {
  raft {
    data_dir = %q
    port     = %d
  }
  gossip {
    port           = %d
    encryption_key = %q
  }
  tls {
  }
}
storage {
  data_dir = %q
  pebble {
  }
}
smtp {
  enabled          = true
  port             = %d
  submission_port  = %d
  submissions_port = %d
  tls {
  }
  limits {
  }
  dkim {
  }
  relay {
    enabled = false
  }
}
imap {
  enabled  = true
  port     = %d
  port_tls = %d
}
pop3 {
  enabled  = true
  port     = %d
  port_tls = %d
}
web {
  port           = %d
  session_secret = %q
  plain_http     = true
  tls {
  }
}
caldav {
  enabled = true
}
antispam {
  builtin {
    enabled = true
  }
  rspamd {
    enabled = false
  }
}
antivirus {
  clamav {
    enabled = false
  }
}
pipeline {
  workers = 2
  stage "antispam" {
    enabled = true
    backend = "builtin"
  }
  stage "attachment_policy" {
    enabled = true
  }
  stage "rules" {
    enabled = true
  }
}
telemetry {
  prometheus {
    enabled = false
    port    = 9090
  }
  log {
    level  = "info"
    format = "text"
  }
}
`, cfg.Server.Name, cfg.Server.ControlAddr, cfg.Cluster.Raft.DataDir, cfg.Cluster.Raft.Port,
		cfg.Cluster.Gossip.Port, cfg.Cluster.Gossip.EncryptionKey, cfg.Storage.DataDir,
		cfg.SMTP.Port, cfg.SMTP.SubmissionPort, cfg.SMTP.SubmissionsPort,
		cfg.IMAP.Port, cfg.IMAP.PortTLS, cfg.POP3.Port, cfg.POP3.PortTLS,
		cfg.Web.Port, cfg.Web.SessionSecret)
}

var (
	csrfInPage = regexp.MustCompile(`X-CSRF-Token(?:&#34;|")\s*:\s*(?:&#34;|")([A-Za-z0-9_-]+)`)
	shareLink  = regexp.MustCompile(`/calendar/([0-9a-zA-Z-]+)/share`)
	hiddenOwn  = regexp.MustCompile(`name="owner" value="([^"]+)"`)
	hiddenRes  = regexp.MustCompile(`name="resource" value="([^"]+)"`)
)

// webPost sends a form with the page's CSRF token, as the HTMX forms do.
func webPost(t *testing.T, c *http.Client, base, page, path string, form url.Values) {
	t.Helper()
	m := csrfInPage.FindStringSubmatch(webPage(t, c, base+page))
	if m == nil {
		t.Fatalf("no CSRF token on %s", page)
	}
	req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", m[1])
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		t.Fatalf("POST %s: %d %s", path, resp.StatusCode, b)
	}
}

func dialPOP3TLS(t *testing.T, addr string) *pop3Client {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- loopback test with the self-signed certificate
	if err != nil {
		t.Fatalf("dial POP3 TLS %s: %v", addr, err)
	}
	c := &pop3Client{conn: conn, reader: bufio.NewReader(conn), t: t}
	c.expectOK()
	return c
}

func readMarkers(t *testing.T, dataDir string) map[string]bool {
	t.Helper()
	ps, err := store.NewPebbleStore(filepath.Join(dataDir, "pebble"))
	if err != nil {
		t.Fatalf("open pebble: %v", err)
	}
	defer ps.Close()
	return markersIn(t, ps.Get)
}

// readRaftIndexes returns the applied index and the Raft log's last index the
// old binary left in Pebble.
func readRaftIndexes(t *testing.T, dataDir string) (applied, last uint64) {
	t.Helper()
	ps, err := store.NewPebbleStore(filepath.Join(dataDir, "pebble"))
	if err != nil {
		t.Fatalf("open pebble: %v", err)
	}
	defer ps.Close()
	last, err = cluster.NewRaftStore(ps).LastIndex()
	if err != nil {
		t.Fatalf("raft last index: %v", err)
	}
	return cluster.AppliedIndex(ps), last
}

func markersIn(t *testing.T, get func([]byte) ([]byte, error)) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, m := range upgradeMarkers {
		v, err := get([]byte(m))
		out[m] = err == nil && v != nil
	}
	return out
}

// blobLayout counts blobs at the one-level path blobs/{2 hex}/{hash} and at
// the two-level path blobs/{2 hex}/{2 hex}/{hash}.
func blobLayout(t *testing.T, dataDir string) (oneLevel, twoLevel int) {
	t.Helper()
	root := filepath.Join(dataDir, "blobs")
	hash := regexp.MustCompile(`^[0-9a-f]{64}$`)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !hash.MatchString(d.Name()) {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		switch len(strings.Split(rel, string(filepath.Separator))) {
		case 2:
			oneLevel++
		case 3:
			twoLevel++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return oneLevel, twoLevel
}

// TestUpgradeFromV017 starts the oldest supported release on a seeded data
// directory, stops it, and starts the current build on the same data and Raft
// directories. docs/compatibility.md names this test.
//
// The Raft log and stable store live in Pebble and the snapshots under
// {data_dir}/raft-snapshots; cluster.raft.data_dir is a no-op key in v0.17.0
// and now. The test therefore proves the old Raft state was read by comparing
// Raft's last index and the applied index before and after the upgrade.
func TestUpgradeFromV017(t *testing.T) {
	const (
		secret           = "upgrade-test-secret-0123456789abcdef"
		alice, alicePass = "alice@localhost", "alice-pass-1"
		bob, bobPass     = "bob@localhost", "bob-pass-1"
	)
	bin := buildOldBinary(t)

	dataDir, raftDir := t.TempDir(), t.TempDir()
	cfg := nodeRestoreConfigRaft(t, dataDir, raftDir)
	cfg.Web.SessionSecret = secret
	cfgPath := filepath.Join(t.TempDir(), "bongo.hcl")
	if err := os.WriteFile(cfgPath, []byte(oldHCL(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}

	old := startOldNode(t, bin, cfgPath, secret)
	waitTCP(t, old, cfg.Server.ControlAddr)
	waitTCP(t, old, net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.Web.Port)))
	waitTCP(t, old, tlsAddr(cfg))

	control := "http://" + cfg.Server.ControlAddr
	cli := func(args ...string) []byte {
		t.Helper()
		c := exec.Command(bin, args...) // #nosec G204 -- binary built from the pinned tag into a temp dir
		c.Env = append(os.Environ(), "BONGO_WEB_SESSION_SECRET="+secret)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("bongo %s: %v\n%s", args[0]+" "+args[1], err, out)
		}
		return out
	}
	cli("user", "create", "--http-addr", control, "--email", alice, "--password", alicePass)
	cli("user", "create", "--http-addr", control, "--email", bob, "--password", bobPass, "--admin")
	var users []struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	if err := json.Unmarshal(cli("user", "list", "--http-addr", control, "--json"), &users); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, u := range users {
		ids[u.Email] = u.ID
	}
	aliceID := ids[alice]
	if aliceID == "" || ids[bob] == "" {
		t.Fatalf("user list lacks the seeded users: %+v", users)
	}

	// Mail: two SMTP deliveries, then IMAP APPENDs into other folders with
	// flags and a keyword.
	msg := func(to string, n int) string {
		return fmt.Sprintf("From: sender@localhost\r\nTo: %s\r\nSubject: upgrade %s %d\r\nMessage-Id: <up-%s-%d@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nupgradeneedle%d body\r\n",
			to, to, n, strings.Split(to, "@")[0], n, n)
	}
	mx := net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.SMTP.Port))
	seedMail := func(user, pass string) {
		for i := 1; i <= 2; i++ {
			if err := smtplib.SendMail(mx, nil, "sender@localhost", []string{user}, []byte(msg(user, i))); err != nil {
				t.Fatal(err)
			}
		}
		c, err := dialIMAPS(tlsAddr(cfg))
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
		appendTo("Projects", 4, imap.Flag("$upgradetest"))
		appendTo("Receipts", 5, imap.FlagSeen, imap.FlagAnswered)
		if _, err := c.Select("INBOX", nil).Wait(); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Store(imap.SeqSetNum(1), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagSeen, imap.FlagFlagged}, Silent: true}, nil).Collect(); err != nil {
			t.Fatal(err)
		}
	}
	seedMail(alice, alicePass)
	seedMail(bob, bobPass)

	// Calendars, a contact, a share and a setting, through the old web UI.
	base1 := "http://127.0.0.1:" + strconv.Itoa(cfg.Web.Port)
	aliceWeb := loginAs(t, base1, alice, alicePass)
	bobWeb := loginAs(t, base1, bob, bobPass)
	webPost(t, aliceWeb, base1, "/calendar/settings", "/calendar", url.Values{"name": {"Team"}, "color": {"#336699"}})
	var teamCal string
	for _, m := range shareLink.FindAllStringSubmatch(webPage(t, aliceWeb, base1+"/calendar/settings"), -1) {
		if m[1] != "default" && m[1] != "tasks" { // the built-in calendars; the new one has a generated id
			teamCal = m[1]
		}
	}
	if teamCal == "" {
		t.Fatal("no calendar share form on the old calendar settings page")
	}
	day := time.Now().UTC().Format("20060102")
	event := func(uid, summary string) string {
		return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//Test//EN\r\nBEGIN:VEVENT\r\nUID:" + uid +
			"\r\nSUMMARY:" + summary + "\r\nDTSTART:" + day + "T120000Z\r\nDTEND:" + day + "T130000Z\r\nDTSTAMP:" + day + "T000000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	}
	ownURL := fmt.Sprintf("%s/caldav/%s/calendars/default/own-event.ics", base1, aliceID)
	teamURL := fmt.Sprintf("%s/caldav/%s/calendars/%s/team-event.ics", base1, aliceID, teamCal)
	cardURL := fmt.Sprintf("%s/carddav/%s/addressbooks/default/upgrade-contact.vcf", base1, aliceID)
	davPut(t, ownURL, alice, alicePass, "text/calendar", event("own-event", "Upgrade Own Event"))
	davPut(t, teamURL, alice, alicePass, "text/calendar", event("team-event", "Upgrade Shared Event"))
	davPut(t, cardURL, alice, alicePass, "text/vcard", "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Upgrade Contact\r\nEMAIL:upgrade-contact@example.com\r\nEND:VCARD\r\n")

	webPost(t, aliceWeb, base1, "/calendar/settings", "/calendar/"+teamCal+"/share", url.Values{"share_with": {bob}, "level": {store.GrantLevelRead}})
	shares := webPage(t, bobWeb, base1+"/shares")
	owner, res := hiddenOwn.FindStringSubmatch(shares), hiddenRes.FindStringSubmatch(shares)
	if owner == nil || res == nil {
		t.Fatal("bob's shares page lists no invitation")
	}
	webPost(t, bobWeb, base1, "/shares", "/shares/accept", url.Values{"kind": {store.ACLKindCalendar}, "owner": {owner[1]}, "resource": {res[1]}})
	webPost(t, bobWeb, base1, "/admin/settings/greylisting", "/admin/settings/greylisting", url.Values{"delay": {"7m"}})

	// Sharing mails Bob an invitation through the queue; wait for it so the
	// state recorded below is final and does not depend on delivery timing.
	bc, err := dialIMAPS(tlsAddr(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := bc.Login(bob, bobPass).Wait(); err != nil {
		t.Fatal(err)
	}
	imapWaitCount(t, bc, "INBOX", 3)
	bc.Close()

	wantIMAP := map[string]map[string]map[string]imapMsgState{
		alice: imapState(t, tlsAddr(cfg), alice, alicePass),
		bob:   imapState(t, tlsAddr(cfg), bob, bobPass),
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

	// Stop with SIGTERM so the old binary shuts down cleanly and writes its
	// clean-shutdown marker; a failure here must not fall back to a rebuild.
	old.stop(t)
	oneLevel, _ := blobLayout(t, dataDir)
	if oneLevel == 0 {
		t.Fatal("the old binary left no blob at the one-level path; the layout move would not be exercised")
	}
	for m, ok := range readMarkers(t, dataDir) {
		if !ok {
			t.Errorf("after the old run: migration marker %s is missing", m)
		}
	}
	oldApplied, oldLast := readRaftIndexes(t, dataDir)
	if oldApplied == 0 || oldLast < oldApplied {
		t.Fatalf("after the old run: applied index %d, Raft last index %d", oldApplied, oldLast)
	}

	// The new build on the same data directory AND the same Raft directory.
	// Pebble holds the Raft log, so the data directory is what carries it.
	cfg2 := nodeRestoreConfigRaft(t, dataDir, raftDir)
	cfg2.Web.SessionSecret = secret
	cfg2.POP3.Enabled = true
	cfg2.Web.Port, cfg2.SMTP.Port, cfg2.SMTP.SubmissionPort = cfg.Web.Port, cfg.SMTP.Port, cfg.SMTP.SubmissionPort
	cfg2.SMTP.SubmissionsPort, cfg2.IMAP.Port, cfg2.IMAP.PortTLS = cfg.SMTP.SubmissionsPort, cfg.IMAP.Port, cfg.IMAP.PortTLS
	cfg2.POP3.Port, cfg2.POP3.PortTLS, cfg2.Cluster.Gossip.Port = cfg.POP3.Port, cfg.POP3.PortTLS, cfg.Cluster.Gossip.Port
	cfg2.Cluster.Raft.Port, cfg2.Server.ControlAddr = cfg.Cluster.Raft.Port, cfg.Server.ControlAddr
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(io.MultiWriter(os.Stderr, logs), &slog.HandlerOptions{Level: slog.LevelInfo}))
	var (
		markers  map[string]bool
		bootLast uint64
	)
	b, cancel, done := sharedStartAgentWith(t, cfg2, logger, func(a *agent.Agent) error {
		markers = markersIn(t, a.GetKey)
		bootLast = a.Raft.Raft.LastIndex()
		return nil
	})
	defer stopNode(t, cancel, done)
	// A new build that started a fresh Raft log would bootstrap at index 1 and
	// skip every new entry up to the old applied index.
	if bootLast < oldLast {
		t.Errorf("the new build's Raft log ends at %d, the old one at %d: the v0.17 Raft log was not read", bootLast, oldLast)
	}
	if got := cluster.AppliedIndex(b.Store); got < oldApplied {
		t.Errorf("applied index after the upgrade is %d, below the old %d", got, oldApplied)
	}
	for m, ok := range markers {
		if !ok {
			t.Errorf("before the new build ran: migration marker %s is missing", m)
		}
	}
	for m, ok := range markersIn(t, b.GetKey) {
		if !ok {
			t.Errorf("after the upgrade: migration marker %s is missing", m)
		}
	}
	base2 := "http://127.0.0.1:" + strconv.Itoa(cfg2.Web.Port)

	// IMAP: same folders, flags (keyword included) and bytes.
	for user, pass := range map[string]string{alice: alicePass, bob: bobPass} {
		assertIMAPStateEqual(t, user, imapState(t, tlsAddr(cfg2), user, pass), wantIMAP[user])
	}

	// IMAP SEARCH TEXT: the Bleve mapping version is newer than v0.17's, so
	// the per-user index was reset and rebuilt despite the clean marker.
	sc, err := dialIMAPS(tlsAddr(cfg2))
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	if err := sc.Login(alice, alicePass).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.Select("Projects", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		data, err := sc.Search(&imap.SearchCriteria{Text: []string{"upgradeneedle3"}}, nil).Wait()
		if err == nil && len(data.AllSeqNums()) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("SEARCH TEXT did not find the seeded message (data %+v, err %v)", data, err)
		}
		time.Sleep(250 * time.Millisecond)
	}

	// POP3: the INBOX bytes through RETR.
	p := dialPOP3TLS(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg2.POP3.PortTLS)))
	p.login(alice, alicePass)
	p.send("RETR 1")
	p.expectOK()
	if got := strings.Join(p.readMulti(), "\n"); !strings.Contains(got, "upgradeneedle") {
		t.Errorf("POP3 RETR 1 lacks the seeded body:\n%s", got)
	}
	p.send("QUIT")
	p.close()

	// SMTP: a new delivery arrives.
	fresh := "From: sender@localhost\r\nTo: " + alice + "\r\nSubject: after the upgrade\r\nMessage-Id: <after-upgrade@example.com>\r\n\r\nnew mail\r\n"
	if err := smtplib.SendMail(b.SMTP.MXAddr(), nil, "sender@localhost", []string{alice}, []byte(fresh)); err != nil {
		t.Fatal(err)
	}
	fc, err := dialIMAPS(tlsAddr(cfg2))
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	if err := fc.Login(alice, alicePass).Wait(); err != nil {
		t.Fatal(err)
	}
	imapWaitCount(t, fc, "INBOX", 3)

	// CalDAV and CardDAV.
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

	// The web: header views and participants (derived SQLite), the shared
	// calendar and the stored setting.
	now := time.Now().UTC()
	month := fmt.Sprintf("%s/calendar/%d/%d", base2, now.Year(), int(now.Month()))
	aliceWeb2 := loginAs(t, base2, alice, alicePass)
	if page := webPage(t, aliceWeb2, base2+"/mail/INBOX"); !strings.Contains(page, "upgrade alice@localhost 1") {
		t.Error("alice's INBOX page does not list the seeded mail")
	}
	if page := webPage(t, aliceWeb2, base2+"/mail/Projects"); !strings.Contains(page, "upgrade alice@localhost 3") {
		t.Error("alice's Projects page does not list the seeded mail")
	}
	if page := webPage(t, aliceWeb2, base2+"/contacts"); !strings.Contains(page, "Upgrade Contact") {
		t.Error("alice's contacts page does not show the contact")
	}
	bobWeb2 := loginAs(t, base2, bob, bobPass)
	page := webPage(t, bobWeb2, month)
	if !strings.Contains(page, "Upgrade Shared Event") {
		t.Error("bob does not see the event of the calendar alice shared with him")
	}
	if strings.Contains(page, "Upgrade Own Event") {
		t.Error("bob sees an event of alice's that was not shared")
	}
	if page := webPage(t, bobWeb2, base2+"/admin/settings/greylisting"); !strings.Contains(page, "7m") {
		t.Error("the stored greylisting delay is not shown after the upgrade")
	}
	fields, err := b.SettingsService().Effective(store.SettingsAreaGreylisting)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(fields, func(f settings.Field) bool { return f.Key == "delay" && f.Value == "7m" && f.FromStore }) {
		t.Errorf("greylisting delay after the upgrade: %+v", fields)
	}

	// Blob layout: readable at once (above); after the background pass every
	// blob sits at the two-level path and the marker is written.
	deadline = time.Now().Add(60 * time.Second)
	for {
		one, two := blobLayout(t, dataDir)
		if one == 0 && two > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("blob layout pass did not finish: %d at the one-level path, %d at two levels", one, two)
		}
		time.Sleep(250 * time.Millisecond)
	}
}
