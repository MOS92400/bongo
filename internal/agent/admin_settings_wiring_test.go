package agent

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/config"
	"github.com/bongo-project/bongo/internal/pipeline"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// runAgentWithKeys is runAgentUntilReady with a log sink and the keys the
// configuration file would have set.
func runAgentWithKeys(t *testing.T, cfg *config.Config, fk config.FileKeys, logs *syncBuf) (*Agent, func()) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a, err := NewAgent(cfg, logger)
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	a.SetFileKeys(fk)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("Run did not return after cancel")
		}
	}
	t.Cleanup(func() { _ = a.Shutdown() })
	deadline := time.Now().Add(20 * time.Second)
	for !a.Ready() {
		select {
		case err := <-done:
			t.Fatalf("Run exited before ready: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			// Shutdown in the cleanup must not race a Run still starting.
			if _, ok := waitRunStopped(done, runStopTimeout); !ok {
				t.Error("Run did not return after cancel")
			}
			t.Fatal("agent not ready in time")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return a, stop
}

func classifyViaAgent(t *testing.T, a *Agent, msg string) *bongov1.StageResult {
	t.Helper()
	a.settingsApp.mu.Lock()
	c := a.settingsApp.antispam
	a.settingsApp.mu.Unlock()
	if c == nil {
		t.Fatal("the agent built no antispam stage")
	}
	var p pipeline.Processor = c.swap
	return classify(t, p, msg)
}

func settingsTestUsers(t *testing.T, a *Agent) (pw, domAdminID string) {
	t.Helper()
	pw = "pass-1234-xyz"
	for _, u := range []struct {
		email string
		admin bool
	}{{"root@localhost", true}, {"plain@a.test", false}, {"adm@a.test", false}} {
		id, err := auth.CreateUser(a, a.Metadata, u.email, u.email, pw, u.admin)
		if err != nil {
			t.Fatalf("CreateUser %s: %v", u.email, err)
		}
		if u.email == "adm@a.test" {
			domAdminID = id
		}
	}
	return pw, domAdminID
}

func TestAdminSettingsThroughTheProductionRouter(t *testing.T) {
	cfg := peerRunConfig(t, "127.0.0.1", "127.0.0.1")
	logs := &syncBuf{}
	a, stop := runAgentWithKeys(t, cfg, nil, logs)
	defer stop()
	base := "http://127.0.0.1:" + strconv.Itoa(cfg.Web.Port)
	pw, domAdminID := settingsTestUsers(t, a)
	if err := a.ApplyCommand(&bongov1.RaftCommand{Op: bongov1.Op_OP_PUT, Key: []byte("/system/domain/a.test"), Value: []byte("enabled")}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := store.NewDomainAdminStore(a.Store, a).Grant("a.test", domAdminID); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	root := newAdminGroupsSession(t, base, "root@localhost", pw)
	plain := newAdminGroupsSession(t, base, "plain@a.test", pw)
	dom := newAdminGroupsSession(t, base, "adm@a.test", pw)

	t.Run("the gate and the navigation", func(t *testing.T) {
		code, body := root.get("/admin/settings")
		if code != http.StatusOK || !strings.Contains(body, `href="/admin/settings/rspamd"`) {
			t.Fatalf("global admin index = %d", code)
		}
		if code, body := root.get("/admin/services"); code != http.StatusOK || !strings.Contains(body, `href="/admin/settings"`) {
			t.Errorf("navigation link missing (status %d)", code)
		}
		for _, s := range []*adminGroupsSession{plain, dom} {
			for _, p := range []string{"/admin/settings", "/admin/settings/rspamd"} {
				if code, _ := s.get(p); code != http.StatusForbidden {
					t.Errorf("GET %s = %d, want 403", p, code)
				}
			}
			if code, _, _ := s.post("/admin/settings/antispam_builtin", url.Values{"threshold": {"0.2"}}, ""); code != http.StatusForbidden {
				t.Errorf("POST = %d, want 403", code)
			}
		}
		if code, body, _ := root.post("/admin/settings/antispam_builtin", url.Values{"threshold": {"0.2"}}, "-"); code != http.StatusForbidden || !strings.Contains(body, csrfBodyText) {
			t.Errorf("POST without a token = %d %q", code, body)
		}
		if code, _ := root.get("/admin/settings/require-2fa"); code == http.StatusOK {
			t.Error("the require-2fa route became a page")
		}
		if code, _ := root.get("/admin/settings/nonsense"); code != http.StatusNotFound {
			t.Errorf("unknown area = %d, want 404", code)
		}
	})

	t.Run("the threshold moves the next classification", func(t *testing.T) {
		score := float64(classifyViaAgent(t, a, spammyMessage).Score)
		if score < 0.1 || score > 0.98 {
			t.Fatalf("test message scores %v", score)
		}
		post := func(thr float64) {
			t.Helper()
			code, body, loc := root.post("/admin/settings/antispam_builtin", url.Values{
				"threshold": {fmtF(thr)}, "high_threshold": {"1"},
			}, "")
			if code != http.StatusSeeOther || !strings.Contains(loc, "saved=1") {
				t.Fatalf("save = %d %q %s", code, loc, body)
			}
		}
		post(score - 0.01)
		if got := classifyViaAgent(t, a, spammyMessage).Action; got != "tag" {
			t.Errorf("threshold below the score: action %q, want tag", got)
		}
		post(score + 0.01)
		if got := classifyViaAgent(t, a, spammyMessage).Action; got != "pass" {
			t.Errorf("threshold above the score: action %q, want pass", got)
		}
		_, page := root.get("/admin/settings/antispam_builtin")
		if !strings.Contains(page, `value="`+fmtF(score+0.01)+`"`) {
			t.Errorf("the saved threshold is not shown:\n%s", page)
		}
	})

	t.Run("rspamd credential is write only", func(t *testing.T) {
		const secret = "s3cret-rspamd-pw-4711"
		code, body, _ := root.post("/admin/settings/rspamd", url.Values{"password": {secret}}, "")
		if code != http.StatusSeeOther {
			t.Fatalf("save password = %d %s", code, body)
		}
		_, page := root.get("/admin/settings/rspamd")
		if strings.Contains(page, secret) || !strings.Contains(page, `data-secret-state="set"`) {
			t.Errorf("password state wrong or leaked:\n%s", page)
		}
		// Changing the address without the password is refused.
		code, body, _ = root.post("/admin/settings/rspamd", url.Values{"url": {"http://other.example:11334"}}, "")
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, "Enter the password again") {
			t.Errorf("url change = %d, want 422 with the credential message:\n%s", code, body)
		}
		if strings.Contains(body, secret) {
			t.Error("password in the refusal page")
		}
		// An explicit clear lets the address change.
		if code, body, _ = root.post("/admin/settings/rspamd", url.Values{"url": {"http://other.example:11334"}, "clear_password": {"1"}}, ""); code != http.StatusSeeOther {
			t.Errorf("clear and change = %d %s", code, body)
		}
		if strings.Contains(logs.String(), secret) {
			t.Error("the password reached the logs")
		}
	})
}

func TestAdminSettingsFileKeyCannotBeChangedByPost(t *testing.T) {
	cfg := peerRunConfig(t, "127.0.0.1", "127.0.0.1")
	cfg.Antispam.Builtin.Threshold = 0.4
	cfg.Antispam.Builtin.HighThreshold = 0.8
	fk := config.FileKeys{"antispam.builtin.threshold": true, "antispam.builtin.high_threshold": true}
	logs := &syncBuf{}
	a, stop := runAgentWithKeys(t, cfg, fk, logs)
	defer stop()
	base := "http://127.0.0.1:" + strconv.Itoa(cfg.Web.Port)
	pw, _ := settingsTestUsers(t, a)
	root := newAdminGroupsSession(t, base, "root@localhost", pw)

	_, page := root.get("/admin/settings/antispam_builtin")
	if !strings.Contains(page, "set in the configuration file") {
		t.Error("the page does not say the keys come from the file")
	}
	code, body, _ := root.post("/admin/settings/antispam_builtin", url.Values{"threshold": {"0.2"}}, "")
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, "cannot be changed here") {
		t.Errorf("crafted POST = %d, want 422 set_in_file:\n%s", code, body)
	}
	rec, err := a.SettingsStore.Get(store.SettingsAreaAntispamBuiltin)
	if err != nil || (rec != nil && len(rec.Values) != 0) {
		t.Errorf("stored record changed: %v %v", rec, err)
	}
	if th := a.spamThresholds.Thresholds(); th.Tag != 0.4 {
		t.Errorf("running threshold = %v, want the file's 0.4", th.Tag)
	}
}
