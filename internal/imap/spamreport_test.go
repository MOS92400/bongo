package imap

import (
	"fmt"
	"io"
	"log/slog"
	"testing"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/bongo-project/bongo/internal/antispam"
	internalmail "github.com/bongo-project/bongo/internal/mail"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// spamEnv is a sharedEnv with the grantee's Junk and Trash folders, a real
// Reporter behind a limiter, and the IMAP server wired to it as the agent does.
type spamEnv struct {
	*sharedEnv
	bayes    *antispam.BayesFilter
	reporter *antispam.Reporter
	limiter  *internalmail.RateLimiter
}

func newSpamEnv(t *testing.T, limit int) *spamEnv {
	t.Helper()
	e := &spamEnv{sharedEnv: newSharedEnv(t)}
	for _, mb := range []string{"Junk", "Trash"} {
		if err := e.ms.CreateMailbox(pollTestUser, mb); err != nil {
			t.Fatal(err)
		}
	}
	e.limiter = internalmail.NewRateLimiter(limit)
	e.bayes = antispam.NewBayesFilter(e.ps, e.applier)
	e.reporter = antispam.NewReporter(e.ps, e.blobs, e.bayes, e.limiter, nil)
	return e
}

func (e *spamEnv) start() *imapclient.Client {
	e.t.Helper()
	notifier := NewNotifier()
	e.ms.SetNotifier(NewStoreNotifier(notifier))
	srv := NewServer(stubAuthenticator{}, e.ps, e.blobs, e.ms, nil, nil, nil, notifier, nil, true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.SetACLStore(e.acl)
	srv.SetSpamReporter(e.reporter)
	if err := srv.Listen("127.0.0.1:0", "", nil, false, nil); err != nil {
		e.t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	e.t.Cleanup(func() { _ = srv.Close() })
	return dialShared(e.t, srv.PlainAddr())
}

// marker is the category the FSM recorded for a message, "" when untrained.
func (e *spamEnv) marker(user, guid string) string {
	data, err := e.ps.Get(store.BayesMessageKey(user, guid))
	if err != nil {
		return ""
	}
	return string(data)
}

// uidOf returns the UID of the message with guid in a mailbox of user.
func (e *spamEnv) uidOf(user, mailbox, guid string) imap.UID {
	e.t.Helper()
	msgs, err := e.ms.ListMessages(user, mailbox)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, m := range msgs {
		if m.MailGuid == guid {
			return imap.UID(m.Uid)
		}
	}
	e.t.Fatalf("%s not in %s", guid, mailbox)
	return 0
}

func selectBox(t *testing.T, c *imapclient.Client, name string) {
	t.Helper()
	if _, err := c.Select(name, nil).Wait(); err != nil {
		t.Fatalf("Select %s: %v", name, err)
	}
}

func (e *spamEnv) wantMarker(user, guid, want string) {
	e.t.Helper()
	if got := e.marker(user, guid); got != want {
		e.t.Fatalf("marker of %s/%s = %q, want %q", user, guid, got, want)
	}
}

func TestIMAPMoveReportsSpam(t *testing.T) {
	tests := []struct {
		name     string
		from, to string
		want     string
	}{
		{"into Junk is spam", "INBOX", "Junk", store.BayesSpam},
		{"out of Junk to Archive is ham", "Junk", "Archive", store.BayesHam},
		{"out of Junk to INBOX is ham", "Junk", "INBOX", store.BayesHam},
		{"out of Junk to Trash trains nothing", "Junk", "Trash", ""},
		{"INBOX to Archive trains nothing", "INBOX", "Archive", ""},
		{"Trash to Junk is spam", "Trash", "Junk", store.BayesSpam},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newSpamEnv(t, 100)
			uid := e.deliverOwn(tt.from, "m1", 0)
			c := e.start()
			selectBox(t, c, tt.from)
			if _, err := c.Move(imap.UIDSetNum(imap.UID(uid)), tt.to).Wait(); err != nil {
				t.Fatalf("MOVE: %v", err)
			}
			if e.count(pollTestUser, tt.to) != 1 {
				t.Fatalf("message did not arrive in %s", tt.to)
			}
			e.wantMarker(pollTestUser, "m1", tt.want)
			wantCount := 0
			if tt.want != "" {
				wantCount = 1
			}
			if got := e.bayes.TrainedCount(pollTestUser); got != wantCount {
				t.Fatalf("trained count = %d, want %d", got, wantCount)
			}
		})
	}
}

func TestIMAPCopyThenExpungeCountsOnce(t *testing.T) {
	e := newSpamEnv(t, 100)
	uid := e.deliverOwn("INBOX", "m1", 0)
	c := e.start()
	selectBox(t, c, "INBOX")
	if _, err := c.Copy(imap.UIDSetNum(imap.UID(uid)), "Junk").Wait(); err != nil {
		t.Fatalf("COPY: %v", err)
	}
	// Training happens on the COPY: the STORE and EXPUNGE below may never come.
	e.wantMarker(pollTestUser, "m1", store.BayesSpam)

	if err := c.Store(imap.UIDSetNum(imap.UID(uid)), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatalf("STORE: %v", err)
	}
	if err := c.UIDExpunge(imap.UIDSetNum(imap.UID(uid))).Close(); err != nil {
		t.Fatalf("EXPUNGE: %v", err)
	}
	if e.count(pollTestUser, "INBOX") != 0 || e.count(pollTestUser, "Junk") != 1 {
		t.Fatalf("INBOX %d, Junk %d", e.count(pollTestUser, "INBOX"), e.count(pollTestUser, "Junk"))
	}
	e.wantMarker(pollTestUser, "m1", store.BayesSpam)
	if got := e.bayes.TrainedCount(pollTestUser); got != 1 {
		t.Fatalf("trained count = %d, want 1", got)
	}
}

func TestIMAPCopyOutOfJunkIsHam(t *testing.T) {
	e := newSpamEnv(t, 100)
	uid := e.deliverOwn("Junk", "m1", 0)
	c := e.start()
	selectBox(t, c, "Junk")
	if _, err := c.Copy(imap.UIDSetNum(imap.UID(uid)), "Trash").Wait(); err != nil {
		t.Fatal(err)
	}
	e.wantMarker(pollTestUser, "m1", "")
	if _, err := c.Copy(imap.UIDSetNum(imap.UID(uid)), "Archive").Wait(); err != nil {
		t.Fatal(err)
	}
	e.wantMarker(pollTestUser, "m1", store.BayesHam)
}

func TestIMAPJunkKeywords(t *testing.T) {
	tests := []struct {
		name  string
		op    imap.StoreFlagsOp
		flags []imap.Flag
		want  string
	}{
		{"add $Junk", imap.StoreFlagsAdd, []imap.Flag{"$Junk"}, store.BayesSpam},
		// Outside Junk, $NotJunk only corrects a message trained as spam:
		// clients set it on ordinary incoming mail from their own filter.
		{"add $NotJunk to untrained mail", imap.StoreFlagsAdd, []imap.Flag{"$NotJunk"}, ""},
		{"set $Junk", imap.StoreFlagsSet, []imap.Flag{"$Junk"}, store.BayesSpam},
		{"remove $Junk", imap.StoreFlagsDel, []imap.Flag{"$Junk"}, ""},
		{"remove $NotJunk", imap.StoreFlagsDel, []imap.Flag{"$NotJunk"}, ""},
		{"both keywords", imap.StoreFlagsAdd, []imap.Flag{"$Junk", "$NotJunk"}, ""},
		{"other keyword", imap.StoreFlagsAdd, []imap.Flag{"$Work"}, ""},
		{"system flag", imap.StoreFlagsAdd, []imap.Flag{imap.FlagSeen}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newSpamEnv(t, 100)
			uid := e.deliverOwn("INBOX", "m1", 0)
			c := e.start()
			selectBox(t, c, "INBOX")
			if err := c.Store(imap.UIDSetNum(imap.UID(uid)), &imap.StoreFlags{Op: tt.op, Silent: true, Flags: tt.flags}, nil).Close(); err != nil {
				t.Fatalf("STORE: %v", err)
			}
			e.wantMarker(pollTestUser, "m1", tt.want)
		})
	}

	t.Run("keyword is still stored as a tag", func(t *testing.T) {
		e := newSpamEnv(t, 100)
		uid := e.deliverOwn("INBOX", "m1", 0)
		c := e.start()
		selectBox(t, c, "INBOX")
		if err := c.Store(imap.UIDSetNum(imap.UID(uid)), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{"$Junk"}}, nil).Close(); err != nil {
			t.Fatal(err)
		}
		msg, err := e.ms.GetMessage(pollTestUser, "INBOX", uint32(uid))
		if err != nil {
			t.Fatal(err)
		}
		if len(msg.Tags) != 1 || msg.Tags[0] != "junk" {
			t.Fatalf("tags = %v, want [junk]", msg.Tags)
		}
	})

	t.Run("$NotJunk in Junk is not spam", func(t *testing.T) {
		e := newSpamEnv(t, 100)
		uid := e.deliverOwn("Junk", "m1", 0)
		c := e.start()
		selectBox(t, c, "Junk")
		if err := c.Store(imap.UIDSetNum(imap.UID(uid)), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{"$NotJunk"}}, nil).Close(); err != nil {
			t.Fatal(err)
		}
		e.wantMarker(pollTestUser, "m1", store.BayesHam)
	})

	t.Run("automatic $NotJunk on incoming mail spends no budget", func(t *testing.T) {
		// A budget of one: a client flags ten new messages $NotJunk, then the
		// user reports one as spam. The report must still train.
		e := newSpamEnv(t, 1)
		var uids []uint32
		for i := range 10 {
			uids = append(uids, e.deliverOwn("INBOX", fmt.Sprintf("n%d", i), 0))
		}
		c := e.start()
		selectBox(t, c, "INBOX")
		for _, uid := range uids {
			if err := c.Store(imap.UIDSetNum(imap.UID(uid)), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{"$NotJunk"}}, nil).Close(); err != nil {
				t.Fatal(err)
			}
		}
		if got := e.bayes.TrainedCount(pollTestUser); got != 0 {
			t.Fatalf("trained after automatic $NotJunk = %d, want 0", got)
		}
		if err := c.Store(imap.UIDSetNum(imap.UID(uids[0])), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{"$Junk"}}, nil).Close(); err != nil {
			t.Fatal(err)
		}
		e.wantMarker(pollTestUser, "n0", store.BayesSpam)
	})

	t.Run("flag then opposite flag reclassifies once", func(t *testing.T) {
		e := newSpamEnv(t, 100)
		uid := e.deliverOwn("INBOX", "m1", 0)
		c := e.start()
		selectBox(t, c, "INBOX")
		for _, f := range []imap.Flag{"$Junk", "$NotJunk"} {
			if err := c.Store(imap.UIDSetNum(imap.UID(uid)), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{f}}, nil).Close(); err != nil {
				t.Fatal(err)
			}
		}
		e.wantMarker(pollTestUser, "m1", store.BayesHam)
		if got := e.bayes.TrainedCount(pollTestUser); got != 1 {
			t.Fatalf("trained count = %d, want 1", got)
		}
	})
}

func TestIMAPDoubleReportCostsOneToken(t *testing.T) {
	// A budget of two: a move and a flag on one message, then a second message.
	// If the repeat had spent a token, the second message would be refused.
	e := newSpamEnv(t, 2)
	uidA := e.deliverOwn("INBOX", "mA", 0)
	uidB := e.deliverOwn("INBOX", "mB", 0)
	c := e.start()
	selectBox(t, c, "INBOX")
	if _, err := c.Move(imap.UIDSetNum(imap.UID(uidA)), "Junk").Wait(); err != nil {
		t.Fatal(err)
	}
	selectBox(t, c, "Junk")
	junkA := e.uidOf(pollTestUser, "Junk", "mA")
	if err := c.Store(imap.UIDSetNum(junkA), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{"$Junk"}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	if got := e.bayes.TrainedCount(pollTestUser); got != 1 {
		t.Fatalf("trained after move and flag = %d, want 1", got)
	}
	selectBox(t, c, "INBOX")
	if _, err := c.Move(imap.UIDSetNum(imap.UID(uidB)), "Junk").Wait(); err != nil {
		t.Fatal(err)
	}
	e.wantMarker(pollTestUser, "mB", store.BayesSpam)
	if got := e.bayes.TrainedCount(pollTestUser); got != 2 {
		t.Fatalf("trained count = %d, want 2", got)
	}
}

func TestIMAPWebReportThenClientReportCountsOnce(t *testing.T) {
	e := newSpamEnv(t, 2)
	uid := e.deliverOwn("INBOX", "m1", 0)
	// The web handler reports through this same Reporter.
	if out, err := e.reporter.Report(t.Context(), pollTestUser, "m1", true); err != nil || out != antispam.OutcomeTrained {
		t.Fatalf("web report: %v %v", out, err)
	}
	c := e.start()
	selectBox(t, c, "INBOX")
	if err := c.Store(imap.UIDSetNum(imap.UID(uid)), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{"$Junk"}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	if got := e.bayes.TrainedCount(pollTestUser); got != 1 {
		t.Fatalf("trained count = %d, want 1", got)
	}
	// One token spent, one left: the client's report used none.
	if !e.limiter.Allow(pollTestUser) {
		t.Fatal("the repeat report spent a token")
	}
	if e.limiter.Allow(pollTestUser) {
		t.Fatal("budget should now be spent")
	}
}

func TestIMAPSpamReportRateLimited(t *testing.T) {
	e := newSpamEnv(t, 1)
	uid1 := e.deliverOwn("INBOX", "m1", 0)
	uid2 := e.deliverOwn("INBOX", "m2", 0)
	c := e.start()
	selectBox(t, c, "INBOX")
	set := imap.UIDSetNum(imap.UID(uid1), imap.UID(uid2))
	if _, err := c.Move(set, "Junk").Wait(); err != nil {
		t.Fatalf("MOVE must still succeed when the budget is spent: %v", err)
	}
	if e.count(pollTestUser, "Junk") != 2 || e.count(pollTestUser, "INBOX") != 0 {
		t.Fatalf("Junk %d, INBOX %d", e.count(pollTestUser, "Junk"), e.count(pollTestUser, "INBOX"))
	}
	e.wantMarker(pollTestUser, "m1", store.BayesSpam)
	e.wantMarker(pollTestUser, "m2", "")
	if got := e.bayes.TrainedCount(pollTestUser); got != 1 {
		t.Fatalf("trained count = %d, want 1", got)
	}

	// A flag past the budget stores the keyword and answers OK too.
	selectBox(t, c, "Junk")
	junk2 := e.uidOf(pollTestUser, "Junk", "m2")
	if err := c.Store(imap.UIDSetNum(junk2), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{"$Junk"}}, nil).Close(); err != nil {
		t.Fatalf("STORE past the budget: %v", err)
	}
	e.wantMarker(pollTestUser, "m2", "")
}

func TestIMAPSpamReportNeverFailsTheCommand(t *testing.T) {
	e := newSpamEnv(t, 100)
	e.applier.failPut = func(cmd *bongov1.RaftCommand) error {
		if store.IsBayesSyntheticCommand(cmd.Key) {
			return fmt.Errorf("raft unavailable")
		}
		return nil
	}
	uid := e.deliverOwn("INBOX", "m1", 0)
	c := e.start()
	selectBox(t, c, "INBOX")
	if _, err := c.Move(imap.UIDSetNum(imap.UID(uid)), "Junk").Wait(); err != nil {
		t.Fatalf("MOVE failed because training failed: %v", err)
	}
	if e.count(pollTestUser, "Junk") != 1 {
		t.Fatal("message did not move")
	}
	e.wantMarker(pollTestUser, "m1", "")
}

func TestIMAPSharedFoldersNeverTrain(t *testing.T) {
	// Control: the same wiring trains an own-folder move, so the absences
	// below are not a missing dispatch.
	t.Run("control", func(t *testing.T) {
		e := newSpamEnv(t, 100)
		uid := e.deliverOwn("INBOX", "m1", 0)
		c := e.start()
		selectBox(t, c, "INBOX")
		if _, err := c.Move(imap.UIDSetNum(imap.UID(uid)), "Junk").Wait(); err != nil {
			t.Fatal(err)
		}
		e.wantMarker(pollTestUser, "m1", store.BayesSpam)
	})

	untrained := func(e *spamEnv, guids ...string) {
		e.t.Helper()
		for _, g := range guids {
			e.wantMarker(pollTestUser, g, "")
			e.wantMarker(shOwner, g, "")
		}
		if e.bayes.TrainedCount(pollTestUser) != 0 || e.bayes.TrainedCount(shOwner) != 0 {
			e.t.Fatal("something was trained")
		}
	}

	t.Run("flag in a shared folder", func(t *testing.T) {
		e := newSpamEnv(t, 100)
		e.grant("Work", "lrswtea")
		c := e.start()
		selectBox(t, c, shWork)
		if err := c.Store(imap.UIDSetNum(imap.UID(e.uids[0])), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{"$Junk"}}, nil).Close(); err != nil {
			t.Fatalf("STORE: %v", err)
		}
		untrained(e, "g0", "g1")
	})

	t.Run("move from a shared folder into own Junk", func(t *testing.T) {
		e := newSpamEnv(t, 100)
		e.grant("Work", "lrswtea")
		c := e.start()
		selectBox(t, c, shWork)
		if _, err := c.Move(imap.UIDSetNum(imap.UID(e.uids[0])), "Junk").Wait(); err != nil {
			t.Fatalf("MOVE: %v", err)
		}
		if e.count(pollTestUser, "Junk") != 1 {
			t.Fatal("message did not arrive")
		}
		untrained(e, "g0", "g1")
		msgs, _ := e.ms.ListMessages(pollTestUser, "Junk")
		e.wantMarker(pollTestUser, msgs[0].MailGuid, "")
	})

	t.Run("copy from a shared folder into own Junk", func(t *testing.T) {
		e := newSpamEnv(t, 100)
		e.grant("Work", "lrswtea")
		c := e.start()
		selectBox(t, c, shWork)
		if _, err := c.Copy(imap.UIDSetNum(imap.UID(e.uids[0])), "Junk").Wait(); err != nil {
			t.Fatalf("COPY: %v", err)
		}
		untrained(e, "g0", "g1")
		msgs, _ := e.ms.ListMessages(pollTestUser, "Junk")
		e.wantMarker(pollTestUser, msgs[0].MailGuid, "")
	})

	t.Run("move from own folder into a shared Junk", func(t *testing.T) {
		e := newSpamEnv(t, 100)
		if err := e.ms.CreateMailbox(shOwner, "Junk"); err != nil {
			t.Fatal(err)
		}
		id, err := e.ms.EnsureMailboxID(shOwner, "Junk")
		if err != nil {
			t.Fatal(err)
		}
		e.ids["Junk"] = id
		e.grant("Junk", "lrswtei")
		uid := e.deliverOwn("INBOX", "m1", 0)
		c := e.start()
		selectBox(t, c, "INBOX")
		if _, err := c.Move(imap.UIDSetNum(imap.UID(uid)), "Other Users/own1@example.test/Junk").Wait(); err != nil {
			t.Fatalf("MOVE: %v", err)
		}
		if e.count(shOwner, "Junk") != 1 {
			t.Fatal("message did not arrive")
		}
		untrained(e, "m1")
	})

	t.Run("copy from own folder into a shared Junk", func(t *testing.T) {
		e := newSpamEnv(t, 100)
		if err := e.ms.CreateMailbox(shOwner, "Junk"); err != nil {
			t.Fatal(err)
		}
		id, err := e.ms.EnsureMailboxID(shOwner, "Junk")
		if err != nil {
			t.Fatal(err)
		}
		e.ids["Junk"] = id
		e.grant("Junk", "lrswtei")
		uid := e.deliverOwn("INBOX", "m1", 0)
		c := e.start()
		selectBox(t, c, "INBOX")
		if _, err := c.Copy(imap.UIDSetNum(imap.UID(uid)), "Other Users/own1@example.test/Junk").Wait(); err != nil {
			t.Fatalf("COPY: %v", err)
		}
		untrained(e, "m1")
	})
}

func TestSpamDirections(t *testing.T) {
	tests := []struct {
		src, dst string
		spam, ok bool
	}{
		{"INBOX", "Junk", true, true},
		{"INBOX", "Junk/Old", true, true},
		{"Junk", "INBOX", false, true},
		{"Junk/Old", "Archive", false, true},
		{"Junk", "Trash", false, false},
		{"Junk", "Trash/Old", false, false},
		{"Junk", "Junk/Old", false, false},
		{"INBOX", "Archive", false, false},
		{"INBOX", "Junkyard", false, false},
	}
	for _, tt := range tests {
		spam, ok := moveSpamDirection(tt.src, tt.dst)
		if spam != tt.spam || ok != tt.ok {
			t.Errorf("%s -> %s = %v,%v want %v,%v", tt.src, tt.dst, spam, ok, tt.spam, tt.ok)
		}
	}
}
