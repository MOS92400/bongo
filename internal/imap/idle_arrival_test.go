package imap

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"

	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// These tests pin refreshForArrival, the IDLE new-mail path that extends the
// session's view with only the messages after its newest one instead of
// listing the whole mailbox. Which path ran is told apart by pointer identity:
// the incremental path keeps the *MailboxMessage values the session already
// held, while a full ListMessages returns fresh ones.

func cachedUIDs(s *session) []uint32 {
	uids := make([]uint32, len(s.cachedMsgs))
	for i, m := range s.cachedMsgs {
		uids[i] = m.Uid
	}
	return uids
}

// assertViewMatchesStore checks that the session's server view and the
// client's view are both exactly what a full listing gives now.
func assertViewMatchesStore(t *testing.T, s *session, ms *store.MailboxStore, mailbox string) {
	t.Helper()

	all, err := ms.ListMessages(pollTestUser, mailbox)
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	if len(all) != len(s.cachedMsgs) {
		t.Fatalf("cachedMsgs UIDs = %v, store holds %d messages", cachedUIDs(s), len(all))
	}
	for i, m := range all {
		got := s.cachedMsgs[i]
		if got.Uid != m.Uid || got.MailGuid != m.MailGuid {
			t.Fatalf("cachedMsgs[%d] = uid %d guid %q, store has uid %d guid %q",
				i, got.Uid, got.MailGuid, m.Uid, m.MailGuid)
		}
	}
	if !slices.Equal(s.reportedUIDs, cachedUIDs(s)) {
		t.Fatalf("reportedUIDs = %v, want %v", s.reportedUIDs, cachedUIDs(s))
	}
}

func storeCount(t *testing.T, ms *store.MailboxStore, mailbox string) uint32 {
	t.Helper()
	total, _, _, err := ms.CountMessages(pollTestUser, mailbox)
	if err != nil {
		t.Fatalf("CountMessages: %v", err)
	}
	return total
}

func TestRefreshForArrival(t *testing.T) {
	tests := []struct {
		name string
		// initial messages present at SELECT
		initial int
		// prepare runs after SELECT and before the arrivals; it may disturb
		// the session or the store
		prepare func(t *testing.T, s *session, ms *store.MailboxStore)
		// arrivals delivered after prepare
		arrivals int
		// existsCount overrides the notification's count when non-nil
		existsCount     func(actual uint32) uint32
		wantIncremental bool
	}{
		{
			name:            "one arrival is read incrementally",
			initial:         3,
			arrivals:        1,
			wantIncremental: true,
		},
		{
			name:            "several arrivals crossing a digit boundary",
			initial:         8,
			arrivals:        4,
			wantIncremental: true,
		},
		{
			name:     "empty cache falls back",
			initial:  0,
			arrivals: 1,
		},
		{
			name:     "store count of zero falls back",
			initial:  3,
			arrivals: 1,
			existsCount: func(uint32) uint32 {
				return 0
			},
		},
		{
			name:     "count disagreeing with the notification falls back",
			initial:  3,
			arrivals: 2,
			// The notification for the first of two arrivals carries the count
			// before the second; the tail already holds both.
			existsCount: func(actual uint32) uint32 { return actual - 1 },
		},
		{
			name:    "unannounced expunge falls back",
			initial: 3,
			prepare: func(t *testing.T, s *session, ms *store.MailboxStore) {
				// Removed while the session was not told: its views still
				// hold uid 2, and only the count can show it is gone.
				expungePollTestMessage(t, ms, "Work", 2)
			},
			arrivals: 1,
		},
		{
			name:    "client view differing from cache falls back",
			initial: 3,
			prepare: func(t *testing.T, s *session, ms *store.MailboxStore) {
				// IDLE told the client uid 1 was expunged but left the cache.
				expungePollTestMessage(t, ms, "Work", 1)
				s.dropReported(1)
			},
			arrivals: 1,
		},
		{
			name:    "client view differing from cache with a matching count falls back",
			initial: 3,
			prepare: func(t *testing.T, s *session, ms *store.MailboxStore) {
				expungePollTestMessage(t, ms, "Work", 2)
				s.dropReported(2)
			},
			arrivals: 1,
			// A count taken before the expunge landed: cache plus tail
			// matches it, so only the cache/client agreement check stands
			// between the client and a view that brings uid 2 back.
			existsCount: func(actual uint32) uint32 { return actual + 1 },
		},
		{
			name:    "client view with different UIDs from cache falls back",
			initial: 3,
			prepare: func(t *testing.T, s *session, ms *store.MailboxStore) {
				// Same length, different contents: the client was told of a
				// UID the cache does not hold.
				expungePollTestMessage(t, ms, "Work", 2)
				s.reportedUIDs = []uint32{1, 3, 4}
			},
			arrivals:    1,
			existsCount: func(actual uint32) uint32 { return actual + 1 },
		},
		{
			name:    "changed UIDVALIDITY falls back",
			initial: 3,
			prepare: func(t *testing.T, s *session, ms *store.MailboxStore) {
				s.selUIDValidity++
			},
			arrivals: 1,
		},
		{
			name:    "UIDs going backwards falls back",
			initial: 3,
			prepare: func(t *testing.T, s *session, ms *store.MailboxStore) {
				// The mailbox is replaced and UIDs start again at 1. The
				// recreate can land in the same second and so keep its
				// UIDVALIDITY; the newest cached message no longer being at
				// its UID is what must catch it.
				if err := ms.DeleteMailbox(pollTestUser, "Work"); err != nil {
					t.Fatalf("DeleteMailbox: %v", err)
				}
				if err := ms.CreateMailbox(pollTestUser, "Work"); err != nil {
					t.Fatalf("CreateMailbox: %v", err)
				}
				meta, err := ms.GetMailbox(pollTestUser, "Work")
				if err != nil {
					t.Fatalf("GetMailbox: %v", err)
				}
				s.selUIDValidity = meta.UidValidity
				for i := range 3 {
					deliverPollTestMessage(t, ms, "Work", fmt.Sprintf("replacement-%d", i))
				}
			},
			// Four in the new mailbox, uid 4 after the cached uid 3: the
			// count alone would match.
			arrivals: 1,
		},
		{
			name:    "out of order cache falls back",
			initial: 3,
			prepare: func(t *testing.T, s *session, ms *store.MailboxStore) {
				s.cachedMsgs[0], s.cachedMsgs[1] = s.cachedMsgs[1], s.cachedMsgs[0]
				s.setReported(s.cachedMsgs)
			},
			arrivals: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ms, _ := newPollTestStore(t, "Work")
			for i := range tc.initial {
				deliverPollTestMessage(t, ms, "Work", fmt.Sprintf("initial-%d", i))
			}
			s := newPollTestSession(t, ms, "Work")
			if tc.prepare != nil {
				tc.prepare(t, s, ms)
			}
			before := slices.Clone(s.cachedMsgs)

			for i := range tc.arrivals {
				deliverPollTestMessage(t, ms, "Work", fmt.Sprintf("arrival-%d", i))
			}
			count := storeCount(t, ms, "Work")
			if tc.existsCount != nil {
				count = tc.existsCount(count)
			}

			s.refreshForArrival(count)

			assertViewMatchesStore(t, s, ms, "Work")
			kept := len(before) > 0 && len(s.cachedMsgs) > 0 && s.cachedMsgs[0] == before[0]
			if kept != tc.wantIncremental {
				t.Fatalf("incremental path taken = %v, want %v", kept, tc.wantIncremental)
			}

			// The client has been told; a poll right after must say nothing.
			w := &recordingUpdateWriter{allowExpunge: true}
			if err := s.pollUpdates(w, true); err != nil {
				t.Fatalf("pollUpdates: %v", err)
			}
			if !w.silent() {
				t.Fatalf("poll after the arrival sent EXISTS %v EXPUNGE %v, want nothing",
					w.numMessages, w.expunged)
			}
		})
	}
}

// TestIdleArrivalsThenExpungeOverTheWire drives the incremental path through a
// real IDLE: two arrivals are announced, then removals while still idling must
// reach the client with the sequence numbers of its own view, and the NOOP
// after DONE must repeat none of it.
func TestIdleArrivalsThenExpungeOverTheWire(t *testing.T) {
	ms, ps := newPollTestStore(t, "INBOX")
	for i := range 3 {
		deliverPollTestMessage(t, ms, "INBOX", fmt.Sprintf("initial-%d", i))
	}
	addr := startPollTestServer(t, ms, ps)

	updates := &mailboxUpdates{}
	observer := dialPollTestClient(t, addr, updates)
	if _, err := observer.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("SELECT INBOX: %v", err)
	}
	idle, err := observer.Idle()
	if err != nil {
		t.Fatalf("IDLE: %v", err)
	}

	// One at a time, so each notification's count matches what is there.
	uid4 := deliverPollTestMessage(t, ms, "INBOX", "arrival-1")
	waitFor(t, "EXISTS 4", func() bool { return slices.Contains(updates.exists(), 4) })
	uid5 := deliverPollTestMessage(t, ms, "INBOX", "arrival-2")
	waitFor(t, "EXISTS 5", func() bool { return slices.Contains(updates.exists(), 5) })

	actor := dialPollTestClient(t, addr, nil)
	if _, err := actor.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("actor SELECT INBOX: %v", err)
	}
	deleteAndExpungeByUID(t, actor, uid4)
	waitFor(t, "the first EXPUNGE", func() bool { return len(updates.expunges()) == 1 })
	deleteAndExpungeByUID(t, actor, 2)
	waitFor(t, "the second EXPUNGE", func() bool { return len(updates.expunges()) == 2 })

	if err := idle.Close(); err != nil {
		t.Fatalf("ending IDLE: %v", err)
	}
	if err := idle.Wait(); err != nil {
		t.Fatalf("IDLE wait: %v", err)
	}
	assertSeqNums(t, updates.exists(), []uint32{4, 5}, "EXISTS during IDLE")
	assertSeqNums(t, updates.expunges(), []uint32{4, 2}, "EXPUNGE during IDLE")

	updates.reset()
	if err := observer.Noop().Wait(); err != nil {
		t.Fatalf("NOOP: %v", err)
	}
	if got, gone := updates.exists(), updates.expunges(); len(got) != 0 || len(gone) != 0 {
		t.Fatalf("NOOP after IDLE sent EXISTS %v EXPUNGE %v, want nothing", got, gone)
	}

	// The client now holds uids 1, 3, 5; uid 5 is its message 3.
	data, err := observer.Fetch(imap.SeqSetNum(3), &imap.FetchOptions{UID: true}).Collect()
	if err != nil {
		t.Fatalf("FETCH 3: %v", err)
	}
	if len(data) != 1 || data[0].UID != imap.UID(uid5) {
		t.Fatalf("FETCH 3 returned %+v, want uid %d", data, uid5)
	}
}

// TestRefreshForArrivalThenExpungeMapsSequenceNumbers checks the view built
// incrementally numbers messages as a full listing would: an expunge after it
// reaches the client as the right sequence number.
func TestRefreshForArrivalThenExpungeMapsSequenceNumbers(t *testing.T) {
	ms, _ := newPollTestStore(t, "INBOX")
	for i := range 3 {
		deliverPollTestMessage(t, ms, "INBOX", fmt.Sprintf("initial-%d", i))
	}
	s := newPollTestSession(t, ms, "INBOX")
	first := s.cachedMsgs[0]

	uid4 := deliverPollTestMessage(t, ms, "INBOX", "arrival-1")
	uid5 := deliverPollTestMessage(t, ms, "INBOX", "arrival-2")
	s.refreshForArrival(storeCount(t, ms, "INBOX"))
	if s.cachedMsgs[0] != first {
		t.Fatal("refresh listed the whole mailbox; the incremental path was not taken")
	}

	if got := s.reportedSeqNum(uid5); got != 5 {
		t.Fatalf("reportedSeqNum(uid %d) = %d, want 5", uid5, got)
	}

	// Another connection removes uid 2 and the new uid 4.
	expungePollTestMessage(t, ms, "INBOX", 2)
	expungePollTestMessage(t, ms, "INBOX", uid4)

	w := &recordingUpdateWriter{allowExpunge: true}
	if err := s.pollUpdates(w, true); err != nil {
		t.Fatalf("pollUpdates: %v", err)
	}
	assertSeqNums(t, w.expunged, []uint32{4, 2}, "EXPUNGE sequence numbers")
	if len(w.numMessages) != 0 {
		t.Fatalf("poll sent EXISTS %v, want none", w.numMessages)
	}
	if got := s.reportedSeqNum(uid5); got != 3 {
		t.Fatalf("after the expunges reportedSeqNum(uid %d) = %d, want 3", uid5, got)
	}
}

// TestRefreshForArrivalSharedMailbox runs the incremental path for a folder
// owned by another user, so it reads the owner's mailbox and not the session
// user's.
func TestRefreshForArrivalSharedMailbox(t *testing.T) {
	ms, _ := newPollTestStore(t, "INBOX")
	const owner = "owner1"
	if err := ms.CreateMailbox(owner, "Team"); err != nil {
		t.Fatalf("CreateMailbox: %v", err)
	}
	deliver := func(guid string) {
		t.Helper()
		if _, err := ms.DeliverMessage(owner, "Team", &bongov1.MailMeta{Guid: guid}, 0); err != nil {
			t.Fatalf("DeliverMessage(%q): %v", guid, err)
		}
	}
	deliver("team-1")
	deliver("team-2")
	// A message of the same name in the session user's own mailbox must not
	// leak in.
	if err := ms.CreateMailbox(pollTestUser, "Team"); err != nil {
		t.Fatalf("CreateMailbox own: %v", err)
	}
	deliverPollTestMessage(t, ms, "Team", "own-1")
	deliverPollTestMessage(t, ms, "Team", "own-2")
	deliverPollTestMessage(t, ms, "Team", "own-3")

	msgs, err := ms.ListMessages(owner, "Team")
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	meta, err := ms.GetMailbox(owner, "Team")
	if err != nil {
		t.Fatalf("GetMailbox: %v", err)
	}
	s := newPollTestSession(t, ms, "INBOX")
	s.selectedMailbox = "Shared/owner/Team"
	s.selShared, s.selOwner, s.selName = true, owner, "Team"
	s.cachedMsgs = msgs
	s.setReported(msgs)
	s.selUIDValidity = meta.UidValidity
	first := s.cachedMsgs[0]

	deliver("team-3")
	total, _, _, err := ms.CountMessages(owner, "Team")
	if err != nil {
		t.Fatalf("CountMessages: %v", err)
	}
	s.refreshForArrival(total)

	if s.cachedMsgs[0] != first {
		t.Fatal("refresh listed the whole mailbox; the incremental path was not taken")
	}
	var guids []string
	for _, m := range s.cachedMsgs {
		guids = append(guids, m.MailGuid)
	}
	if want := []string{"team-1", "team-2", "team-3"}; !slices.Equal(guids, want) {
		t.Fatalf("shared view guids = %v, want %v", guids, want)
	}
	if !slices.Equal(s.reportedUIDs, []uint32{1, 2, 3}) {
		t.Fatalf("reportedUIDs = %v, want [1 2 3]", s.reportedUIDs)
	}
}

// TestIdleReportsArrivalBeforeSubscription pins the window between the last
// command's Poll and IDLE subscribing: mail delivered there is announced by
// the catch-up diff at IDLE entry, not left until the client leaves IDLE.
func TestIdleReportsArrivalBeforeSubscription(t *testing.T) {
	t.Run("inbox", func(t *testing.T) {
		ms, ps := newPollTestStore(t, "INBOX")
		for i := range 2 {
			deliverPollTestMessage(t, ms, "INBOX", fmt.Sprintf("initial-%d", i))
		}
		addr := startPollTestServer(t, ms, ps)
		updates := &mailboxUpdates{}
		c := dialPollTestClient(t, addr, updates)
		if _, err := c.Select("INBOX", nil).Wait(); err != nil {
			t.Fatal(err)
		}
		// Delivered after the SELECT baseline and before IDLE exists.
		deliverPollTestMessage(t, ms, "INBOX", "early")
		idle, err := c.Idle()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = idle.Close() }()
		waitFor(t, "EXISTS 3", func() bool { return slices.Contains(updates.exists(), 3) })
	})
	t.Run("shared", func(t *testing.T) {
		e := newSharedEnv(t)
		e.grant("Work", "lr")
		updates := &mailboxUpdates{}
		c := dialPollTestClient(t, e.startServer(), updates)
		if _, err := c.Select(shWork, nil).Wait(); err != nil {
			t.Fatal(err)
		}
		if _, err := e.ms.DeliverMessage(shOwner, "Work", &bongov1.MailMeta{Guid: "early", Subject: "early", ReceivedAt: time.Now().Unix()}, 0); err != nil {
			t.Fatal(err)
		}
		idle, err := c.Idle()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = idle.Close() }()
		waitFor(t, "EXISTS 3", func() bool { return slices.Contains(updates.exists(), 3) })
	})
}

// lockedUpdateWriter is a recordingUpdateWriter safe to read while idle runs in
// another goroutine.
type lockedUpdateWriter struct {
	mu sync.Mutex
	w  recordingUpdateWriter
}

func (l *lockedUpdateWriter) WriteNumMessages(n uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.WriteNumMessages(n)
}

func (l *lockedUpdateWriter) WriteExpunge(seqNum uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.WriteExpunge(seqNum)
}

func (l *lockedUpdateWriter) WriteMessageFlags(seqNum uint32, uid imap.UID, flags []imap.Flag) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.WriteMessageFlags(seqNum, uid, flags)
}

func (l *lockedUpdateWriter) exists() []uint32 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.w.numMessages)
}

// TestIdleNewMailAtOrBelowShownCount pins what IDLE does with a NewMail
// notification whose count the client has already been shown: a duplicate
// sends nothing, and a count of 0 (the store's scan failed) still gets the
// real arrival to the client, by a diff against the store.
func TestIdleNewMailAtOrBelowShownCount(t *testing.T) {
	tests := []struct {
		name string
		// run happens while idling; it notifies and returns the EXISTS
		// counts the client must have seen, in order, once it is done
		run func(t *testing.T, ms *store.MailboxStore, n *Notifier) []uint32
	}{
		{
			name: "duplicate of the catch-up is not repeated",
			run: func(t *testing.T, ms *store.MailboxStore, n *Notifier) []uint32 {
				// The catch-up reported 3; a late notification for the same
				// arrival says 3 again, then a real arrival says 4.
				n.Notify(pollTestUser, "INBOX", Notification{Type: NotifNewMail, ExistsCount: 3})
				deliverPollTestMessage(t, ms, "INBOX", "next")
				n.Notify(pollTestUser, "INBOX", Notification{Type: NotifNewMail, ExistsCount: 4})
				return []uint32{3, 4}
			},
		},
		{
			name: "count of zero still announces the arrival",
			run: func(t *testing.T, ms *store.MailboxStore, n *Notifier) []uint32 {
				deliverPollTestMessage(t, ms, "INBOX", "next")
				n.Notify(pollTestUser, "INBOX", Notification{Type: NotifNewMail, ExistsCount: 0})
				return []uint32{3, 4}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ms, _ := newPollTestStore(t, "INBOX")
			for i := range 2 {
				deliverPollTestMessage(t, ms, "INBOX", fmt.Sprintf("initial-%d", i))
			}
			s := newPollTestSession(t, ms, "INBOX")
			n := NewNotifier()
			s.notifier = n
			// Arrives before IDLE, so the catch-up announces EXISTS 3, and
			// seeing it means idle has subscribed.
			deliverPollTestMessage(t, ms, "INBOX", "early")

			w := &lockedUpdateWriter{}
			w.w.allowExpunge = true
			stop := make(chan struct{})
			done := make(chan error, 1)
			go func() { done <- s.idle(w, stop) }()
			waitFor(t, "catch-up EXISTS 3", func() bool { return slices.Contains(w.exists(), 3) })

			want := tc.run(t, ms, n)
			last := want[len(want)-1]
			waitFor(t, fmt.Sprintf("EXISTS %d", last), func() bool { return slices.Contains(w.exists(), last) })
			close(stop)
			if err := <-done; err != nil {
				t.Fatalf("idle: %v", err)
			}
			assertSeqNums(t, w.exists(), want, "EXISTS during IDLE")
		})
	}
}
