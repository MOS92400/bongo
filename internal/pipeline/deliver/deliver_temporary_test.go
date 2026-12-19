package deliver

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/raft"

	"github.com/bongo-project/bongo/internal/mail"
	"github.com/bongo-project/bongo/internal/pipeline"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// healingApplier succeeds for the first okCalls calls, then fails with err
// until heal is set. It records the commands that succeeded.
type healingApplier struct {
	okCalls int
	err     error
	healed  bool
	calls   int
	applied []*bongov1.RaftCommand
}

func (h *healingApplier) ApplyCommand(cmd *bongov1.RaftCommand, _ time.Duration) error {
	h.calls++
	if h.healed || h.calls <= h.okCalls {
		h.applied = append(h.applied, cmd)
		return nil
	}
	return h.err
}

// TestDeliverTemporaryFailureRetryDoesNotDeliverTwice fails the third write of
// a two-recipient, one-copy envelope with an error proving it never entered
// the log. The failure is temporary, the envelope records the two destinations
// already written, and the retry writes only the missing two.
func TestDeliverTemporaryFailureRetryDoesNotDeliverTwice(t *testing.T) {
	raw := minimalMessage("bob@example.com", "alice@example.com", "Retry", "Hi\r\n")
	synctest.Test(t, func(t *testing.T) {
		applier := &healingApplier{okCalls: 2, err: raftApplyErr(raft.ErrEnqueueTimeout)}
		env := retryEnv()
		proc := newRetryProc(applier)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := proc.Process(ctx, env, strings.NewReader(raw))
		if !errors.Is(err, pipeline.ErrTemporary) {
			t.Fatalf("first run error = %v, want a temporary one", err)
		}
		if len(env.DeliveredDestinations) != 2 {
			t.Fatalf("progress = %v, want the two destinations of the first recipient", env.DeliveredDestinations)
		}
		if pipeline.HasFlag(env.Flags, pipeline.MsgFlagDelivered) {
			t.Fatal("envelope marked delivered after a failure")
		}

		applier.healed = true
		if _, err := proc.Process(context.Background(), env, strings.NewReader(raw)); err != nil {
			t.Fatalf("retry: %v", err)
		}
		if len(applier.applied) != 4 {
			t.Fatalf("applied %d commands over both runs, want exactly 4 (one per destination)", len(applier.applied))
		}
		seen := map[string]bool{}
		for _, cmd := range applier.applied {
			m := unmarshalMailMeta(t, cmd)
			if seen[m.Guid] {
				t.Errorf("guid %s written twice", m.Guid)
			}
			seen[m.Guid] = true
		}
		if len(env.DeliveredDestinations) != 4 {
			t.Errorf("progress = %v, want 4 destinations", env.DeliveredDestinations)
		}
	})
}

// TestDeliverClassifiesApplyErrors pins which failures are temporary: only
// those that provably never entered the log. Anything that may have committed
// stays permanent, as does a plain failure.
func TestDeliverClassifiesApplyErrors(t *testing.T) {
	raw := minimalMessage("bob@example.com", "alice@example.com", "Retry", "Hi\r\n")
	for _, tc := range []struct {
		name          string
		err           error
		wantTemporary bool
	}{
		{"enqueue timeout", raftApplyErr(raft.ErrEnqueueTimeout), true},
		{"not leader", raftApplyErr(raft.ErrNotLeader), true},
		{"apply timeout", errors.New("raft apply: timed out"), false},
		{"leadership lost", raftApplyErr(raft.ErrLeadershipLost), false},
		{"other", errors.New("fsm refused"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				applier := &healingApplier{err: tc.err}
				_, err := newRetryProc(applier).Process(ctx, retryEnv(), strings.NewReader(raw))
				if err == nil {
					t.Fatal("want an error")
				}
				if got := errors.Is(err, pipeline.ErrTemporary); got != tc.wantTemporary {
					t.Errorf("temporary = %v, want %v (err %v)", got, tc.wantTemporary, err)
				}
			})
		})
	}
}

// TestDeliverAbandonedBeforeDeliveryIsTemporary: a budget that ended before
// the first write left nothing behind, so a later attempt is safe.
func TestDeliverAbandonedBeforeDeliveryIsTemporary(t *testing.T) {
	raw := minimalMessage("bob@example.com", "alice@example.com", "Retry", "Hi\r\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	applier := &healingApplier{healed: true}
	_, err := newRetryProc(applier).Process(ctx, retryEnv(), strings.NewReader(raw))
	if !errors.Is(err, pipeline.ErrTemporary) {
		t.Fatalf("err = %v, want a temporary error", err)
	}
	if applier.calls != 0 {
		t.Errorf("applier called %d times, want 0", applier.calls)
	}
}

// TestDeliverRetryDoesNotRelaySRSBounceTwice puts an SRS bounce recipient
// before a local one whose write fails temporarily. The relay is an outbound
// enqueue inside the recipient loop, so the retry must not repeat it.
func TestDeliverRetryDoesNotRelaySRSBounceTwice(t *testing.T) {
	valid, err := srsCodecAt(17, srsNow).Forward("bob@example.org", "hosted.example")
	if err != nil {
		t.Fatal(err)
	}
	raw := minimalMessage("MAILER-DAEMON <postmaster@dest.example>", "x@y.example", "Undelivered", "bounce\r\n")
	synctest.Test(t, func(t *testing.T) {
		applier := &healingApplier{err: raftApplyErr(raft.ErrEnqueueTimeout)}
		queuer := &mockQueuer{}
		proc := NewDeliverProcessor(applier, catchAllResolver{mockResolver{mapping: map[string]string{
			"alice@hosted.example": "user-alice",
		}}}, newTestLogger())
		proc.SetQueuer(queuer)
		proc.SetHostedDomains(hosted)
		proc.SetSRS(srsCodecAt(17, srsNow))
		env := bounceEnv("", valid, "")
		env.Recipients = append(env.Recipients, "alice@hosted.example")

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := proc.Process(ctx, env, strings.NewReader(raw)); !errors.Is(err, pipeline.ErrTemporary) {
			t.Fatalf("first run error = %v, want a temporary one", err)
		}
		if len(queuer.messages) != 1 {
			t.Fatalf("relayed %d bounces on the first run, want 1", len(queuer.messages))
		}

		applier.healed = true
		if _, err := proc.Process(context.Background(), env, strings.NewReader(raw)); err != nil {
			t.Fatalf("retry: %v", err)
		}
		if len(queuer.messages) != 1 {
			t.Errorf("relayed %d bounces over both runs, want 1", len(queuer.messages))
		}
		if len(applier.applied) != 1 {
			t.Errorf("local writes = %d, want 1", len(applier.applied))
		}
	})
}

// TestDeliverRetryDoesNotAnswerBookingTwice answers a resource's booking
// request, then fails the next recipient's write with an error proving it
// never entered the log. The envelope records the answered booking, so the
// retry writes only the missing mail and neither answers the organiser again
// nor repeats the resource's delivery report.
func TestDeliverRetryDoesNotAnswerBookingTwice(t *testing.T) {
	raw := requestMessage("Bob@Example.org")
	roomAnswers := func(f *fakeBookings) int {
		n := 0
		for _, c := range f.calls {
			if c.userID == "user-room" {
				n++
			}
		}
		return n
	}
	synctest.Test(t, func(t *testing.T) {
		applier := &healingApplier{err: raftApplyErr(raft.ErrEnqueueTimeout)}
		proc := NewDeliverProcessor(applier, &mockResolver{mapping: map[string]string{
			"room@example.com":  "user-room",
			"alice@example.com": "user-alice",
		}}, newTestLogger())
		// Only the room is a resource. The answerer stores nothing; its store
		// only counts writes made before each call.
		bookings := &fakeBookings{store: &mockApplier{}, handled: true, resources: map[string]bool{"user-room": true}}
		proc.SetResourceBookings(bookings)
		rep := &fakeReporter{}
		proc.SetDeliveryReporter(rep)
		env := &bongov1.QueueEnvelope{
			Id: "env-book-retry", Sender: "bob@example.org",
			Recipients: []string{"room@example.com", "alice@example.com"},
			ReceivedAt: time.Now().Unix(), BlobHash: "h", SpfResult: "pass",
			DsnNotify: mail.NotifySuccess,
			Stages:    []*bongov1.StageResult{{Stage: "antispam", DmarcResult: "pass"}},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := proc.Process(ctx, env, strings.NewReader(raw)); !errors.Is(err, pipeline.ErrTemporary) {
			t.Fatalf("first run error = %v, want a temporary one", err)
		}
		if n := roomAnswers(bookings); n != 1 {
			t.Fatalf("booking answered %d times on the first run, want 1", n)
		}
		if !slices.Contains(env.DeliveredDestinations, destinationKey("room@example.com", "booking")) {
			t.Fatalf("delivered destinations = %v, want the answered booking recorded", env.DeliveredDestinations)
		}

		applier.healed = true
		if _, err := proc.Process(context.Background(), env, strings.NewReader(raw)); err != nil {
			t.Fatalf("retry: %v", err)
		}
		if n := roomAnswers(bookings); n != 1 {
			t.Errorf("booking answered %d times over both runs, want 1", n)
		}
		if len(applier.applied) != 1 {
			t.Errorf("local writes = %d, want 1 (alice only; the answered booking is not stored)", len(applier.applied))
		}
		reports := map[string]int{}
		for _, rcpts := range rep.recipients {
			for _, r := range rcpts {
				reports[r]++
			}
		}
		if reports["room@example.com"] != 1 || reports["alice@example.com"] != 1 {
			t.Errorf("delivery reports per recipient = %v, want one each", reports)
		}
	})
}
