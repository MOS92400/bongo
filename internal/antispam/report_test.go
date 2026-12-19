package antispam

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// bayesApplier interprets Bayes commands as the FSM does and writes anything
// else through, so a trained message really leaves its marker.
type bayesApplier struct{ ps *store.PebbleStore }

func (a bayesApplier) ApplyCommand(cmd *bongov1.RaftCommand, _ time.Duration) error {
	if cmd.Op == bongov1.Op_OP_PUT && store.IsBayesSyntheticCommand(cmd.Key) {
		return store.ApplyBayesTrainCommand(a.ps, cmd)
	}
	return a.ps.Set(cmd.Key, cmd.Value)
}

type countingLimiter struct {
	allow bool
	calls int
}

func (l *countingLimiter) Allow(string) bool { l.calls++; return l.allow }

type reportEnv struct {
	ps    *store.PebbleStore
	blobs *store.BlobStore
	bayes *BayesFilter
}

func newReportEnv(t *testing.T) *reportEnv {
	t.Helper()
	ps, err := store.NewPebbleStore(t.TempDir() + "/pebble")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ps.Close() })
	blobs, err := store.NewBlobStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &reportEnv{ps: ps, blobs: blobs, bayes: NewBayesFilter(ps, bayesApplier{ps})}
}

const reportRaw = "From: a@example.test\r\nSubject: cheap pills offer\r\n\r\nbuy discount pills now\r\n"

func (e *reportEnv) deliver(t *testing.T, user, guid string) {
	t.Helper()
	hash, err := e.blobs.Put([]byte(reportRaw))
	if err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(&bongov1.MailMeta{Guid: guid, RawMessage: &bongov1.BlobRef{Hash: hash, Size: int64(len(reportRaw))}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ps.Set([]byte("/user/"+user+"/mail/"+guid), data); err != nil {
		t.Fatal(err)
	}
}

func (e *reportEnv) marker(user, guid string) string {
	data, _ := e.ps.Get(store.BayesMessageKey(user, guid))
	return string(data)
}

func TestReporterTrainsOnceAndDedupesBeforeTheLimiter(t *testing.T) {
	e := newReportEnv(t)
	e.deliver(t, "u1", "g1")
	lim := &countingLimiter{allow: true}
	r := NewReporter(e.ps, e.blobs, e.bayes, lim, nil)

	out, err := r.Report(t.Context(), "u1", "g1", true)
	if err != nil || out != OutcomeTrained {
		t.Fatalf("first report = %v, %v", out, err)
	}
	out, err = r.Report(t.Context(), "u1", "g1", true)
	if err != nil || out != OutcomeAlreadyTrained {
		t.Fatalf("repeat report = %v, %v", out, err)
	}
	if lim.calls != 1 {
		t.Fatalf("limiter consulted %d times, want 1: a repeat must not spend a token", lim.calls)
	}
	if got := e.bayes.TrainedCount("u1"); got != 1 {
		t.Fatalf("trained count = %d, want 1", got)
	}

	// The opposite category reclassifies: it is a new report.
	out, err = r.Report(t.Context(), "u1", "g1", false)
	if err != nil || out != OutcomeTrained || e.marker("u1", "g1") != store.BayesHam {
		t.Fatalf("reclassify = %v, %v, marker %q", out, err, e.marker("u1", "g1"))
	}
	if got := e.bayes.TrainedCount("u1"); got != 1 {
		t.Fatalf("trained count after reclassify = %d, want 1", got)
	}
}

func TestReporterRateLimited(t *testing.T) {
	e := newReportEnv(t)
	e.deliver(t, "u1", "g1")
	r := NewReporter(e.ps, e.blobs, e.bayes, &countingLimiter{}, nil)
	out, err := r.Report(t.Context(), "u1", "g1", true)
	if err != nil || out != OutcomeRateLimited {
		t.Fatalf("report = %v, %v", out, err)
	}
	if e.marker("u1", "g1") != "" || e.bayes.TrainedCount("u1") != 0 {
		t.Fatal("a refused report trained")
	}
}

func TestReporterOnlyTrainsTheActingUsersOwnMessages(t *testing.T) {
	e := newReportEnv(t)
	e.deliver(t, "owner", "g1")
	r := NewReporter(e.ps, e.blobs, e.bayes, nil, nil)

	if _, err := r.Report(t.Context(), "other", "g1", true); err == nil {
		t.Fatal("reporting a message the user does not hold succeeded")
	}
	if e.marker("owner", "g1") != "" || e.marker("other", "g1") != "" {
		t.Fatal("a foreign message was trained into someone's filter")
	}
	for _, tt := range []struct{ user, guid string }{{"", "g1"}, {"owner", ""}} {
		if _, err := r.Report(t.Context(), tt.user, tt.guid, true); err == nil {
			t.Fatalf("report %+v succeeded", tt)
		}
	}
}

func TestReporterCancelledContext(t *testing.T) {
	e := newReportEnv(t)
	e.deliver(t, "u1", "g1")
	r := NewReporter(e.ps, e.blobs, e.bayes, nil, nil)
	ctx, cancel := contextCancelled()
	defer cancel()
	if _, err := r.Report(ctx, "u1", "g1", true); err == nil {
		t.Fatal("cancelled context still trained")
	}
}

type learnCall struct {
	path, password, contentType, body string
}

type learnServer struct {
	*httptest.Server
	mu    sync.Mutex
	calls []learnCall
}

func newLearnServer(t *testing.T, status int) *learnServer {
	t.Helper()
	s := &learnServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.calls = append(s.calls, learnCall{r.URL.Path, r.Header.Get("Password"), r.Header.Get("Content-Type"), string(body)})
		s.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *learnServer) wait(t *testing.T, n int) []learnCall {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		got := append([]learnCall(nil), s.calls...)
		s.mu.Unlock()
		if len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d learn calls", n)
	return nil
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestLearnerSendsReports(t *testing.T) {
	srv := newLearnServer(t, http.StatusOK)
	l := NewLearner(srv.URL, "s3cret", quietLogger())
	t.Cleanup(l.Close)

	l.Enqueue([]byte("spam body"), true)
	l.Enqueue([]byte("ham body"), false)
	calls := srv.wait(t, 2)
	want := []learnCall{
		{"/learnspam", "s3cret", "message/rfc822", "spam body"},
		{"/learnham", "s3cret", "message/rfc822", "ham body"},
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Errorf("call %d = %+v, want %+v", i, calls[i], want[i])
		}
	}
}

// TestLearnerNeverFollowsARedirect pins that the controller password and the
// reported message stay with learn_url: a 3xx from the controller is the
// answer, not a pointer to another host.
func TestLearnerNeverFollowsARedirect(t *testing.T) {
	other := newLearnServer(t, http.StatusOK)
	controller := &learnServer{}
	controller.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		controller.mu.Lock()
		controller.calls = append(controller.calls, learnCall{r.URL.Path, r.Header.Get("Password"), r.Header.Get("Content-Type"), string(body)})
		controller.mu.Unlock()
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(controller.Close)
	var logs lockedBuffer
	l := NewLearner(controller.URL, "s3cret", slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(l.Close)

	l.Enqueue([]byte("reported body"), true)
	controller.wait(t, 1)
	// One worker sends in order, so once the second report reaches the
	// controller the first one, and any redirect it would follow, is done.
	l.Enqueue([]byte("second body"), false)
	controller.wait(t, 2)

	other.mu.Lock()
	n := len(other.calls)
	sawPassword := false
	for _, c := range other.calls {
		if c.password != "" {
			sawPassword = true
		}
	}
	other.mu.Unlock()
	if n != 0 {
		t.Fatalf("redirect target received %d requests, want none (Password header present: %v)", n, sawPassword)
	}
	if strings.Contains(logs.String(), "s3cret") {
		t.Error("the controller password reached the log")
	}
}

func TestReporterFeedsTheLearnerOnlyWhenItTrains(t *testing.T) {
	e := newReportEnv(t)
	e.deliver(t, "u1", "g1")
	srv := newLearnServer(t, http.StatusOK)
	l := NewLearner(srv.URL, "", quietLogger())
	t.Cleanup(l.Close)
	lim := &countingLimiter{allow: true}
	r := NewReporter(e.ps, e.blobs, e.bayes, lim, l)

	for range 3 {
		if _, err := r.Report(t.Context(), "u1", "g1", true); err != nil {
			t.Fatal(err)
		}
	}
	lim.allow = false
	e.deliver(t, "u1", "g2")
	if out, _ := r.Report(t.Context(), "u1", "g2", true); out != OutcomeRateLimited {
		t.Fatalf("outcome = %v", out)
	}
	calls := srv.wait(t, 1)
	time.Sleep(50 * time.Millisecond)
	srv.mu.Lock()
	n := len(srv.calls)
	srv.mu.Unlock()
	if n != 1 || calls[0].path != "/learnspam" || !strings.Contains(calls[0].body, "cheap pills") {
		t.Fatalf("learn calls = %d (%+v), want exactly one spam learn of the message", n, calls)
	}
}

func TestLearnerFailureIsLoggedNotReturned(t *testing.T) {
	srv := newLearnServer(t, http.StatusForbidden)
	var logs lockedBuffer
	l := NewLearner(srv.URL, "topsecret", slog.New(slog.NewTextHandler(&logs, nil)))
	l.Enqueue([]byte("x"), true)
	srv.wait(t, 1)
	l.Close()
	if !strings.Contains(logs.String(), "learn refused") {
		t.Errorf("failure not logged: %q", logs.String())
	}
	if strings.Contains(logs.String(), "topsecret") {
		t.Error("the controller password reached the log")
	}

	// Unreachable server: logged too, and Enqueue still returns at once.
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	logs.Reset()
	l2 := NewLearner(url, "topsecret", slog.New(slog.NewTextHandler(&logs, nil)))
	l2.Enqueue([]byte("x"), false)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "learn failed") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	l2.Close()
	if !strings.Contains(logs.String(), "learn failed") {
		t.Errorf("unreachable controller not logged: %q", logs.String())
	}
}

func TestLearnerNeverBlocksWhenFull(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	var logs lockedBuffer
	l := NewLearner(srv.URL, "", slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(l.Close)

	l.Enqueue([]byte("first"), true)
	<-started // the worker is now stuck inside the HTTP call

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range learnQueueSize + 10 {
			l.Enqueue([]byte("more"), true)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Enqueue blocked on a full queue")
	}
	if !strings.Contains(logs.String(), "queue full") {
		t.Error("dropped reports not logged")
	}
}

func TestLearnerNilAndOversize(t *testing.T) {
	var l *Learner
	l.Enqueue([]byte("x"), true)
	l.Close()

	srv := newLearnServer(t, http.StatusOK)
	real := NewLearner(srv.URL, "", quietLogger())
	t.Cleanup(real.Close)
	real.Enqueue(make([]byte, maxLearnBytes+1), true)
	time.Sleep(50 * time.Millisecond)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.calls) != 0 {
		t.Fatal("an oversize message was sent")
	}
}

func contextCancelled() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx, cancel
}

// lockedBuffer is a log sink the test can read while the worker writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedBuffer) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b.Reset()
}
