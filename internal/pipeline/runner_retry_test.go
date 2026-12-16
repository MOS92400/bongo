package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/bongo-project/bongo/internal/observability"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// fakeClock is a settable clock shared by the runner and the spool.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// scriptStage fails with the next error of errs on each call (nil means
// success) and passes once errs is used up.
type scriptStage struct {
	name  string
	errs  []error
	calls int
}

func (s *scriptStage) Name() string { return s.name }

func (s *scriptStage) Process(_ context.Context, _ *bongov1.QueueEnvelope, _ io.Reader) (*bongov1.StageResult, error) {
	i := s.calls
	s.calls++
	if i < len(s.errs) && s.errs[i] != nil {
		return nil, s.errs[i]
	}
	return &bongov1.StageResult{Stage: s.name, Action: "pass"}, nil
}

var errBoom = errors.New("boom")

func retryFixture(t *testing.T, policy RetryPolicy, stage Processor) (*SpoolStore, *Runner, *fakeClock) {
	t.Helper()
	spool := newTestSpool(t)
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	spool.now = clock.Now
	runner := NewRunner(spool, &mockBlobReader{}, []Processor{stage}, newTestLogger(),
		WithRetryPolicy(policy), withClock(clock.Now))
	return spool, runner, clock
}

var testPolicy = RetryPolicy{MaxAttempts: 3, MaxAge: time.Hour, InitialBackoff: time.Minute, MaxBackoff: 10 * time.Minute}

func failures(stage, reason string) float64 {
	return testutil.ToFloat64(observability.PipelineStageFailures.WithLabelValues(stage, reason))
}

func retries(stage string) float64 {
	return testutil.ToFloat64(observability.PipelineStageRetries.WithLabelValues(stage))
}

func dequeueRun(t *testing.T, spool *SpoolStore, r *Runner) error {
	t.Helper()
	env, err := spool.Dequeue()
	if err != nil {
		t.Fatalf("Dequeue: %v", err)
	}
	if env == nil {
		t.Fatal("Dequeue returned nothing, want a due envelope")
	}
	return r.processMessage(context.Background(), env)
}

func TestRetryTemporaryThenSucceeds(t *testing.T) {
	stage := &scriptStage{name: "rules", errs: []error{Temporary(errBoom)}}
	spool, runner, clock := retryFixture(t, testPolicy, stage)
	env := newTestEnv(t, spool, "retry-ok")
	beforeRetries := retries("rules")

	if err := dequeueRun(t, spool, runner); !errors.Is(err, ErrTemporary) {
		t.Fatalf("first run error = %v, want a temporary error", err)
	}
	if got := spoolDirsHolding(t, spool, env.Id); len(got) != 1 || got[0] != "incoming" {
		t.Fatalf("after a temporary failure envelope is in %v, want incoming only", got)
	}
	if got := retries("rules") - beforeRetries; got != 1 {
		t.Errorf("retry counter rose by %v, want 1", got)
	}

	// Not due yet: nothing is served.
	if e, err := spool.Dequeue(); err != nil || e != nil {
		t.Fatalf("Dequeue before the due time = %v, %v; want nothing", e, err)
	}
	clock.Advance(time.Minute)
	stored, err := spool.ReadEnvelope("incoming", env.Id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Attempts != 1 || stored.LastTempStage != "rules" || stored.NextAttemptAt != clock.Now().Unix() {
		t.Errorf("persisted retry state = attempts %d stage %q next %d, want 1 rules %d",
			stored.Attempts, stored.LastTempStage, stored.NextAttemptAt, clock.Now().Unix())
	}

	if err := dequeueRun(t, spool, runner); err != nil {
		t.Fatalf("second run: %v", err)
	}
	assertLeftSpool(t, spool, env.Id)
	if stage.calls != 2 {
		t.Errorf("stage ran %d times, want 2", stage.calls)
	}
}

func TestRetryBackoffDoublesAndCaps(t *testing.T) {
	p := RetryPolicy{InitialBackoff: 30 * time.Second, MaxBackoff: 2 * time.Minute}
	for attempts, want := range map[int]time.Duration{1: 30 * time.Second, 2: time.Minute, 3: 2 * time.Minute, 9: 2 * time.Minute} {
		if got := p.backoff(attempts); got != want {
			t.Errorf("backoff(%d) = %v, want %v", attempts, got, want)
		}
	}
}

func TestRetryAttemptsExhausted(t *testing.T) {
	stage := &scriptStage{name: "deliver", errs: []error{Temporary(errBoom), Temporary(errBoom), Temporary(errBoom), Temporary(errBoom)}}
	spool, runner, clock := retryFixture(t, testPolicy, stage)
	env := newTestEnv(t, spool, "retry-exhaust")
	before := failures("deliver", "exhausted")

	for range 3 {
		if err := dequeueRun(t, spool, runner); !errors.Is(err, ErrTemporary) {
			t.Fatalf("run error = %v", err)
		}
		clock.Advance(10 * time.Minute)
	}
	if got := spoolDirsHolding(t, spool, env.Id); len(got) != 1 || got[0] != "error" {
		t.Fatalf("envelope is in %v, want error only", got)
	}
	if got := failures("deliver", "exhausted") - before; got != 1 {
		t.Errorf("exhausted counter rose by %v, want 1", got)
	}
	if stage.calls != 3 {
		t.Errorf("stage ran %d times, want 3 (MaxAttempts)", stage.calls)
	}
}

func TestRetryAgeExhausted(t *testing.T) {
	stage := &scriptStage{name: "rules", errs: []error{Temporary(errBoom), Temporary(errBoom)}}
	policy := RetryPolicy{MaxAttempts: 100, MaxAge: 2 * time.Hour, InitialBackoff: time.Minute, MaxBackoff: time.Hour}
	spool, runner, clock := retryFixture(t, policy, stage)
	env := &bongov1.QueueEnvelope{Id: "retry-age", BlobHash: "x", ReceivedAt: clock.Now().Unix()}
	if err := spool.Enqueue(env); err != nil {
		t.Fatal(err)
	}
	before := failures("rules", "exhausted")

	if err := dequeueRun(t, spool, runner); !errors.Is(err, ErrTemporary) {
		t.Fatal(err)
	}
	if got := spoolDirsHolding(t, spool, env.Id); len(got) != 1 || got[0] != "incoming" {
		t.Fatalf("envelope is in %v after the first failure, want incoming", got)
	}
	// The next failure falls past received_at + MaxAge.
	clock.Advance(2 * time.Hour)
	if err := dequeueRun(t, spool, runner); !errors.Is(err, ErrTemporary) {
		t.Fatal(err)
	}
	if got := spoolDirsHolding(t, spool, env.Id); len(got) != 1 || got[0] != "error" {
		t.Fatalf("envelope is in %v, want error only", got)
	}
	if got := failures("rules", "exhausted") - before; got != 1 {
		t.Errorf("exhausted counter rose by %v, want 1", got)
	}
}

func TestRetryPermanentGoesToErrorAtOnce(t *testing.T) {
	stage := &scriptStage{name: "rules", errs: []error{errBoom}}
	spool, runner, _ := retryFixture(t, testPolicy, stage)
	env := newTestEnv(t, spool, "retry-perm")
	before := failures("rules", "permanent")

	if err := dequeueRun(t, spool, runner); err == nil || errors.Is(err, ErrTemporary) {
		t.Fatalf("error = %v, want a permanent one", err)
	}
	if got := spoolDirsHolding(t, spool, env.Id); len(got) != 1 || got[0] != "error" {
		t.Fatalf("envelope is in %v, want error only", got)
	}
	if got := failures("rules", "permanent") - before; got != 1 {
		t.Errorf("permanent counter rose by %v, want 1", got)
	}
}

func TestRetryUnknownStageLabelIsOther(t *testing.T) {
	stage := &scriptStage{name: "custom-stage", errs: []error{errBoom}}
	spool, runner, _ := retryFixture(t, testPolicy, stage)
	newTestEnv(t, spool, "retry-other")
	before := failures("other", "permanent")
	_ = dequeueRun(t, spool, runner)
	if got := failures("other", "permanent") - before; got != 1 {
		t.Errorf("other counter rose by %v, want 1", got)
	}
}

// A reject or quarantine verdict is a result, not an error: it is never retried.
func TestRetryNeverRequeuesQuarantineVerdict(t *testing.T) {
	for _, action := range []string{"quarantine", "reject"} {
		t.Run(action, func(t *testing.T) {
			stage := &mockProcessor{name: "antivirus", result: &bongov1.StageResult{Stage: "antivirus", Action: action}}
			spool, runner, _ := retryFixture(t, testPolicy, stage)
			env := newTestEnv(t, spool, "verdict-"+action)
			before := retries("antivirus")
			if err := dequeueRun(t, spool, runner); err != nil {
				t.Fatal(err)
			}
			if got := spoolDirsHolding(t, spool, env.Id); len(got) != 1 || got[0] != "quarantine" {
				t.Fatalf("envelope is in %v, want quarantine only", got)
			}
			if retries("antivirus") != before {
				t.Error("retry counter moved for a verdict")
			}
			stored, err := spool.ReadEnvelope("quarantine", env.Id)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Attempts != 0 {
				t.Errorf("attempts = %d, want 0", stored.Attempts)
			}
		})
	}
}

// A crash after the retry state was written but before the move leaves the
// envelope in processing/; the next start returns it with the state intact.
func TestRetryCrashBetweenWriteAndMoveKeepsEnvelope(t *testing.T) {
	spool := newTestSpool(t)
	env := &bongov1.QueueEnvelope{Id: "retry-crash", BlobHash: "x", Attempts: 2, NextAttemptAt: 1_800_000_060}
	if err := spool.WriteEnvelope("processing", env); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewSpoolStore(spool.baseDir, newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	got, err := restarted.ReadEnvelope("incoming", env.Id)
	if err != nil {
		t.Fatalf("envelope lost across the restart: %v", err)
	}
	if got.Attempts != 2 || got.NextAttemptAt != 1_800_000_060 {
		t.Errorf("retry state after restart = %d, %d", got.Attempts, got.NextAttemptAt)
	}
}

// A restart mid-schedule keeps the envelope in the spool and not served
// before its time; once due, a runner on the new spool retries it.
func TestRetryRestartContinuesSchedule(t *testing.T) {
	stage := &scriptStage{name: "rules", errs: []error{Temporary(errBoom)}}
	spool, runner, clock := retryFixture(t, testPolicy, stage)
	env := newTestEnv(t, spool, "retry-restart")
	if err := dequeueRun(t, spool, runner); !errors.Is(err, ErrTemporary) {
		t.Fatal(err)
	}

	restarted, err := NewSpoolStore(spool.baseDir, newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = clock.Now
	if e, err := restarted.Dequeue(); err != nil || e != nil {
		t.Fatalf("restarted spool served %v, %v before the due time", e, err)
	}
	clock.Advance(time.Minute)
	runner2 := NewRunner(restarted, &mockBlobReader{}, []Processor{stage}, newTestLogger(),
		WithRetryPolicy(testPolicy), withClock(clock.Now))
	if err := dequeueRun(t, restarted, runner2); err != nil {
		t.Fatalf("retry after restart: %v", err)
	}
	assertLeftSpool(t, restarted, env.Id)
}

// A file whose mtime was reset (restore, copy) is still held by the due time
// stored in the envelope.
func TestDequeueHonoursEnvelopeDueTimeOverMtime(t *testing.T) {
	spool := newTestSpool(t)
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	spool.now = clock.Now
	env := &bongov1.QueueEnvelope{Id: "due-env", BlobHash: "x", NextAttemptAt: clock.Now().Add(time.Hour).Unix()}
	if err := spool.Enqueue(env); err != nil {
		t.Fatal(err)
	}
	if e, err := spool.Dequeue(); err != nil || e != nil {
		t.Fatalf("Dequeue = %v, %v; want nothing before the due time", e, err)
	}
	if !fileExistsIn(t, spool, "incoming", env.Id) {
		t.Fatal("envelope not back in incoming/")
	}
	clock.Advance(time.Hour)
	if e, err := spool.Dequeue(); err != nil || e == nil {
		t.Fatalf("Dequeue after the due time = %v, %v", e, err)
	}
}

func TestDequeueDeferredDoesNotBlockDueEnvelopes(t *testing.T) {
	spool := newTestSpool(t)
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	spool.now = clock.Now

	// Deferred ones are older by name and queue order would put them first
	// if the due time were ignored.
	for i := range 3 {
		env := &bongov1.QueueEnvelope{Id: fmt.Sprintf("a-deferred-%d", i), BlobHash: "x", NextAttemptAt: clock.Now().Add(time.Hour).Unix()}
		if err := spool.WriteEnvelope("processing", env); err != nil {
			t.Fatal(err)
		}
		if err := spool.Defer(env, time.Unix(env.NextAttemptAt, 0)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		newTestEnv(t, spool, fmt.Sprintf("z-due-%d", i))
	}

	var served []string
	for {
		e, err := spool.Dequeue()
		if err != nil {
			t.Fatal(err)
		}
		if e == nil {
			break
		}
		served = append(served, e.Id)
	}
	if len(served) != 3 {
		t.Fatalf("served %v, want the 3 due envelopes only", served)
	}
	for _, id := range served {
		if id[0] != 'z' {
			t.Errorf("served deferred envelope %s before its time", id)
		}
	}
	if got := spool.IncomingDepth(); got != 3 {
		t.Errorf("IncomingDepth = %d, want the 3 deferred envelopes", got)
	}
}
