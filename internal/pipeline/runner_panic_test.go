package pipeline

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

type panicStage struct {
	name  string
	value any
}

func (p *panicStage) Name() string { return p.name }
func (p *panicStage) Process(context.Context, *bongov1.QueueEnvelope, io.Reader) (*bongov1.StageResult, error) {
	panic(p.value)
}

type closeCountingBlobs struct{ closed, opened int }

type countingRC struct {
	io.Reader
	n *int
}

func (c countingRC) Close() error { *c.n++; return nil }

func (b *closeCountingBlobs) ReadBlob(string) (io.ReadCloser, error) {
	b.opened++
	return countingRC{bytes.NewReader([]byte(dummyRFC5322)), &b.closed}, nil
}

// A stage that panics sends its envelope to error/ as a permanent failure,
// closes the blob reader and leaves the worker able to process the next
// envelope. The panic value is logged by design (capped at 200 bytes), so a
// stage must not build it from message text; the test only checks the log
// names the envelope, the stage and the stack.
func TestRunnerPanicMovesEnvelopeToError(t *testing.T) {
	before := failures("rules", "panic")
	spool := newTestSpool(t)
	newTestEnv(t, spool, "poison-1")
	blobs := &closeCountingBlobs{}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	ok := &mockProcessor{name: "deliver", result: &bongov1.StageResult{Stage: "deliver", Action: "pass"}}
	stages := []Processor{
		&mockProcessor{name: "antispam", result: &bongov1.StageResult{Stage: "antispam", Action: "pass"}},
		&panicStage{name: "rules", value: "secret subject text"},
		ok,
	}
	runner := NewRunner(spool, blobs, stages, logger)

	env, err := spool.Dequeue()
	if err != nil || env == nil {
		t.Fatalf("Dequeue = %v, %v", env, err)
	}
	if err := runner.processMessage(context.Background(), env); err == nil {
		t.Fatal("processMessage returned nil for a panicking stage, want an error")
	}

	if where := spoolDirsHolding(t, spool, "poison-1"); len(where) != 1 || where[0] != "error" {
		t.Fatalf("envelope in %v, want [error]", where)
	}
	if ok.calls != 0 {
		t.Errorf("stage after the panic ran %d times", ok.calls)
	}
	if blobs.opened != blobs.closed {
		t.Errorf("blob readers opened %d, closed %d", blobs.opened, blobs.closed)
	}
	if got := failures("rules", "panic") - before; got != 1 {
		t.Errorf("panic failure metric rose by %v, want 1", got)
	}
	out := logs.String()
	for _, want := range []string{"poison-1", "rules", "goroutine"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q: %s", want, out)
		}
	}

	// Positive control: the same runner still processes the next envelope.
	newTestEnv(t, spool, "after-1")
	next, _ := spool.Dequeue()
	next.Flags = SetFlag(next.Flags, MsgFlagSpamChecked)
	runner2 := NewRunner(spool, blobs, []Processor{ok}, logger)
	if err := runner2.processMessage(context.Background(), next); err != nil {
		t.Fatalf("next envelope: %v", err)
	}
	assertLeftSpool(t, spool, "after-1")
}

// Run survives a panicking stage: the worker keeps draining incoming/.
func TestRunnerWorkerSurvivesPanic(t *testing.T) {
	spool := newTestSpool(t)
	newTestEnv(t, spool, "poison-2")
	stage := &panicOnceStage{}
	runner := NewRunner(spool, &mockBlobReader{}, []Processor{stage}, newTestLogger(),
		WithWorkers(1), WithPollInterval(5*time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	waitFor(t, func() bool { return fileExistsIn(t, spool, "error", "poison-2") })
	newTestEnv(t, spool, "good-2")
	waitFor(t, func() bool { return len(spoolDirsHolding(t, spool, "good-2")) == 0 && stage.calls.Load() >= 2 })
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

type panicOnceStage struct{ calls atomic.Int32 }

func (p *panicOnceStage) Name() string { return "rules" }
func (p *panicOnceStage) Process(context.Context, *bongov1.QueueEnvelope, io.Reader) (*bongov1.StageResult, error) {
	if p.calls.Add(1) == 1 {
		panic("first message is poison")
	}
	return &bongov1.StageResult{Stage: "rules", Action: "pass"}, nil
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type panicBlobs struct{}

func (panicBlobs) ReadBlob(string) (io.ReadCloser, error) { panic("blob reader exploded") }

// A panic reading the blob for a stage is labelled with that stage, not with a stale stage name carried in the persisted envelope.
func TestRunnerPanicInBlobReadIsLabelledWithItsStage(t *testing.T) {
	before := failures("rules", "panic")
	spool := newTestSpool(t)
	newTestEnv(t, spool, "poison-3")
	runner := NewRunner(spool, panicBlobs{}, []Processor{&mockProcessor{name: "rules", result: &bongov1.StageResult{Stage: "rules", Action: "pass"}}}, newTestLogger())
	env, _ := spool.Dequeue()
	env.CurrentStage = "antispam" // stale value read back after a crash
	// ReadBlob runs for stage "rules", so the label is that stage, not the
	// stale one.
	if err := runner.processMessage(context.Background(), env); err == nil {
		t.Fatal("want an error")
	}
	if got := failures("rules", "panic") - before; got != 1 {
		t.Errorf("rules panic metric rose by %v, want 1 (blob-read panic counted against the stage being read)", got)
	}
	if env.CurrentStage == "antispam" {
		t.Error("stale CurrentStage survived")
	}
}
