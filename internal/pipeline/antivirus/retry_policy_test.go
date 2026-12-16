package antivirus_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/bongo-project/bongo/internal/observability"
	"github.com/bongo-project/bongo/internal/pipeline"
	"github.com/bongo-project/bongo/internal/pipeline/antivirus"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

type blobs struct{}

func (blobs) ReadBlob(string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader([]byte("From: a@example.com\r\n\r\nhi\r\n"))), nil
}

type counting struct{ n atomic.Int32 }

func (*counting) Name() string { return "rules" }
func (c *counting) Process(context.Context, *bongov1.QueueEnvelope, io.Reader) (*bongov1.StageResult, error) {
	c.n.Add(1)
	return &bongov1.StageResult{Stage: "rules", Action: "pass"}, nil
}

// TestScannerOutageKeepsFailurePolicy pins that a clamd outage follows
// on_failure and is never turned into a retry: quarantine ends in
// quarantine/ with no attempts, accept goes on to the next stage. Neither
// touches the retry counters.
func TestScannerOutageKeepsFailurePolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policy     antivirus.OnFailure
		wantDir    string
		wantRulesN int32
	}{
		{"quarantine", antivirus.OnFailureQuarantine, "quarantine", 0},
		{"accept", antivirus.OnFailureAccept, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			spool, err := pipeline.NewSpoolStore(t.TempDir(), logger)
			if err != nil {
				t.Fatal(err)
			}
			av := antivirus.NewClamAVProcessor(
				antivirus.WithSocket(filepath.Join(t.TempDir(), "no-clamd.sock")),
				antivirus.WithOnFailure(tc.policy), antivirus.WithLogger(logger))
			next := &counting{}
			runner := pipeline.NewRunner(spool, blobs{}, []pipeline.Processor{av, next}, logger,
				pipeline.WithPollInterval(5*time.Millisecond))

			retriesBefore := testutil.ToFloat64(observability.PipelineStageRetries.WithLabelValues("antivirus"))
			failBefore := testutil.ToFloat64(observability.PipelineStageFailures.WithLabelValues("antivirus", "permanent"))

			if err := spool.Enqueue(&bongov1.QueueEnvelope{Id: "av-down", BlobHash: "x"}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { _ = runner.Run(ctx); close(done) }()

			deadline := time.Now().Add(10 * time.Second)
			for {
				in, _ := spool.List("incoming")
				proc, _ := spool.List("processing")
				if len(in)+len(proc) == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("envelope still queued after 10s")
				}
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
			<-done

			if tc.wantDir != "" {
				envs, err := spool.List(tc.wantDir)
				if err != nil || len(envs) != 1 {
					t.Fatalf("%s/ holds %d envelopes (err %v), want 1", tc.wantDir, len(envs), err)
				}
				if envs[0].Attempts != 0 {
					t.Errorf("attempts = %d, want 0", envs[0].Attempts)
				}
			}
			if errs, _ := spool.List("error"); len(errs) != 0 {
				t.Errorf("error/ holds %d envelopes, want none", len(errs))
			}
			if got := next.n.Load(); got != tc.wantRulesN {
				t.Errorf("next stage ran %d times, want %d", got, tc.wantRulesN)
			}
			if got := testutil.ToFloat64(observability.PipelineStageRetries.WithLabelValues("antivirus")); got != retriesBefore {
				t.Error("retry counter moved for a scanner outage")
			}
			if got := testutil.ToFloat64(observability.PipelineStageFailures.WithLabelValues("antivirus", "permanent")); got != failBefore {
				t.Error("failure counter moved for a scanner outage")
			}
		})
	}
}
