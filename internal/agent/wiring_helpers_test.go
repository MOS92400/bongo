package agent

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/config"
)

// runStopTimeout bounds how long a test waits for Run to return after its
// context is cancelled. A Run that does not stop fails the test instead of
// hanging until the package's go test timeout.
const runStopTimeout = 2 * time.Minute

// agentReadyTimeout bounds how long a test waits for an agent to become ready.
// It is generous because a busy CI runner can take tens of seconds; a healthy
// start returns as soon as the agent is ready.
const agentReadyTimeout = 2 * time.Minute

// runWiringAgent builds an agent from cfg, applies prepare (after NewAgent,
// before Run), runs it until Ready and stops it in t.Cleanup, failing on a Run
// error.
func runWiringAgent(t *testing.T, cfg *config.Config, logger *slog.Logger, prepare func(a *Agent)) *Agent {
	t.Helper()
	return startTestAgent(t, cfg, logger, prepare, nil, agentReadyTimeout)
}

// startTestAgent runs an agent from cfg until Ready and stops it in
// t.Cleanup. The caller has already chosen cfg's ports. They are free when
// chosen but released before Run binds them, so a parallel test process can
// take one in between: a start that loses that race is retried on fresh ports,
// as sharedStartAgentWith does for the integration tests. Any other failure is
// fatal at once. prepare runs after NewAgent (storage is open) and before Run
// on every attempt. afterPorts, if set, runs after each attempt's ports are
// chosen and may change them; only TestBlobGCTestAgentRetriesOnPortRace uses
// it, to force a lost race.
func startTestAgent(t *testing.T, cfg *config.Config, logger *slog.Logger, prepare func(a *Agent), afterPorts func(attempt int, cfg *config.Config), timeout time.Duration) *Agent {
	t.Helper()
	const attempts = 3
	for attempt := 1; ; attempt++ {
		if attempt > 1 {
			isolatePorts(t, cfg)
		}
		if afterPorts != nil {
			afterPorts(attempt, cfg)
		}
		a, err := NewAgent(cfg, logger)
		if err != nil {
			t.Fatalf("NewAgent: %v", err)
		}
		if prepare != nil {
			prepare(a)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()

		runErr, ready := waitAgentReady(a, done, timeout)
		if ready {
			t.Cleanup(func() {
				cancel()
				err, stopped := waitRunStopped(done, runStopTimeout)
				if !stopped {
					t.Errorf("Run did not return within %s of cancel", runStopTimeout)
				} else if err != nil {
					t.Errorf("Run returned error: %v", err)
				}
			})
			return a
		}
		cancel()
		if runErr == nil {
			// Still running but not ready: wait for Run to stop before failing.
			err, stopped := waitRunStopped(done, runStopTimeout)
			if !stopped {
				t.Fatalf("agent did not become ready within %s, and Run did not return within %s of cancel", timeout, runStopTimeout)
			}
			t.Fatalf("agent did not become ready within %s (Run: %v)", timeout, err)
		}
		// Run's early-return paths skip Shutdown; release what it opened.
		_ = a.Shutdown()
		if attempt == attempts || !strings.Contains(runErr.Error(), "address already in use") {
			t.Fatalf("agent Run exited before ready: %v", runErr)
		}
		t.Logf("start attempt %d lost a port race, retrying on new ports: %v", attempt, runErr)
	}
}

// waitRunStopped waits up to timeout for Run's result on done. It reports
// false if Run has not returned by then.
func waitRunStopped(done <-chan error, timeout time.Duration) (error, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err, true
	case <-timer.C:
		return nil, false
	}
}
