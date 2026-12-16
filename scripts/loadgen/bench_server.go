package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// benchServer is one exec'd server process. The benchmark treats the server
// as a black box: it runs the binary it was given, scrapes /metrics and speaks
// the protocols, and never links server code, so the same command measures
// any build.
type benchServer struct {
	cmd     *exec.Cmd
	log     *os.File
	done    chan struct{}
	exitErr error
	started time.Time
}

// startServer runs bin serve with the config. The session secret reaches the
// child through its environment only, never its arguments. The server's
// output goes to logPath in the scratch directory.
func startServer(bin, cfgPath, secret, logPath string) (*benchServer, error) {
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- scratch path chosen by the benchmark
	if err != nil {
		return nil, fmt.Errorf("open server log: %w", err)
	}
	cmd := exec.Command(bin, "serve", "--config", cfgPath) // #nosec G204 -- the operator names the binary to measure
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.Env = append(os.Environ(), "BONGO_WEB_SESSION_SECRET="+secret)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	s := &benchServer{cmd: cmd, log: lf, done: make(chan struct{})}
	s.started = time.Now()
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("start server: %w", err)
	}
	go func() {
		s.exitErr = cmd.Wait()
		close(s.done)
	}()
	return s, nil
}

func (s *benchServer) pid() int { return s.cmd.Process.Pid }

// exited reports whether the process has ended.
func (s *benchServer) exited() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// stop ends the server the way an operator does, with SIGTERM, and waits for
// the clean shutdown that writes the derived-index marker. A server that has
// not exited after the timeout is killed and the stop is an error.
func (s *benchServer) stop(timeout time.Duration) error {
	defer s.log.Close()
	if s.exited() {
		return nil
	}
	if err := s.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("signal server: %w", err)
	}
	select {
	case <-s.done:
		return nil
	case <-time.After(timeout):
		_ = syscall.Kill(-s.pid(), syscall.SIGKILL)
		<-s.done
		return fmt.Errorf("the server did not stop within %s and was killed", timeout)
	}
}

// kill ends the server at once, for cleanup after a failure.
func (s *benchServer) kill() {
	if !s.exited() {
		_ = syscall.Kill(-s.pid(), syscall.SIGKILL)
		<-s.done
	}
	_ = s.log.Close()
}

// benchProbe scrapes /metrics and checks the IMAP greeting through the
// guarded dialer, so the benchmark reaches only what --target-allow names.
type benchProbe struct {
	hc      *http.Client
	metrics string
	imap    *imapDialer
}

func newBenchProbe(cfg Config, p benchPorts) *benchProbe {
	dial := guardedDial(cfg, dialFor(cfg))
	hc, _ := newHTTPClient(dial, true, 5*time.Second, nil)
	imapAddr := fmt.Sprintf("127.0.0.1:%d", p.IMAPTLS)
	return &benchProbe{
		hc:      hc,
		metrics: fmt.Sprintf("https://127.0.0.1:%d/metrics", p.Web),
		imap:    newIMAPDialer(imapAddr, imapTLSImplicit, true, dial, 5*time.Second),
	}
}

// scrape reads /metrics once with the sampler's own scrape and parse code.
func (b *benchProbe) scrape(ctx context.Context) (sampleRecord, error) {
	rec, _ := scrapeOnce(ctx, b.hc, b.metrics, 5*time.Second)
	if !rec.OK {
		return rec, fmt.Errorf("scrape /metrics: %s", rec.Error)
	}
	return rec, nil
}

// waitReady polls until /metrics answers and the IMAP listener sends its
// greeting, or the timeout passes or the server exits. It returns the time
// from since to the first moment both held.
func (b *benchProbe) waitReady(ctx context.Context, s *benchServer, since time.Time, timeout time.Duration) (time.Duration, error) {
	deadline := time.Now().Add(timeout)
	for {
		if s.exited() {
			return 0, errors.New("the server exited before it was ready; see server.log in the run directory")
		}
		if _, err := b.scrape(ctx); err == nil {
			if c, err := b.imap.connect(ctx); err == nil {
				_ = c.Close()
				return time.Since(since), nil
			}
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("the server was not ready within %s", timeout)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// pendingSpool counts the messages waiting in the pipeline spool of a data
// directory: everything under spool/ except the quarantine and the error
// directories, which hold finished verdicts.
func pendingSpool(dataDir string) (int, error) {
	root := filepath.Join(dataDir, "spool")
	n := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			if rel, _ := filepath.Rel(root, path); rel == "quarantine" || rel == "error" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasPrefix(d.Name(), ".") {
			n++
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("count spool: %w", err)
	}
	return n, nil
}

// drainState is one look at whether the server has caught up.
type drainState struct {
	Spool   int
	Queue   float64
	Backlog float64
	// Catchup is the users waiting for an index catch-up from Pebble. It is
	// not in Backlog: when the indexer queue is full the server marks the user
	// and returns, so the backlog gauge alone can read zero with work pending.
	Catchup float64
}

func (d drainState) empty() bool {
	return d.Spool == 0 && d.Queue == 0 && d.Backlog == 0 && d.Catchup == 0
}

// waitDrained polls every interval until the spool, the outbound queue and the
// search index backlog and catch-up users have all been empty for the given number of looks in a
// row, or the timeout passes. It returns the time of the first empty look of
// that streak and whether it timed out. A server that does not expose the
// queue or backlog gauges is judged on the spool alone.
func (b *benchProbe) waitDrained(ctx context.Context, dataDir string, interval time.Duration, streak int, timeout time.Duration) (at time.Time, timedOut bool, err error) {
	deadline := time.Now().Add(timeout)
	var first time.Time
	run := 0
	for {
		now := time.Now()
		rec, err := b.scrape(ctx)
		if err != nil {
			return time.Time{}, false, err
		}
		n, err := pendingSpool(dataDir)
		if err != nil {
			return time.Time{}, false, err
		}
		st := drainState{Spool: n}
		if rec.QueueDepth != nil {
			st.Queue = *rec.QueueDepth
		}
		if rec.SearchBacklog != nil {
			st.Backlog = *rec.SearchBacklog
		}
		if rec.SearchCatchup != nil {
			st.Catchup = *rec.SearchCatchup
		}
		if st.empty() {
			if run == 0 {
				first = now
			}
			run++
			if run >= streak {
				return first, false, nil
			}
		} else {
			run = 0
		}
		if now.After(deadline) {
			return now, true, nil
		}
		select {
		case <-ctx.Done():
			return time.Time{}, false, ctx.Err()
		case <-time.After(interval):
		}
	}
}

// osProcess reads the resident memory and open descriptors of a process from
// the operating system, for a server whose /metrics lacks them. rss is bytes.
func osProcess(pid int) (rss, fds float64, err error) {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output() // #nosec G204 -- fixed command, numeric pid
	if err != nil {
		return 0, 0, fmt.Errorf("ps: %w", err)
	}
	kb, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
	if err != nil {
		return 0, 0, fmt.Errorf("ps output: %w", err)
	}
	if ents, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid)); err == nil {
		return kb * 1024, float64(len(ents)), nil
	}
	lsof, err := exec.Command("lsof", "-n", "-p", strconv.Itoa(pid)).Output() // #nosec G204 -- fixed command, numeric pid
	if err != nil && len(lsof) == 0 {
		return kb * 1024, 0, fmt.Errorf("lsof: %w", err)
	}
	lines := bytes.Count(lsof, []byte("\n"))
	return kb * 1024, float64(max(lines-1, 0)), nil
}

// copyTree copies src to dst, keeping modes and hard links (a Raft snapshot is
// a Pebble checkpoint that links its tables). dst must not exist.
func copyTree(src, dst string) error {
	links := map[fileKey]string{}
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return fmt.Errorf("relative path: %w", err)
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("stat %s: %w", rel, err)
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(target, info.Mode().Perm()|0o700)
		case !info.Mode().IsRegular():
			return fmt.Errorf("%s is not a regular file or directory (a data directory holds no links to follow)", rel)
		}
		if dev, ino, ok := fileIdentity(info); ok {
			k := fileKey{dev, ino}
			if first, seen := links[k]; seen {
				return os.Link(first, target)
			}
			links[k] = target
		}
		return copyFile(path, target, info.Mode().Perm())
	})
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src) // #nosec G304 -- walked from the scratch directory
	if err != nil {
		return fmt.Errorf("open %s: %w", filepath.Base(src), err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm) // #nosec G304 -- scratch path
	if err != nil {
		return fmt.Errorf("create %s: %w", filepath.Base(dst), err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return fmt.Errorf("copy %s: %w", filepath.Base(src), err)
	}
	return out.Close()
}
