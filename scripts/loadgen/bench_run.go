//go:build unix

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
)

// once is one run: a fresh copy of the seeded data, a timed start, the load,
// the drain, the fetch pass, a clean stop with a walk of the data directory,
// and a rebuild start for the idle readings.
func (e *benchEnv) once(ctx context.Context, n int, rawBytes, msgs int64, sources map[string]string) (*benchRun, error) {
	runDir := filepath.Join(e.dir, fmt.Sprintf("run-%d", n))
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, fmt.Errorf("run directory: %w", err)
	}
	dataDir := filepath.Join(runDir, "data")
	if err := copyTree(filepath.Join(e.dir, "seed", "data"), dataDir); err != nil {
		return nil, fmt.Errorf("copy the seeded data: %w", err)
	}
	if err := e.writeConfig(runDir, dataDir); err != nil {
		return nil, err
	}
	r := &benchRun{Index: n, Valid: true, NotMeasured: map[string]string{}}
	x := &benchExtras{Startup: &startupFigures{Count: 1}, Raft: &raftFigures{}}
	pr := newBenchProbe(e.cfg, e.ports)

	// 1. Clean start, timed from exec to ready.
	srv, err := e.start(runDir)
	if err != nil {
		return nil, err
	}
	defer srv.kill()
	d, err := pr.waitReady(ctx, srv, srv.started, e.o.ReadyTimeout)
	if err != nil {
		return nil, fmt.Errorf("clean start: %w", err)
	}
	x.Startup.CleanMs = ptr(millis(d))
	time.Sleep(e.o.Settle)
	x.Idle = &idleFigures{Count: 1}
	x.Idle.CleanResidentMemoryBytes, x.Idle.CleanOpenFDs = e.idleReading(ctx, pr, srv, "clean_", r, sources)

	// 2. The load, with everything that watches it.
	rep, err := e.load(ctx, runDir, pr, srv, dataDir, x, r)
	if err != nil {
		return nil, err
	}

	// 3. The fetch pass, with nothing else running.
	if err := e.fetchPass(ctx, pr, x); err != nil {
		return nil, err
	}

	// 4. Clean stop, then the walk of what is left on disk.
	if err := srv.stop(benchStopTimeout); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dataDir, "derived-indexes.clean")); err != nil {
		r.Notes = append(r.Notes, "no derived-indexes.clean marker after the clean stop: the rebuild start below is then the same as the clean start")
	}
	w, err := walkDataDir(dataDir)
	if err != nil {
		return nil, err
	}
	x.Disk = diskFiguresOf(w, msgs, rawBytes)

	// 5. Rebuild start: the marker removed, so the derived indexes are rebuilt.
	_ = os.Remove(filepath.Join(dataDir, "derived-indexes.clean"))
	srv2, err := e.start(runDir)
	if err != nil {
		return nil, err
	}
	defer srv2.kill()
	d, err = pr.waitReady(ctx, srv2, srv2.started, e.o.ReadyTimeout)
	if err != nil {
		return nil, fmt.Errorf("rebuild start: %w", err)
	}
	x.Startup.RebuildMs = ptr(millis(d))
	time.Sleep(e.o.Settle)
	x.Idle.ResidentMemoryBytes, x.Idle.OpenFDs = e.idleReading(ctx, pr, srv2, "", r, sources)
	// The cost pass runs here, on the freshly started and idle server, after
	// the disk walk, so its messages change no other figure.
	if err := e.costPass(ctx, runDir, pr, srv2, dataDir, x, r); err != nil {
		return nil, err
	}
	if err := srv2.stop(benchStopTimeout); err != nil {
		return nil, err
	}

	// 6. The run's figures: the load sections of an ordinary report plus the
	// benchmark's own.
	if !rep.Validity.Valid {
		r.Valid = false
	}
	raw1, err := json.Marshal(rep)
	if err != nil {
		return nil, fmt.Errorf("encode report: %w", err)
	}
	flat, err := flattenMetrics(raw1)
	if err != nil {
		return nil, err
	}
	raw2, err := json.Marshal(x)
	if err != nil {
		return nil, fmt.Errorf("encode figures: %w", err)
	}
	flat2, err := flattenMetrics(raw2)
	if err != nil {
		return nil, err
	}
	for k, v := range flat2 {
		flat[k] = v
	}
	// A load report holds bookkeeping that is not a figure of the run
	// (validity flags are not numbers, so they are already out).
	r.flat = flat
	r.Figures = nestFlat(flat)
	if len(r.NotMeasured) == 0 {
		r.NotMeasured = nil
	}
	return r, nil
}

func fp1(v float64) *float64 { return &v }

// load runs the SMTP load with the IMAP and DAV clients, the delivery probe
// and the sampler beside it, waits for the server to deliver and index what it
// accepted, and builds the load report from the summaries they wrote.
func (e *benchEnv) load(ctx context.Context, runDir string, pr *benchProbe, srv *benchServer, dataDir string, x *benchExtras, r *benchRun) (*reportDoc, error) {
	files := map[string]string{}
	for _, n := range []string{"smtp.json", "clients.json", "probe.json", "samples.jsonl", "raw.txt"} {
		files[n] = filepath.Join(runDir, n)
	}
	lead := int(benchLeadIn / time.Second)
	total := e.o.Duration + benchLeadIn
	imapAddr, webAddr := e.addr(e.ports.IMAPTLS), e.addr(e.ports.Web)

	clientsCfg, err := e.sub("clients",
		"--clients-state-file", e.state, "--clients-imap-addr", imapAddr, "--clients-imap-tls", "implicit",
		"--clients-dav-addr", webAddr, "--clients-insecure-tls",
		"--imap-active", fmt.Sprint(e.o.IMAPActive), "--dav", fmt.Sprint(e.o.DAV),
		"--clients-duration", total.String(), "--clients-ramp", "2s",
		"--clients-active-cycle", "5s", "--clients-dav-interval", "5s", "--clients-dav-write-share", "0.2",
		"--clients-summary", files["clients.json"], "--target-allow", imapAddr, "--target-allow", webAddr)
	if err != nil {
		return nil, err
	}
	probeCfg, err := e.sub("probe",
		"--target", e.addr(e.ports.SMTP), "--from", "probe@"+e.domain,
		"--probe-state-file", e.state, "--probe-account", fmt.Sprint(e.probeIx),
		"--probe-imap-addr", imapAddr, "--probe-imap-tls", "implicit", "--probe-insecure-tls",
		"--probe-duration", total.String(), "--probe-interval", "2s", "--probe-timeout", "5m",
		"--probe-size", fmt.Sprint(e.o.MessageSize), "--probe-summary", files["probe.json"],
		"--target-allow", e.addr(e.ports.SMTP), "--target-allow", imapAddr)
	if err != nil {
		return nil, err
	}
	smtpCfg, err := e.sub("smtp",
		"--target", e.addr(e.ports.SMTP), "--from", "loadgen@"+e.domain, "--rcpt", joinList(e.rcpts),
		"--rate", fmt.Sprint(e.o.Rate), "--smtp-duration", e.o.Duration.String(),
		"--smtp-workers", fmt.Sprint(e.o.Workers), "--smtp-size", fmt.Sprint(e.o.MessageSize),
		"--smtp-summary", files["smtp.json"], "--target-allow", e.addr(e.ports.SMTP))
	if err != nil {
		return nil, err
	}
	sampleCfg, err := e.sub("sample",
		"--sample-url", fmt.Sprintf("https://%s/metrics", webAddr), "--sample-insecure-tls",
		"--sample-interval", "2s", "--sample-timeout", "1500ms",
		"--sample-out", files["samples.jsonl"], "--sample-raw", files["raw.txt"], "--target-allow", webAddr)
	if err != nil {
		return nil, err
	}

	sctx, stopSample := context.WithCancel(ctx)
	defer stopSample()
	var wg sync.WaitGroup
	var sampleErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, sampleErr = sampleRun(sctx, sampleCfg, dialFor(sampleCfg), io.Discard)
	}()
	var bg sync.WaitGroup
	var clientsExit, probeExit int
	bg.Add(2)
	go func() { defer bg.Done(); clientsExit = commands["clients"](clientsCfg, io.Discard, io.Discard) }()
	go func() { defer bg.Done(); probeExit = commands["probe"](probeCfg, io.Discard, io.Discard) }()

	sleepCtx(ctx, time.Duration(lead)*time.Second)
	s0, err := pr.scrape(ctx)
	if err != nil {
		return nil, err
	}
	tSend := time.Now()
	r.SMTPExit = commands["smtp"](smtpCfg, io.Discard, io.Discard)
	tSendEnd := time.Now()

	at, timedOut, err := pr.waitDrained(ctx, dataDir, 250*time.Millisecond, 4, e.o.DrainTimeout)
	if err != nil {
		return nil, fmt.Errorf("drain: %w", err)
	}
	s1, err := pr.scrape(ctx)
	if err != nil {
		return nil, err
	}
	bg.Wait()
	stopSample()
	wg.Wait()
	if sampleErr != nil {
		return nil, fmt.Errorf("sampler: %w", sampleErr)
	}
	if timedOut {
		r.Valid = false
		r.Notes = append(r.Notes, fmt.Sprintf("the server did not deliver and index everything it accepted within %s; the delivered figure is a lower bound", e.o.DrainTimeout))
	}
	if r.SMTPExit != exitOK && r.SMTPExit != exitServerBehind {
		r.Valid = false
		r.Notes = append(r.Notes, fmt.Sprintf("the SMTP generator exited %d", r.SMTPExit))
	}
	if clientsExit != exitOK || probeExit != exitOK {
		r.Notes = append(r.Notes, fmt.Sprintf("clients exited %d and the probe %d", clientsExit, probeExit))
	}
	if srv.exited() {
		return nil, fmt.Errorf("the server exited during the load; see server.log")
	}

	var sum smtpSummary
	if err := readJSONFile("smtp summary", files["smtp.json"], &sum); err != nil {
		return nil, err
	}
	accepted := sum.Counts.OK
	end := at
	if timedOut {
		end = time.Now()
	}
	x.Delivery = &deliveryFigures{
		AcceptedMessages: accepted, WindowSeconds: end.Sub(tSend).Seconds(),
		DeliveredPerSecond: deliveredPerSecond(accepted, tSend, end),
		DrainSeconds:       maxF(end.Sub(tSendEnd).Seconds(), 0),
		IndexLag:           indexLagOf(s1),
	}
	r.DrainedIn = x.Delivery.DrainSeconds
	var why string
	x.Raft.Messages = accepted
	x.Raft.WritesPerMessage, why = perMessage(s0.RaftApplyCount, s1.RaftApplyCount, accepted)
	r.reason("raft.writes_per_message", why)
	x.Raft.FSMAppliesPerMessage, why = perMessage(s0.FSMApplyCount, s1.FSMApplyCount, accepted)
	r.reason("raft.fsm_applies_per_message", why)
	var f0, f1 *float64
	if s0.Fsync != nil {
		f0 = fp1(float64(s0.Fsync.Count))
	}
	if s1.Fsync != nil {
		f1 = fp1(float64(s1.Fsync.Count))
	}
	x.Raft.FsyncsPerMessage, why = perMessage(f0, f1, accepted)
	r.reason("raft.fsyncs_per_message", why)
	if x.Delivery.DeliveredPerSecond == nil {
		r.reason("delivery.delivered_per_second", "no positive time window")
	}

	meta := reportOptions{
		SMTP: []string{files["smtp.json"]}, Clients: files["clients.json"], Samples: files["samples.jsonl"],
		Raw: files["raw.txt"], Probe: files["probe.json"],
		Version: e.o.Label, Machine: cpuModel(), Disk: "local disk, type not detected",
		FileSystem: fsTypeOf(runDir), Seed: fmt.Sprint(e.spec.Seed),
	}
	rep, err := buildReport(meta, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("build the load report: %w", err)
	}
	return rep, nil
}

func (r *benchRun) reason(key, why string) {
	if why != "" {
		r.NotMeasured[key] = why
	}
}

func maxF(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func fsTypeOf(path string) string {
	t, _, _, _ := fsInfo(path)
	return t
}

func joinList(v []string) string {
	out := ""
	for i, s := range v {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// fetchPass fetches the small and the large message over and over on one
// connection, timing each whole UID FETCH BODY.PEEK[]. The first few of each
// are discarded as warm-up; the rest are benchFetchBlocks blocks of
// --bench-fetch-count, and each figure is the median of the blocks'.
// It starts after the settle wait, so the server's work after the drain
// (flushes, merges, a collection) has had time to finish.
func (e *benchEnv) fetchPass(ctx context.Context, pr *benchProbe, x *benchExtras) error {
	var t fetchTargets
	raw, err := os.ReadFile(filepath.Join(e.dir, "fetch-targets.json"))
	if err != nil {
		return fmt.Errorf("fetch targets: %w", err)
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return fmt.Errorf("fetch targets: %w", err)
	}
	a := e.accts[e.fetchIx]
	c, err := pr.imap.connect(ctx)
	if err != nil {
		return fmt.Errorf("fetch pass connect: %s", classNames[classifyIMAP(err, false)])
	}
	defer c.Close()
	step := func(fn func() error) error { return imapBound(ctx, c, time.Minute, fn) }
	if err := step(func() error { return c.Login(a.email, a.pw.Reveal()).Wait() }); err != nil {
		return fmt.Errorf("fetch pass login: %s", classNames[classifyIMAP(err, true)])
	}
	if err := step(func() error { _, err := c.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait(); return err }); err != nil {
		return fmt.Errorf("fetch pass select: %s", classNames[classifyIMAP(err, false)])
	}
	sleepCtx(ctx, e.o.Settle)
	x.Fetch = map[string]*fetchFigures{}
	for _, m := range []struct {
		name string
		uid  imap.UID
		want int
	}{{"small", t.Small, benchSmallBytes}, {"large", t.Large, benchLargeBytes}} {
		var ms []float64
		for i := range benchFetchWarm + benchFetchBlocks*e.o.FetchCount {
			start := time.Now()
			var got int
			err := step(func() error {
				msgs, err := c.Fetch(imap.UIDSetNum(m.uid), &imap.FetchOptions{
					UID: true, BodySection: []*imap.FetchItemBodySection{{Peek: true}},
				}).Collect()
				if err != nil {
					return err
				}
				if len(msgs) != 1 {
					return fmt.Errorf("fetch returned %d messages", len(msgs))
				}
				for _, b := range msgs[0].BodySection {
					got += len(b.Bytes)
				}
				return nil
			})
			if err != nil {
				return fmt.Errorf("fetch %s: %v", m.name, err)
			}
			if got < m.want*9/10 {
				return fmt.Errorf("fetch %s returned %d bytes, want about %d", m.name, got, m.want)
			}
			if i >= benchFetchWarm {
				ms = append(ms, millis(time.Since(start)))
			}
		}
		x.Fetch[m.name] = blockPercentileFigures(ms, benchFetchBlocks)
	}
	if e.o.FetchProtocols {
		return e.fetchProtocolsPass(ctx, a, t, x)
	}
	return nil
}

// idleReading takes resident memory and open descriptors from /metrics, or
// from the operating system when the server does not expose them, and records
// which source was used. what names the reading in the reasons.
func (e *benchEnv) idleReading(ctx context.Context, pr *benchProbe, srv *benchServer, what string, r *benchRun, sources map[string]string) (rss, fds *float64) {
	rec, err := pr.scrape(ctx)
	if err == nil && rec.RSSBytes != nil {
		rss = rec.RSSBytes
		sources["resident_memory"] = "the server's /metrics process_resident_memory_bytes"
	}
	if err == nil && rec.OpenFDs != nil {
		fds = rec.OpenFDs
		sources["open_files"] = "the server's /metrics process_open_fds"
	}
	if rss == nil || fds == nil {
		o, f, oerr := osProcess(srv.pid())
		if rss == nil && oerr == nil {
			rss = ptr(o)
			sources["resident_memory"] = "ps -o rss= on the server's process id"
		}
		if fds == nil && oerr == nil && f > 0 {
			fds = ptr(f)
			sources["open_files"] = "lsof or /proc on the server's process id"
		}
	}
	if rss == nil {
		r.reason("idle."+what+"resident_memory_bytes", "neither /metrics nor the operating system gave it")
	}
	if fds == nil {
		r.reason("idle."+what+"open_fds", "neither /metrics nor the operating system gave it")
	}
	return rss, fds
}

// costPassRate is the messages a second of the delivery cost pass: slow enough
// that each message is delivered and indexed before the next arrives, so the
// WAL group commit never merges two messages' fsyncs.
const costPassRate = 2

// costPass measures what one delivered message costs the server in Raft log
// entries, FSM applies and WAL fsyncs, and in commits of the derived indexes,
// on an idle server: nothing else writes while it runs. It sends
// --bench-cost-messages messages with one recipient, then again with
// --bench-cost-recipients distinct recipients each, and reads the counters
// before and after each pass.
func (e *benchEnv) costPass(ctx context.Context, runDir string, pr *benchProbe, srv *benchServer, dataDir string, x *benchExtras, r *benchRun) error {
	if e.o.CostMessages == 0 {
		r.reason("raft_cost", "the pass was skipped (--bench-cost-messages 0)")
		return nil
	}
	x.RaftCost = &raftCostFigures{}
	for _, p := range []struct {
		name string
		k    int
		dst  **costFigures
	}{{"single", 1, &x.RaftCost.Single}, {"multi", e.o.CostRecipients, &x.RaftCost.Multi}} {
		fig, err := e.costOnce(ctx, runDir, pr, dataDir, "raft_cost."+p.name, p.k, r)
		if err != nil {
			return fmt.Errorf("cost pass (%d recipient(s)): %w", p.k, err)
		}
		*p.dst = fig
		if srv.exited() {
			return fmt.Errorf("the server exited during the cost pass; see server.log")
		}
	}
	return nil
}

func (e *benchEnv) costOnce(ctx context.Context, runDir string, pr *benchProbe, dataDir, prefix string, k int, r *benchRun) (*costFigures, error) {
	// Anything the rebuild start or the previous pass left behind is drained
	// first, so it is not counted against this pass.
	if _, _, err := pr.waitDrained(ctx, dataDir, 250*time.Millisecond, 8, e.o.DrainTimeout); err != nil {
		return nil, fmt.Errorf("drain before: %w", err)
	}
	sleepCtx(ctx, time.Second)
	summary := filepath.Join(runDir, fmt.Sprintf("cost-%d.json", k))
	secs := (e.o.CostMessages + costPassRate - 1) / costPassRate
	cfg, err := e.sub("smtp",
		"--target", e.addr(e.ports.SMTP), "--from", "loadgen@"+e.domain, "--rcpt", joinList(e.rcpts),
		"--rate", fmt.Sprint(costPassRate), "--smtp-duration", fmt.Sprintf("%ds", secs),
		"--smtp-workers", "1", "--smtp-size", fmt.Sprint(e.o.MessageSize),
		"--rcpts-per-message", fmt.Sprint(k),
		"--smtp-summary", summary, "--target-allow", e.addr(e.ports.SMTP))
	if err != nil {
		return nil, err
	}
	s0, err := pr.scrape(ctx)
	if err != nil {
		return nil, err
	}
	code := commands["smtp"](cfg, io.Discard, io.Discard)
	if code != exitOK && code != exitServerBehind {
		r.Notes = append(r.Notes, fmt.Sprintf("the cost pass with %d recipient(s): the SMTP generator exited %d", k, code))
	}
	_, timedOut, err := pr.waitDrained(ctx, dataDir, 250*time.Millisecond, 4, e.o.DrainTimeout)
	if err != nil {
		return nil, fmt.Errorf("drain: %w", err)
	}
	s1, err := pr.scrape(ctx)
	if err != nil {
		return nil, err
	}
	var sum smtpSummary
	if err := readJSONFile("smtp cost summary", summary, &sum); err != nil {
		return nil, err
	}
	if timedOut {
		r.Notes = append(r.Notes, fmt.Sprintf("the cost pass with %d recipient(s) did not drain; its figures are lower bounds", k))
	}
	return costFiguresOf(prefix, s0, s1, sum.Counts.OK, k, r.NotMeasured), nil
}
