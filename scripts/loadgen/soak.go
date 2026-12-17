//go:build unix

package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/emersion/go-imap/v2"
)

func init() {
	commands["soak"] = runSoak
}

const (
	exitSoakUnbounded = 5
	soakArchive       = "Archive"
)

type soakMeta struct {
	Label           string   `json:"version"`
	Commit          string   `json:"commit,omitempty"`
	MachineType     string   `json:"machine_type,omitempty"`
	CPUs            int      `json:"cpus"`
	GOOS            string   `json:"goos"`
	GOARCH          string   `json:"goarch"`
	FileSystem      string   `json:"file_system,omitempty"`
	Users           int      `json:"users"`
	MessagesPerUser int      `json:"messages_per_user"`
	Rounds          int      `json:"rounds"`
	GCInterval      string   `json:"gc_interval"`
	GCMinAge        string   `json:"gc_min_age"`
	GCTicks         int      `json:"gc_ticks_waited"`
	RaftThreshold   int      `json:"raft_snapshot_threshold"`
	RaftTrailing    int      `json:"raft_trailing_logs"`
	Notes           []string `json:"notes,omitempty"`
}

type soakDoc struct {
	Generated time.Time     `json:"generated"`
	Meta      soakMeta      `json:"meta"`
	Baseline  *soakSample   `json:"baseline,omitempty"`
	Samples   []soakSample  `json:"rounds"`
	Verdicts  []soakVerdict `json:"verdicts"`
	AllBound  bool          `json:"all_bounded"`
}

func runSoak(cfg Config, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	_, code := soakMain(ctx, cfg, stdout, stderr)
	return code
}

func soakMain(ctx context.Context, cfg Config, stdout, stderr io.Writer) (*soakDoc, int) {
	o := cfg.Soak
	switch {
	case o.Bin == "":
		return nil, refuse(stderr, "--soak-bongo-bin is required")
	case o.Dir == "":
		return nil, refuse(stderr, "--soak-dir is required")
	case o.Label == "":
		return nil, refuse(stderr, "--soak-label is required")
	case o.Rounds < 3 || o.Rounds > 50:
		return nil, refuse(stderr, "--soak-rounds must be between 3 and 50")
	case o.GCTicks < 3:
		return nil, refuse(stderr, "--soak-gc-ticks must be at least 3: expunge, metadata and blob are three ticks")
	case o.GCInterval < time.Second || o.GCMinAge < time.Second || o.DiskInterval < time.Second:
		return nil, refuse(stderr, "--soak-gc-interval, --soak-gc-min-age and --soak-disk-interval must be at least 1s")
	case o.RaftThreshold < 0 || o.RaftTrailing < 0 || (o.RaftThreshold > 0 && o.RaftTrailing >= o.RaftThreshold):
		return nil, refuse(stderr, "--soak-raft-trailing must be below --soak-raft-threshold")
	}
	domain, err := checkTestDomain(cfg.TestDomain)
	if err != nil {
		return nil, refuse(stderr, "%v", err)
	}
	spec, err := newPlanSpec(domain, cfg.Seed)
	if err != nil {
		return nil, refuse(stderr, "%v", err)
	}
	if spec.Users < 4 {
		return nil, refuse(stderr, "--users must be at least 4")
	}
	if spec.needsIMAP() {
		return nil, refuse(stderr, "--folder-mix must be INBOX only: the soak seeds over SMTP")
	}
	plan, err := planSoakRounds(spec.Users-2, o.Rounds, spec.MPU)
	if err != nil {
		return nil, refuse(stderr, "%v", err)
	}
	bin, err := filepath.Abs(o.Bin)
	if err != nil {
		return nil, refuse(stderr, "--soak-bongo-bin: %v", err)
	}
	if st, err := os.Stat(bin); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return nil, refuse(stderr, "--soak-bongo-bin %s is not an executable file", o.Bin)
	}
	if err := refuseInsideRepo(o.Dir); err != nil {
		return nil, refuse(stderr, "%v", err)
	}
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, refuse(stderr, "--soak-dir: %v", err)
	}
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return nil, refuse(stderr, "--soak-dir %s is not empty", o.Dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(stderr, "loadgen: soak: %v\n", err)
		return nil, exitFail
	}
	o.Bin = bin

	e := &benchEnv{
		cfg: cfg, spec: spec, domain: domain, dir: dir, stdout: stdout, stderr: stderr,
		o: benchOptions{Bin: bin, Dir: dir, Label: o.Label, Settle: o.Settle, ReadyTimeout: o.ReadyTimeout, DrainTimeout: o.DrainTimeout},
	}
	e.note = func(s string) { fmt.Fprintf(stdout, "soak: %s\n", s) }
	doc, err := e.soak(ctx, o, plan)
	if err != nil {
		fmt.Fprintf(stderr, "loadgen: soak: %v (scratch directory kept: %s)\n", err, dir)
		return nil, exitFail
	}
	if !o.Keep {
		_ = os.RemoveAll(dir)
	}
	if !doc.AllBound {
		return doc, exitSoakUnbounded
	}
	return doc, exitOK
}

func (e *benchEnv) soak(ctx context.Context, o soakOptions, plan []soakRound) (*soakDoc, error) {
	var err error
	if e.cert, e.key, err = writeBenchCert(e.dir); err != nil {
		return nil, err
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(crand.Reader, raw); err != nil {
		return nil, fmt.Errorf("secret: %w", err)
	}
	e.secret = base64.StdEncoding.EncodeToString(raw)
	secretFile := filepath.Join(e.dir, "session-secret")
	if err := os.WriteFile(secretFile, []byte(e.secret+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write secret: %w", err)
	}
	if e.ports, err = pickPorts(); err != nil {
		return nil, err
	}
	e.state = filepath.Join(e.dir, "seed.state")
	if _, _, err = e.seed(ctx, secretFile); err != nil {
		return nil, err
	}

	runDir := filepath.Join(e.dir, "soak")
	dataDir := filepath.Join(runDir, "data")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}
	if err := copyTree(filepath.Join(e.dir, "seed", "data"), dataDir); err != nil {
		return nil, fmt.Errorf("copy the seeded data: %w", err)
	}
	hcl, err := soakExtraConfig(benchHCL(dataDir, e.cert, e.key, e.ports), o)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(e.hclPath(runDir), []byte(hcl), 0o600); err != nil {
		return nil, err
	}

	// The hooks are read from the environment of the child.
	for k, v := range map[string]string{
		"BONGO_SOAK_GC_INTERVAL":   o.GCInterval.String(),
		"BONGO_SOAK_GC_MIN_AGE":    o.GCMinAge.String(),
		"BONGO_SOAK_DISK_INTERVAL": o.DiskInterval.String(),
	} {
		old, had := os.LookupEnv(k)
		if err := os.Setenv(k, v); err != nil {
			return nil, err
		}
		defer func() {
			if had {
				_ = os.Setenv(k, old)
			} else {
				_ = os.Unsetenv(k)
			}
		}()
	}
	srv, err := e.start(runDir)
	if err != nil {
		return nil, err
	}
	defer srv.kill()
	pr := newBenchProbe(e.cfg, e.ports)
	if _, err := pr.waitReady(ctx, srv, srv.started, e.o.ReadyTimeout); err != nil {
		return nil, fmt.Errorf("soak server: %w", err)
	}
	time.Sleep(e.o.Settle)

	fsType, _, _, _ := fsInfo(e.dir)
	doc := &soakDoc{Generated: time.Now().UTC()}
	doc.Meta = soakMeta{
		Label: o.Label, Commit: o.Commit, MachineType: cpuModel(), CPUs: runtime.NumCPU(),
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, FileSystem: fsType,
		Users: e.spec.Users, MessagesPerUser: e.spec.MPU, Rounds: o.Rounds,
		GCInterval: o.GCInterval.String(), GCMinAge: o.GCMinAge.String(), GCTicks: o.GCTicks,
		RaftThreshold: o.RaftThreshold, RaftTrailing: o.RaftTrailing,
	}
	if o.SearchOpen > 0 {
		doc.Meta.Notes = append(doc.Meta.Notes, fmt.Sprintf("storage.max_open_search_indexes = %d", o.SearchOpen))
	}
	if o.RaftThreshold == 0 && o.RaftTrailing == 0 {
		doc.Meta.Notes = append(doc.Meta.Notes, "the server's default Raft retention was used")
	}

	base, err := e.soakSample(ctx, pr, dataDir, 0, time.Now())
	if err != nil {
		return nil, err
	}
	doc.Baseline = base

	// The soak works on the accounts that are not the probe or the fetch
	// account; the plan indexes those.
	var work []account
	for i, a := range e.accts {
		if i != e.probeIx && i != e.fetchIx {
			work = append(work, a)
		}
	}
	var seq int
	for _, r := range plan {
		e.note(fmt.Sprintf("round %d of %d on %d accounts", r.Round, len(plan), len(r.Accounts)))
		for _, ai := range r.Accounts {
			if err := e.soakAccount(ctx, pr, work[ai], r, ai, &seq); err != nil {
				return nil, fmt.Errorf("round %d, account %d: %w", r.Round, ai, err)
			}
		}
		if _, timedOut, err := pr.waitDrained(ctx, dataDir, 250*time.Millisecond, 8, e.o.DrainTimeout); err != nil {
			return nil, fmt.Errorf("round %d drain: %w", r.Round, err)
		} else if timedOut {
			return nil, fmt.Errorf("round %d: the server did not deliver and index within --soak-drain-timeout", r.Round)
		}
		wait := time.Duration(o.GCTicks+1) * o.GCInterval
		e.note(fmt.Sprintf("round %d: waiting %s for %d garbage collection ticks", r.Round, wait, o.GCTicks))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		s, err := e.soakSample(ctx, pr, dataDir, r.Round, time.Now())
		if err != nil {
			return nil, err
		}
		doc.Samples = append(doc.Samples, *s)
		e.note(fmt.Sprintf("round %d: %s", r.Round, soakLine(s)))
	}
	if err := srv.stop(benchStopTimeout); err != nil {
		return nil, err
	}

	doc.Verdicts, err = soakVerdicts(doc.Samples, soakRaftBounds{Threshold: doc.Meta.RaftThreshold, Trailing: doc.Meta.RaftTrailing})
	if err != nil {
		return nil, err
	}
	doc.AllBound = true
	for _, v := range doc.Verdicts {
		if !v.Bounded {
			doc.AllBound = false
		}
	}
	if err := writeSoakReport(o.Out, doc); err != nil {
		return nil, err
	}
	fmt.Fprintf(e.stdout, "soak: report %s\n", o.Out)
	return doc, nil
}

func soakLine(s *soakSample) string {
	var parts []string
	for _, c := range soakComponents {
		if v, ok := s.Components[c]; ok {
			parts = append(parts, fmt.Sprintf("%s=%.1fMiB", c, v/(1<<20)))
		}
	}
	line := strings.Join(parts, " ") + fmt.Sprintf(" raft_entries=%.0f", s.RaftLogEntries)
	if s.PebbleParts != nil {
		line += fmt.Sprintf(" pebble_tables=%.1fMiB pebble_wal=%.1fMiB pebble_wal_obsolete=%.1fMiB",
			s.PebbleParts["tables"]/(1<<20), s.PebbleParts["wal"]/(1<<20), s.PebbleParts["wal_obsolete"]/(1<<20))
	}
	return line
}

// soakSample waits for a disk sample the server took after since, reads it
// from /metrics, and walks the data directory for the cross-check.
func (e *benchEnv) soakSample(ctx context.Context, pr *benchProbe, dataDir string, round int, since time.Time) (*soakSample, error) {
	deadline := time.Now().Add(2 * time.Minute)
	for {
		_, body := scrapeOnce(ctx, pr.hc, pr.metrics, 10*time.Second)
		comps, entries, sampled, ok := parseDiskMetrics(body)
		if ok && !sampled.Before(since) {
			s := &soakSample{Round: round, Components: comps, RaftLogEntries: entries}
			s.PebbleParts, s.PebbleWALFiles, s.PebbleFlushes = parsePebbleParts(body)
			w, err := walkDataDir(dataDir)
			if err != nil {
				return nil, err
			}
			s.External = map[string]float64{
				"pebble+raft_log": float64(w.class(clsPebble).Allocated),
				"blobs":           float64(w.class(clsBlobs).Allocated),
				"sqlite": float64(w.class(clsSQLiteUser).Allocated + w.class(clsSQLiteUserWAL).Allocated +
					w.class(clsSQLiteUserSHM).Allocated + w.class(clsSQLiteSystem).Allocated),
				"search":         float64(w.class(clsBleveUser).Allocated + w.class(clsBleveGAL).Allocated),
				"raft_snapshots": float64(w.class(clsRaftSnapshots).Allocated),
				"spool":          float64(w.class(clsSpool).Allocated),
			}
			s.SnapshotsOnDisk = countSnapshots(snapshotStoreDir(dataDir))
			s.SnapshotParts = snapshotParts(snapshotStoreDir(dataDir))
			return s, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("the server did not publish a disk sample taken after the round (is this a soakhooks build?)")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// snapshotParts reads the tar headers of every finished snapshot's state.bin
// (a tarred Pebble checkpoint) and sums the file sizes by kind: tables (.sst),
// wal (.log) and other (manifest, options, markers). It reads headers only and
// skips the file bodies. nil when there is no finished snapshot or one cannot
// be read.
func snapshotParts(dir string) map[string]float64 {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var parts map[string]float64
	for _, e := range ents {
		if !e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		p, err := tarParts(filepath.Join(dir, e.Name(), "state.bin"))
		if err != nil {
			return nil
		}
		if parts == nil {
			parts = map[string]float64{}
		}
		for k, v := range p {
			parts[k] += v
		}
	}
	return parts
}

// tarParts sums the sizes of the regular files in one tar by kind.
func tarParts(path string) (map[string]float64, error) {
	f, err := os.Open(path) // #nosec G304 -- a path under the soak's own data directory
	if err != nil {
		return nil, err
	}
	defer f.Close()
	parts := map[string]float64{"tables": 0, "wal": 0, "other": 0}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return parts, nil
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		switch filepath.Ext(h.Name) {
		case ".sst":
			parts["tables"] += float64(h.Size)
		case ".log":
			parts["wal"] += float64(h.Size)
		default:
			parts["other"] += float64(h.Size)
		}
	}
}

// snapshotStoreDir is where the finished snapshots of a server data directory
// are: raft's file snapshot store keeps them in a "snapshots" directory under
// the base the server gives it (raft-snapshots), one directory each.
func snapshotStoreDir(dataDir string) string {
	return filepath.Join(dataDir, "raft-snapshots", "snapshots")
}

// countSnapshots counts the finished snapshots on disk.
func countSnapshots(dir string) int {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		if e.IsDir() && !strings.HasSuffix(e.Name(), ".tmp") {
			n++
		}
	}
	return n
}

// parseDiskMetrics reads bongo_disk_bytes, bongo_raft_log_entries and the
// sample time from a scrape. ok is false when no sample has been taken yet.
func parseDiskMetrics(body []byte) (comps map[string]float64, entries float64, sampled time.Time, ok bool) {
	comps = map[string]float64{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	var ts float64
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, `bongo_disk_bytes{component="`):
			rest := strings.TrimPrefix(line, `bongo_disk_bytes{component="`)
			name, val, found := strings.Cut(rest, `"} `)
			if !found {
				continue
			}
			if v, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil {
				comps[name] = v
			}
		case strings.HasPrefix(line, "bongo_raft_log_entries "):
			entries, _ = strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(line, "bongo_raft_log_entries ")), 64)
		case strings.HasPrefix(line, "bongo_disk_usage_sampled_timestamp_seconds "):
			ts, _ = strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(line, "bongo_disk_usage_sampled_timestamp_seconds ")), 64)
		}
	}
	if ts <= 0 || len(comps) == 0 {
		return nil, 0, time.Time{}, false
	}
	return comps, entries, time.Unix(int64(ts), 0), true
}

// parsePebbleParts reads bongo_pebble_disk_bytes{part},
// bongo_pebble_wal_files{state} and bongo_pebble_flushes_total from a scrape.
// Each is nil when the server does not publish it.
func parsePebbleParts(body []byte) (parts, walFiles map[string]float64, flushes *float64) {
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	read := func(line, prefix string, into *map[string]float64) {
		name, val, found := strings.Cut(strings.TrimPrefix(line, prefix), `"} `)
		if !found {
			return
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil {
			return
		}
		if *into == nil {
			*into = map[string]float64{}
		}
		(*into)[name] = v
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, `bongo_pebble_disk_bytes{part="`):
			read(line, `bongo_pebble_disk_bytes{part="`, &parts)
		case strings.HasPrefix(line, `bongo_pebble_wal_files{state="`):
			read(line, `bongo_pebble_wal_files{state="`, &walFiles)
		case strings.HasPrefix(line, "bongo_pebble_flushes_total "):
			if v, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(line, "bongo_pebble_flushes_total ")), 64); err == nil {
				flushes = &v
			}
		}
	}
	return parts, walFiles, flushes
}

// soakAccount runs one round's work on one account over IMAP.
func (e *benchEnv) soakAccount(ctx context.Context, pr *benchProbe, a account, r soakRound, accIdx int, seq *int) error {
	c, err := pr.imap.connect(ctx)
	if err != nil {
		return fmt.Errorf("connect: %s", classNames[classifyIMAP(err, false)])
	}
	defer c.Close()
	step := func(what string, fn func() error) error {
		if err := imapBound(ctx, c, 2*time.Minute, fn); err != nil {
			return fmt.Errorf("%s: %s", what, classNames[classifyIMAP(err, false)])
		}
		return nil
	}
	if err := step("login", func() error { return c.Login(a.email, a.pw.Reveal()).Wait() }); err != nil {
		return err
	}
	// The archive may exist already from an earlier round.
	_ = step("create archive", func() error { return c.Create(soakArchive, nil).Wait() })

	allUIDs := func(mailbox string) ([]imap.UID, error) {
		var uids []imap.UID
		err := step("list "+mailbox, func() error {
			if _, err := c.Select(mailbox, nil).Wait(); err != nil {
				return err
			}
			data, err := c.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
			if err != nil {
				return err
			}
			uids = data.AllUIDs()
			return nil
		})
		return uids, err
	}
	every := func(uids []imap.UID, n int) []imap.UID {
		var out []imap.UID
		for i, u := range uids {
			if i%n == 0 {
				out = append(out, u)
			}
		}
		return out
	}
	remove := func(what string, uids []imap.UID) error {
		if len(uids) == 0 {
			return nil
		}
		return step(what, func() error {
			if err := c.Store(imap.UIDSetNum(uids...), &imap.StoreFlags{
				Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted},
			}, nil).Close(); err != nil {
				return err
			}
			return c.Expunge().Close()
		})
	}
	appendFresh := func(mailbox string, n int) error {
		for range n {
			*seq++
			body := soakMessage(e.domain, a.email, r.Round, accIdx, *seq)
			if err := step("append "+mailbox, func() error {
				cmd := c.Append(mailbox, int64(len(body)), nil)
				if _, err := cmd.Write(body); err != nil {
					_ = cmd.Close()
					return err
				}
				if err := cmd.Close(); err != nil {
					return err
				}
				_, err := cmd.Wait()
				return err
			}); err != nil {
				return err
			}
		}
		return nil
	}

	inbox, err := allUIDs("INBOX")
	if err != nil {
		return err
	}
	original := len(inbox)
	if moved := every(inbox, r.MoveEvery); len(moved) > 0 {
		if err := step("move", func() error {
			_, err := c.Move(imap.UIDSetNum(moved...), soakArchive).Wait()
			return err
		}); err != nil {
			return err
		}
	}
	if inbox, err = allUIDs("INBOX"); err != nil {
		return err
	}
	if err := remove("expunge", every(inbox, r.ExpungeEvery)); err != nil {
		return err
	}
	if r.EmptyArchive {
		arch, err := allUIDs(soakArchive)
		if err != nil {
			return err
		}
		if err := remove("empty archive", arch); err != nil {
			return err
		}
	}
	if inbox, err = allUIDs("INBOX"); err != nil {
		return err
	}
	if r.RefillINBOX && original > len(inbox) {
		if err := appendFresh("INBOX", original-len(inbox)); err != nil {
			return err
		}
	}
	return appendFresh(soakArchive, r.RefillArchive)
}

// soakMessage is a fresh message: every header and body line is unique to
// (round, account, sequence), so it is a new blob and never a duplicate.
func soakMessage(domain, to string, round, acct, seq int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: soak@%s\r\nTo: %s\r\nSubject: soak %d-%d-%d\r\nMessage-ID: <soak-%d-%d-%d@%s>\r\nDate: Mon, 01 Jan 2026 00:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
		domain, to, round, acct, seq, round, acct, seq, domain)
	size := 2048 + (seq%8)*1024
	for line := 0; b.Len() < size; line++ {
		fmt.Fprintf(&b, "soak %d %d %d line %05d abcdefghijklmnopqrstuvwxyz\r\n", round, acct, seq, line)
	}
	return []byte(b.String())
}

func writeSoakReport(path string, doc *soakDoc) error {
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	if err := writeFileAtomic(path, append(raw, '\n')); err != nil {
		return err
	}
	md := strings.TrimSuffix(path, filepath.Ext(path)) + ".md"
	return writeFileAtomic(md, []byte(doc.markdown()))
}

func (d *soakDoc) markdown() string {
	var b strings.Builder
	m := d.Meta
	fmt.Fprintf(&b, "# Soak report\n\nVersion %s", m.Label)
	if m.Commit != "" {
		fmt.Fprintf(&b, " (%s)", m.Commit)
	}
	fmt.Fprintf(&b, ", %s/%s, %d CPUs, %s, file system %s. Plan: %d accounts of %d messages, %d rounds.\n",
		m.GOOS, m.GOARCH, m.CPUs, m.MachineType, m.FileSystem, m.Users, m.MessagesPerUser, m.Rounds)
	fmt.Fprintf(&b, "Garbage collection every %s with a minimum age of %s, %d ticks waited per round. Raft snapshot_threshold %d, trailing_logs %d (0 is the server default).\n\n",
		m.GCInterval, m.GCMinAge, m.GCTicks, m.RaftThreshold, m.RaftTrailing)
	fmt.Fprintf(&b, "## Disk by component, MiB\n\n| round |")
	for _, c := range soakComponents {
		fmt.Fprintf(&b, " %s |", c)
	}
	fmt.Fprintf(&b, " raft log entries | snapshots on disk |\n|---|")
	for range soakComponents {
		b.WriteString("---|")
	}
	b.WriteString("---|---|\n")
	row := func(label string, s soakSample) {
		fmt.Fprintf(&b, "| %s |", label)
		for _, c := range soakComponents {
			if v, ok := s.Components[c]; ok {
				fmt.Fprintf(&b, " %.2f |", v/(1<<20))
			} else {
				b.WriteString(" - |")
			}
		}
		fmt.Fprintf(&b, " %.0f | %d |\n", s.RaftLogEntries, s.SnapshotsOnDisk)
	}
	if d.Baseline != nil {
		row("start", *d.Baseline)
	}
	for _, s := range d.Samples {
		row(strconv.Itoa(s.Round), s)
	}
	b.WriteString("\n## Verdict\n\n| component | after round 1 | final | peak | final / round 1 | final / previous | levelled over the last 3 rounds | bounded |\n|---|---|---|---|---|---|---|---|\n")
	for _, v := range d.Verdicts {
		verdict := "yes"
		if !v.Bounded {
			verdict = "NO: " + v.Reason
		} else if v.Reason != "" {
			verdict = "yes (" + v.Reason + ")"
		}
		lev := "no"
		if v.Levelled {
			lev = "yes"
		}
		if v.JudgedOn == "parts" {
			verdict += fmt.Sprintf("; judged on its parts: log peak %.2f MiB, data %.2f MiB after round %d (the first with a flush after round 1) and %.2f MiB at the end; the ratios and levelling are the data's",
				v.WALPeak/(1<<20), v.DataFirst/(1<<20), v.BaselineRound, v.DataFinal/(1<<20))
		}
		if v.JudgedOn == "entries" {
			verdict += "; judged on its entry count (trailing_logs + snapshot_threshold + the largest other round's rise), not its bytes; the byte columns are for reading only"
		}
		fmt.Fprintf(&b, "| %s | %.2f | %.2f | %.2f | %.2f | %.2f | %s | %s |\n", v.Component,
			v.First/(1<<20), v.Final/(1<<20), v.Peak/(1<<20), v.FinalRatio, v.LastGrowth, lev, verdict)
	}
	b.WriteString("\n## Cross-check, MiB\n\nThe same sizes from a walk of the data directory after each round (hard links counted once across the whole directory, so pebble includes the Raft log and raft_snapshots excludes tables Pebble still holds).\n\n| round | pebble+raft_log | blobs | sqlite | search | raft_snapshots | spool |\n|---|---|---|---|---|---|---|\n")
	for _, s := range d.Samples {
		fmt.Fprintf(&b, "| %d |", s.Round)
		for _, k := range []string{"pebble+raft_log", "blobs", "sqlite", "search", "raft_snapshots", "spool"} {
			fmt.Fprintf(&b, " %.2f |", s.External[k]/(1<<20))
		}
		b.WriteString("\n")
	}
	d.pebblePartsMarkdown(&b)
	return b.String()
}

// pebbleParts are the columns of the Pebble table, in order.
var pebbleParts = []string{"tables", "tables_obsolete", "wal", "wal_obsolete", "other"}

// pebblePartsMarkdown writes the Pebble table when the server published the
// split. The parts are the whole data Pebble, so they add up to pebble plus
// raft_log, read a moment later.
func (d *soakDoc) pebblePartsMarkdown(b *strings.Builder) {
	rows := make([]soakSample, 0, len(d.Samples)+1)
	if d.Baseline != nil {
		rows = append(rows, *d.Baseline)
	}
	rows = append(rows, d.Samples...)
	found := false
	for _, s := range rows {
		found = found || s.PebbleParts != nil
	}
	if !found {
		return
	}
	b.WriteString("\n## Pebble by part, MiB\n\nThe whole data Pebble (Raft log included) from bongo_pebble_disk_bytes, read in the same scrape as the sample.\n\n| round |")
	for _, p := range pebbleParts {
		fmt.Fprintf(b, " %s |", p)
	}
	b.WriteString(" log files live / obsolete | flushes | snapshot tables+other | snapshot log |\n|---|")
	for range pebbleParts {
		b.WriteString("---|")
	}
	b.WriteString("---|---|---|---|\n")
	for i, s := range rows {
		label := strconv.Itoa(s.Round)
		if i == 0 && d.Baseline != nil {
			label = "start"
		}
		fmt.Fprintf(b, "| %s |", label)
		for _, p := range pebbleParts {
			if v, ok := s.PebbleParts[p]; ok {
				fmt.Fprintf(b, " %.2f |", v/(1<<20))
			} else {
				b.WriteString(" - |")
			}
		}
		if s.PebbleWALFiles != nil {
			fmt.Fprintf(b, " %.0f / %.0f |", s.PebbleWALFiles["live"], s.PebbleWALFiles["obsolete"])
		} else {
			b.WriteString(" - |")
		}
		if s.PebbleFlushes != nil {
			fmt.Fprintf(b, " %.0f |", *s.PebbleFlushes)
		} else {
			b.WriteString(" - |")
		}
		if s.SnapshotParts != nil {
			fmt.Fprintf(b, " %.2f | %.2f |\n", (s.SnapshotParts["tables"]+s.SnapshotParts["other"])/(1<<20), s.SnapshotParts["wal"]/(1<<20))
		} else {
			b.WriteString(" - | - |\n")
		}
	}
}
