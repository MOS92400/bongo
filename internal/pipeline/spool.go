package pipeline

import (
	"container/heap"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/fsx"
	"github.com/bongo-project/bongo/internal/observability"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

const envSuffix = ".env"

// deliver/ is no longer written (a completed envelope is removed), but it is
// still created so an older binary, which moves envelopes there, still runs.
var spoolDirs = []string{"incoming", "processing", "deliver", "quarantine", "error"}

// WriteEnvelope stages data in a temp file before the atomic rename. The temp
// name must not end in envSuffix: every scan selects envelopes by that suffix,
// and a scan that saw a half-written file would move or read it before the
// rename, failing the writer with "no such file or directory".
const (
	tmpPrefix = ".tmp-"
	tmpSuffix = ".tmp"
)

// isEnvelopeFile reports whether a directory entry is a finished envelope.
// Temp files are excluded by prefix as well as suffix so that ".tmp-*.env"
// files left by an older binary are never treated as envelopes.
func isEnvelopeFile(e os.DirEntry) bool {
	name := e.Name()
	return !e.IsDir() && filepath.Ext(name) == envSuffix && !strings.HasPrefix(name, tmpPrefix)
}

// removeStaleTempFiles deletes temp files a crash left behind in the spool
// directories. It runs at startup, when this process has no writers yet, and
// returns the number removed.
func (s *SpoolStore) removeStaleTempFiles() (int, error) {
	removed := 0
	for _, d := range spoolDirs {
		entries, err := os.ReadDir(filepath.Join(s.baseDir, d))
		if err != nil {
			return removed, fmt.Errorf("spool: read %s for temp cleanup: %w", d, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), tmpPrefix) {
				continue
			}
			if err := os.Remove(filepath.Join(s.baseDir, d, e.Name())); err != nil && !os.IsNotExist(err) {
				return removed, fmt.Errorf("spool: remove stale temp %s/%s: %w", d, e.Name(), err)
			}
			removed++
		}
	}
	return removed, nil
}

// SpoolStore manages the filesystem spool queue for the message processing pipeline.
// Messages flow through directories as they are processed:
//
//	incoming/ -> processing/ -> (removed once every stage has run)
//	                        \-> quarantine/
//	                        \-> error/
//
// deliver/ is legacy: an earlier binary moved completed envelopes there and
// nothing ever read them. NewSpoolStore deletes any it finds.
type SpoolStore struct {
	baseDir string
	logger  *slog.Logger

	// beforeListRead, when set, runs in List between the directory read and
	// each envelope's file read. Tests use it to move an envelope inside that
	// window, which cannot otherwise be hit deterministically.
	beforeListRead func(dir, id string)

	// mu guards batch. batch holds the names of the oldest envelopes in
	// incoming/ as of the last scan, oldest first; Dequeue serves from it and
	// scans again only when it is empty. See Dequeue.
	mu    sync.Mutex
	batch []string

	// incoming counts the envelopes in incoming/. Every scan sets it to the
	// exact number and each write, move and removal through the store adjusts
	// it in between, so it may drift only until the next scan.
	incoming atomic.Int64

	// scans counts scans of incoming/; tests read it.
	scans atomic.Int64

	// now is the clock Dequeue compares a deferred envelope's due time with;
	// tests replace it. Nil means time.Now.
	now func() time.Time
}

func (s *SpoolStore) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// dequeueBatch is how many of the oldest envelopes one scan of incoming/ keeps
// for Dequeue to serve. It bounds both the memory a scan holds and how often a
// backlog is scanned.
const dequeueBatch = 1024

// scanChunk is how many directory entries a scan reads at a time.
const scanChunk = 4096

// NewSpoolStore creates the spool directory structure and returns a SpoolStore.
// It calls RecoverCrashed to move any messages left in processing/ back to incoming/.
func NewSpoolStore(baseDir string, logger *slog.Logger) (*SpoolStore, error) {
	for _, d := range spoolDirs {
		path := filepath.Join(baseDir, d)
		if err := os.MkdirAll(path, 0o750); err != nil {
			return nil, fmt.Errorf("spool: create directory %s: %w", path, err)
		}
	}

	s := &SpoolStore{
		baseDir: baseDir,
		logger:  logger,
	}

	if n, err := s.removeStaleTempFiles(); err != nil {
		return nil, err
	} else if n > 0 {
		logger.Warn("spool: removed stale temp files", "count", n)
	}

	n, err := s.RecoverCrashed()
	if err != nil {
		return nil, fmt.Errorf("spool: recover crashed: %w", err)
	}
	if n > 0 {
		logger.Info("spool: recovered crashed messages", "count", n)
	}

	if n, err := s.removeDeliveredEnvelopes(); err != nil {
		return nil, err
	} else if n > 0 {
		logger.Info("spool: removed delivered envelopes", "count", n)
	}

	if _, _, err := s.scanIncoming(0); err != nil {
		return nil, err
	}

	return s, nil
}

// removeDeliveredEnvelopes deletes the envelopes an earlier binary left in
// deliver/. Each belongs to a message whose pipeline finished, so nothing will
// read it again, and while it stays the blob GC counts its blob as referenced
// even after the mail is deleted. Only envelope files are removed. It returns
// the number removed.
func (s *SpoolStore) removeDeliveredEnvelopes() (int, error) {
	dir := filepath.Join(s.baseDir, "deliver")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("spool: read deliver for cleanup: %w", err)
	}
	removed := 0
	for _, e := range entries {
		if !isEnvelopeFile(e) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !os.IsNotExist(err) {
			return removed, fmt.Errorf("spool: remove delivered envelope %s: %w", e.Name(), err)
		}
		removed++
	}
	return removed, nil
}

// Enqueue marshals the envelope and writes it atomically to incoming/.
func (s *SpoolStore) Enqueue(env *bongov1.QueueEnvelope) error {
	return s.WriteEnvelope("incoming", env)
}

// Dequeue reads the oldest envelope from incoming/, moves it atomically to processing/,
// and returns it. Returns nil, nil if the queue is empty.
//
// Oldest means the earliest file modification time, ties broken by name.
// Envelope IDs are random (uuid.New) or derived from a web send ID, so name
// order is arbitrary: picking by name processed a backlog in random order, and
// a message whose ID sorted late waited until the whole queue had drained
// (hours, in the load-test soak). Enqueue writes by rename, so the time is when
// the message was queued; RecoverCrashed and the shutdown return also move by
// rename and keep it.
//
// One scan keeps the dequeueBatch oldest envelopes and Dequeue serves them
// before scanning again. Scanning for every message made a backlog of n
// messages cost n squared stats: in the v0.19.0 load test 616,000 queued
// messages drained at one every 15 seconds. An envelope that arrives while a
// batch is being served is newer than all of it, so order is kept; one moved
// back into incoming/ with an older time (a retry, a quarantine release) waits
// at most until the batch is served.
func (s *SpoolStore) Dequeue() (*bongov1.QueueEnvelope, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for {
		if len(s.batch) == 0 {
			oldest, _, err := s.scanIncoming(dequeueBatch)
			if err != nil {
				return nil, err
			}
			if len(oldest) == 0 {
				return nil, nil
			}
			s.batch = oldest
		}
		name := s.batch[0]
		s.batch = s.batch[1:]
		id := name[:len(name)-len(envSuffix)]

		src := filepath.Join(s.baseDir, "incoming", name)
		dst := filepath.Join(s.baseDir, "processing", name)

		// A deferred envelope (a temporary failure waiting for its next
		// attempt) carries its due time as its modification time. The batch
		// is oldest first, so everything behind a future entry is future too:
		// drop the batch and serve nothing until the next scan. Envelopes
		// that are due sort ahead of it, so it never holds one back.
		if info, err := os.Stat(src); err == nil && info.ModTime().After(s.clock()) {
			s.batch = nil
			return nil, nil
		}
		if err := os.Rename(src, dst); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// Removed or moved since the scan.
				continue
			}
			return nil, fmt.Errorf("spool: dequeue rename %s: %w", id, err)
		}
		s.addIncoming(-1)

		env, err := s.ReadEnvelope("processing", id)
		if err != nil {
			return nil, fmt.Errorf("spool: dequeue read %s: %w", id, err)
		}
		// The envelope's own due time is authoritative: a file whose
		// modification time was reset (a restore, a copy) must still wait.
		if due := env.GetNextAttemptAt(); due > s.clock().Unix() {
			if err := s.Defer(env, time.Unix(due, 0)); err != nil {
				return nil, fmt.Errorf("spool: dequeue re-defer %s: %w", id, err)
			}
			s.batch = nil
			return nil, nil
		}
		return env, nil
	}
}

// Defer writes env to processing/ and returns it to incoming/ with its
// modification time set to due, so Dequeue does not serve it before then.
// The caller sets env.NextAttemptAt (and the attempt count) first: they are
// persisted before the move, so a crash in between leaves the envelope in
// processing/ for RecoverCrashed with its progress recorded. The envelope
// stays in incoming/ (a directory the blob GC scans), and an older binary,
// which ignores the due time, processes it at once.
func (s *SpoolStore) Defer(env *bongov1.QueueEnvelope, due time.Time) error {
	if err := s.WriteEnvelope("processing", env); err != nil {
		return err
	}
	path := filepath.Join(s.baseDir, "processing", env.Id+envSuffix)
	if err := os.Chtimes(path, due, due); err != nil {
		return fmt.Errorf("spool: set due time of %s: %w", env.Id, err)
	}
	return s.Move(env.Id, "processing", "incoming")
}

// IncomingDepth returns the number of envelopes waiting in incoming/.
func (s *SpoolStore) IncomingDepth() int64 {
	return max(s.incoming.Load(), 0)
}

func (s *SpoolStore) addIncoming(delta int64) {
	observability.PipelineIncoming.Set(float64(max(s.incoming.Add(delta), 0)))
}

// scanIncoming reads incoming/ in chunks and returns the names of the keep
// oldest envelopes, oldest first, and the number of envelopes it saw, which it
// also stores as the incoming count. Memory is bounded by keep and scanChunk,
// not by the size of the directory.
func (s *SpoolStore) scanIncoming(keep int) ([]string, int, error) {
	f, err := os.Open(filepath.Join(s.baseDir, "incoming"))
	if err != nil {
		return nil, 0, fmt.Errorf("spool: read incoming: %w", err)
	}
	defer func() { _ = f.Close() }()

	s.scans.Add(1)
	h := &newestFirst{}
	total := 0
	for {
		entries, err := f.ReadDir(scanChunk)
		for _, e := range entries {
			if !isEnvelopeFile(e) {
				continue
			}
			info, err := e.Info()
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, 0, fmt.Errorf("spool: stat incoming/%s: %w", e.Name(), err)
			}
			total++
			if keep == 0 {
				continue
			}
			c := queued{name: e.Name(), mod: info.ModTime()}
			if h.Len() < keep {
				heap.Push(h, c)
			} else if c.before((*h)[0]) {
				(*h)[0] = c
				heap.Fix(h, 0)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, fmt.Errorf("spool: read incoming: %w", err)
		}
	}

	s.incoming.Store(int64(total))
	observability.PipelineIncoming.Set(float64(total))

	oldest := make([]string, h.Len())
	for i := len(oldest) - 1; i >= 0; i-- {
		oldest[i] = heap.Pop(h).(queued).name
	}
	return oldest, total, nil
}

// queued is one envelope seen by a scan.
type queued struct {
	name string
	mod  time.Time
}

// before orders envelopes by queue time, ties broken by name.
func (q queued) before(o queued) bool {
	return q.mod.Before(o.mod) || (q.mod.Equal(o.mod) && q.name < o.name)
}

// newestFirst is a max-heap: its root is the newest envelope kept, the one a
// scan drops when it finds an older one.
type newestFirst []queued

func (h newestFirst) Len() int           { return len(h) }
func (h newestFirst) Less(i, j int) bool { return h[j].before(h[i]) }
func (h newestFirst) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *newestFirst) Push(x any)        { *h = append(*h, x.(queued)) }
func (h *newestFirst) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// Move moves {id}.env from the named from directory to the named to directory atomically.
func (s *SpoolStore) Move(id string, from string, to string) error {
	filename := id + envSuffix
	src := filepath.Join(s.baseDir, from, filename)
	dst := filepath.Join(s.baseDir, to, filename)
	if err := os.Rename(src, dst); err != nil {
		return fmt.Errorf("spool: move %s from %s to %s: %w", id, from, to, err)
	}
	if to == "incoming" {
		s.addIncoming(1)
	}
	if from == "incoming" {
		s.addIncoming(-1)
	}
	return nil
}

// List returns all envelopes in the named directory, sorted by filename.
//
// The listing is a snapshot, not a lock: the runner renames envelopes between
// directories and removes them on completion while List runs. An envelope that
// vanishes between the directory read and its file read is therefore skipped,
// exactly as if it had gone a moment before the directory read, which List has
// always tolerated. Every caller reads the result that way (the blob GC's
// reference scan, the error and quarantine purges, the quarantine page), and
// failing instead aborted the blob GC on most passes under load. Any other
// read or unmarshal failure is still an error: that envelope is present and
// its contents are unknown.
func (s *SpoolStore) List(dir string) ([]*bongov1.QueueEnvelope, error) {
	entries, err := os.ReadDir(filepath.Join(s.baseDir, dir))
	if err != nil {
		return nil, fmt.Errorf("spool: list %s: %w", dir, err)
	}

	var envs []*bongov1.QueueEnvelope
	for _, e := range entries {
		if !isEnvelopeFile(e) {
			continue
		}
		id := e.Name()[:len(e.Name())-len(envSuffix)]
		if s.beforeListRead != nil {
			s.beforeListRead(dir, id)
		}
		env, err := s.ReadEnvelope(dir, id)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("spool: list read %s/%s: %w", dir, id, err)
		}
		envs = append(envs, env)
	}

	return envs, nil
}

// ReadEnvelope reads and unmarshals a single envelope from dir.
func (s *SpoolStore) ReadEnvelope(dir string, id string) (*bongov1.QueueEnvelope, error) {
	path := filepath.Join(s.baseDir, dir, id+envSuffix)
	data, err := os.ReadFile(path) // #nosec G304 -- dir/id are internal spool names beneath baseDir
	if err != nil {
		return nil, fmt.Errorf("spool: read envelope %s/%s: %w", dir, id, err)
	}

	var env bongov1.QueueEnvelope
	if err := proto.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("spool: unmarshal envelope %s/%s: %w", dir, id, err)
	}

	return &env, nil
}

// WriteEnvelope marshals and writes an envelope to dir atomically.
// The envelope's Id field is used as the filename base.
func (s *SpoolStore) WriteEnvelope(dir string, env *bongov1.QueueEnvelope) error {
	data, err := proto.Marshal(env)
	if err != nil {
		return fmt.Errorf("spool: marshal envelope %s: %w", env.Id, err)
	}

	dirPath := filepath.Join(s.baseDir, dir)
	tmpPath := filepath.Join(dirPath, tmpPrefix+env.Id+tmpSuffix)
	finalPath := filepath.Join(dirPath, env.Id+envSuffix)

	if err := writeFileSynced(tmpPath, data); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("spool: write temp %s: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, finalPath); err != nil {
		// Best-effort cleanup of temp file on rename failure.
		_ = os.Remove(tmpPath)
		return fmt.Errorf("spool: rename temp to final %s: %w", env.Id, err)
	}
	// The envelope is not reported written until its directory entry is on
	// disk too. Move and RecoverCrashed renames are not synced: a lost rename
	// leaves the envelope in its previous directory, and every stage replays
	// idempotently from its flags.
	if dir == "incoming" {
		s.addIncoming(1)
	}
	if err := fsx.SyncDir(dirPath); err != nil {
		// A write to incoming/ is a fresh Enqueue: report it as failed and
		// make it so, or the envelope would be delivered although the SMTP
		// client got a 4xx and will resend. Every other directory is an
		// in-place overwrite of the envelope's only copy (processing/ between
		// stages, quarantine/ on release or rescan): removing it would lose
		// accepted mail, so it stays and only the error is returned.
		if dir == "incoming" {
			if rmErr := os.Remove(finalPath); rmErr == nil {
				s.addIncoming(-1)
			}
		}
		return fmt.Errorf("spool: sync %s after writing %s: %w", dir, env.Id, err)
	}
	return nil
}

// writeFileSynced writes data to a new file at path and flushes it to stable
// storage before closing, so a power loss cannot leave the file empty.
func writeFileSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- a temp name beneath the spool directory
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := fsx.SyncFile(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync: %w", err)
	}
	return f.Close()
}

// Remove deletes the envelope file for id from dir.
func (s *SpoolStore) Remove(dir string, id string) error {
	path := filepath.Join(s.baseDir, dir, id+envSuffix)
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("spool: remove %s/%s: %w", dir, id, err)
	}
	if dir == "incoming" {
		s.addIncoming(-1)
	}
	return nil
}

// RecoverCrashed moves all .env files from processing/ back to incoming/ on startup.
// It returns the number of files recovered.
func (s *SpoolStore) RecoverCrashed() (int, error) {
	entries, err := os.ReadDir(filepath.Join(s.baseDir, "processing"))
	if err != nil {
		return 0, fmt.Errorf("spool: read processing for recovery: %w", err)
	}

	recovered := 0
	for _, e := range entries {
		if !isEnvelopeFile(e) {
			continue
		}
		src := filepath.Join(s.baseDir, "processing", e.Name())
		dst := filepath.Join(s.baseDir, "incoming", e.Name())
		if err := os.Rename(src, dst); err != nil {
			return recovered, fmt.Errorf("spool: recover %s: %w", e.Name(), err)
		}
		recovered++
		s.logger.Warn("spool: recovered crashed message", "file", e.Name())
	}

	return recovered, nil
}
