package store

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cockroachdb/pebble"

	"github.com/bongo-project/bongo/internal/observability"
)

// ErrNotFound is returned when a key does not exist.
var ErrNotFound = errors.New("key not found")

// Iterator allows iterating over key-value pairs from a prefix scan.
type Iterator interface {
	// Next advances to the next key-value pair. Returns false when exhausted.
	Next() bool
	// Key returns the current key. Only valid after Next returns true.
	Key() []byte
	// Value returns the current value. Only valid after Next returns true.
	Value() ([]byte, error)
	// Close releases the iterator resources.
	Close() error
}

// PebbleStore wraps a Pebble database for key-value storage.
type PebbleStore struct {
	db *pebble.DB

	// mu orders Metrics reads against Close: db.Metrics does not check for a
	// closed database. Only the metrics path and Close take it, so writers
	// never contend on it.
	mu     sync.RWMutex
	closed bool

	unhookMetrics func()

	// readFault, when set by a test, makes Get fail for the keys it returns
	// an error for. Always nil in production.
	readFault func(key []byte) error
}

// Option configures a PebbleStore.
type Option func(*pebble.Options)

// WithCacheSize sets the Pebble block cache size in bytes.
func WithCacheSize(size int64) Option {
	return func(opts *pebble.Options) {
		opts.Cache = pebble.NewCache(size)
	}
}

// WithLogger routes Pebble's log output through the given slog logger. A nil
// logger is a programming error; it is ignored and Pebble keeps its default.
func WithLogger(l *slog.Logger) Option {
	return func(opts *pebble.Options) {
		if l == nil {
			return
		}
		opts.Logger = newPebbleLogger(l)
	}
}

// stallTimer feeds the write stall counters. Pebble calls both hooks with its
// DB mutex held, so they may only touch atomics: no locks, no logging, and no
// db.Metrics call.
type stallTimer struct {
	beganNanos atomic.Int64
}

func (t *stallTimer) begin(pebble.WriteStallBeginInfo) {
	observability.PebbleWriteStalls.Inc()
	t.beganNanos.Store(time.Now().UnixNano())
}

func (t *stallTimer) end() {
	// Zero means no begin was seen, so there is nothing to add.
	if began := t.beganNanos.Swap(0); began != 0 {
		observability.PebbleWriteStallSeconds.Add(time.Duration(time.Now().UnixNano() - began).Seconds())
	}
}

// WithMetrics exports this database's Pebble metrics and write stalls through
// the process-wide collectors. Opt in on the main database only: the process
// has one set of series, and a short-lived store (such as the one a snapshot
// restore opens) would otherwise count into them and take over the source.
func WithMetrics() Option {
	return func(opts *pebble.Options) {
		t := &stallTimer{}
		opts.EventListener = &pebble.EventListener{
			WriteStallBegin: t.begin,
			WriteStallEnd:   t.end,
		}
	}
}

// NewPebbleStore opens a Pebble database at the given directory.
func NewPebbleStore(dataDir string, opts ...Option) (*PebbleStore, error) {
	pebbleOpts := &pebble.Options{}
	for _, o := range opts {
		o(pebbleOpts)
	}

	// pebble.NewCache hands the creator one reference. Open takes its own
	// (and Close drops it), so release ours once Open returns, on success or
	// failure. Dropping it earlier would free the cache before Open's Ref.
	if pebbleOpts.Cache != nil {
		defer pebbleOpts.Cache.Unref()
	}

	// Option is a plain function over pebble.Options, so WithMetrics can only
	// leave its listener behind as the marker that metrics were asked for.
	exportMetrics := pebbleOpts.EventListener != nil && pebbleOpts.EventListener.WriteStallBegin != nil

	db, err := pebble.Open(dataDir, pebbleOpts)
	if err != nil {
		return nil, fmt.Errorf("opening pebble store: %w", err)
	}

	s := &PebbleStore{db: db}
	if exportMetrics {
		s.unhookMetrics = observability.SetPebbleMetricsSource(s.metrics)
	}
	return s, nil
}

// metrics returns the database metrics, or nil once the store is closed.
func (s *PebbleStore) metrics() *pebble.Metrics {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil
	}
	return s.db.Metrics()
}

// Get retrieves the value for a key. Returns ErrNotFound if the key does not exist.
func (s *PebbleStore) Get(key []byte) ([]byte, error) {
	if s.readFault != nil {
		if err := s.readFault(key); err != nil {
			return nil, fmt.Errorf("pebble get: %w", err)
		}
	}
	val, closer, err := s.db.Get(key)
	if err != nil {
		if errors.Is(err, pebble.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("pebble get: %w", err)
	}
	defer closer.Close()

	// Copy the value since it's only valid until closer is closed.
	result := make([]byte, len(val))
	copy(result, val)
	return result, nil
}

// Set stores a key-value pair.
func (s *PebbleStore) Set(key, value []byte) error {
	if err := s.db.Set(key, value, pebble.Sync); err != nil {
		return fmt.Errorf("pebble set: %w", err)
	}
	return nil
}

// Delete removes a key.
func (s *PebbleStore) Delete(key []byte) error {
	if err := s.db.Delete(key, pebble.Sync); err != nil {
		return fmt.Errorf("pebble delete: %w", err)
	}
	return nil
}

// PrefixScan returns an iterator over all keys with the given prefix.
func (s *PebbleStore) PrefixScan(prefix []byte) (Iterator, error) {
	iter, err := s.db.NewIter(&pebble.IterOptions{
		LowerBound: prefix,
		UpperBound: prefixUpperBound(prefix),
	})
	if err != nil {
		return nil, fmt.Errorf("pebble prefix scan: %w", err)
	}

	return &pebbleIterator{iter: iter, started: false}, nil
}

// RangeScan returns an iterator over the keys in [lower, upper).
func (s *PebbleStore) RangeScan(lower, upper []byte) (Iterator, error) {
	iter, err := s.db.NewIter(&pebble.IterOptions{
		LowerBound: lower,
		UpperBound: upper,
	})
	if err != nil {
		return nil, fmt.Errorf("pebble range scan: %w", err)
	}
	return &pebbleIterator{iter: iter}, nil
}

// PebbleSnapshot is a point-in-time, read-only view of the store. Every read
// through it sees the same state, whatever is written afterwards. It is O(1)
// to take, but while it is open Pebble keeps the files it can still see, so
// callers close it as soon as they are done.
type PebbleSnapshot struct {
	snap *pebble.Snapshot
}

// NewSnapshot takes a consistent snapshot of the store.
func (s *PebbleStore) NewSnapshot() *PebbleSnapshot {
	return &PebbleSnapshot{snap: s.db.NewSnapshot()}
}

// Get retrieves the value for a key as of the snapshot. Returns ErrNotFound
// if the key did not exist then.
func (p *PebbleSnapshot) Get(key []byte) ([]byte, error) {
	val, closer, err := p.snap.Get(key)
	if err != nil {
		if errors.Is(err, pebble.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("pebble snapshot get: %w", err)
	}
	defer closer.Close()
	return append([]byte(nil), val...), nil
}

// PrefixScan returns an iterator over the keys with the given prefix as of
// the snapshot.
func (p *PebbleSnapshot) PrefixScan(prefix []byte) (Iterator, error) {
	iter, err := p.snap.NewIter(&pebble.IterOptions{
		LowerBound: prefix,
		UpperBound: prefixUpperBound(prefix),
	})
	if err != nil {
		return nil, fmt.Errorf("pebble snapshot scan: %w", err)
	}
	return &pebbleIterator{iter: iter}, nil
}

// Close releases the snapshot. A repeated Close is a no-op.
func (p *PebbleSnapshot) Close() error {
	if p.snap == nil {
		return nil
	}
	err := p.snap.Close()
	p.snap = nil
	return err
}

// LastKeyWithPrefix returns the greatest key under prefix, or ok=false when
// the prefix is empty.
//
// This exists so callers that only want the highest key do not have to iterate
// every key under the prefix to find it. Pebble can seek straight to the end of
// the range, so this is O(log n) where the equivalent forward scan is O(n) —
// the difference between a constant-time lookup and reading the whole raft log
// on every call (see RaftStore.LastIndex).
func (s *PebbleStore) LastKeyWithPrefix(prefix []byte) ([]byte, bool, error) {
	iter, err := s.db.NewIter(&pebble.IterOptions{
		LowerBound: prefix,
		UpperBound: prefixUpperBound(prefix),
	})
	if err != nil {
		return nil, false, fmt.Errorf("pebble last key scan: %w", err)
	}
	defer func() { _ = iter.Close() }()

	if !iter.Last() {
		return nil, false, nil
	}
	// The key is only valid until the iterator moves or closes.
	return append([]byte(nil), iter.Key()...), true, nil
}

// DeleteRange deletes all keys in the range [start, end] (inclusive).
func (s *PebbleStore) DeleteRange(start, end []byte) error {
	// Pebble's DeleteRange is [start, end) exclusive on end,
	// so we need the successor of end to make it inclusive.
	upper := keySuccessor(end)
	if upper != nil {
		if err := s.db.DeleteRange(start, upper, pebble.Sync); err != nil {
			return fmt.Errorf("pebble delete range: %w", err)
		}
		return nil
	}

	// All-0xFF end key: no successor exists. Scan from start with no upper bound.
	iter, err := s.db.NewIter(&pebble.IterOptions{
		LowerBound: start,
	})
	if err != nil {
		return fmt.Errorf("pebble delete range scan: %w", err)
	}
	defer iter.Close()

	var keys [][]byte
	for iter.First(); iter.Valid(); iter.Next() {
		k := make([]byte, len(iter.Key()))
		copy(k, iter.Key())
		keys = append(keys, k)
	}
	for _, k := range keys {
		if err := s.db.Delete(k, pebble.Sync); err != nil {
			return fmt.Errorf("pebble delete range key: %w", err)
		}
	}
	return nil
}

// DB returns the underlying pebble.DB for advanced operations like checkpoints.
func (s *PebbleStore) DB() *pebble.DB {
	return s.db
}

// EstimateDiskUsage returns an estimate of the disk usage of the Pebble database.
func (s *PebbleStore) EstimateDiskUsage() int64 {
	est, err := s.db.EstimateDiskUsage([]byte{0x00}, []byte{0xFF})
	if err != nil {
		return 0
	}
	if est > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(est)
}

// DiskSpaceUsage returns the bytes the database occupies on disk: sstables,
// WAL, manifests and obsolete files not yet deleted. It reads in-memory
// counters and walks nothing. It returns 0 once the store is closed.
func (s *PebbleStore) DiskSpaceUsage() int64 {
	m := s.metrics()
	if m == nil {
		return 0
	}
	u := m.DiskSpaceUsage()
	if u > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(u) // #nosec G115 -- checked above
}

// EstimateRangeDiskUsage estimates the sstable bytes holding keys in
// [start, end). Memtables and the WAL are not included, so it is an estimate,
// and it reads index blocks rather than walking data.
func (s *PebbleStore) EstimateRangeDiskUsage(start, end []byte) int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0
	}
	est, err := s.db.EstimateDiskUsage(start, end)
	if err != nil {
		return 0
	}
	if est > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(est) // #nosec G115 -- checked above
}

// Close closes the Pebble database.
func (s *PebbleStore) Close() error {
	if s.unhookMetrics != nil {
		s.unhookMetrics()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("closing pebble store: %w", err)
	}
	return nil
}

// keySuccessor returns the lexicographically next key after key by incrementing
// the last non-0xFF byte and truncating trailing 0xFF bytes.
// Returns nil if all bytes are 0xFF (no successor exists).
func keySuccessor(key []byte) []byte {
	if len(key) == 0 {
		return nil
	}
	succ := make([]byte, len(key))
	copy(succ, key)
	for i := len(succ) - 1; i >= 0; i-- {
		if succ[i] < 0xFF {
			succ[i]++
			return succ[:i+1]
		}
	}
	return nil
}

// prefixUpperBound returns the upper bound for a prefix scan by incrementing
// the last byte of the prefix. Returns nil if all bytes are 0xFF (full range).
func prefixUpperBound(prefix []byte) []byte {
	if len(prefix) == 0 {
		return nil
	}
	upper := make([]byte, len(prefix))
	copy(upper, prefix)
	for i := len(upper) - 1; i >= 0; i-- {
		if upper[i] < 0xFF {
			upper[i]++
			return upper[:i+1]
		}
	}
	return nil
}

type pebbleIterator struct {
	iter    *pebble.Iterator
	started bool
}

func (it *pebbleIterator) Next() bool {
	if !it.started {
		it.started = true
		return it.iter.First()
	}
	return it.iter.Next()
}

func (it *pebbleIterator) Key() []byte {
	k := it.iter.Key()
	out := make([]byte, len(k))
	copy(out, k)
	return out
}

func (it *pebbleIterator) Value() ([]byte, error) {
	v, err := it.iter.ValueAndErr()
	if err != nil {
		return nil, fmt.Errorf("pebble iterator value: %w", err)
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

// Close releases the iterator. A repeated Close is a no-op: Pebble pools
// iterators, so closing one twice would act on whichever iterator reused it.
func (it *pebbleIterator) Close() error {
	if it.iter == nil {
		return nil
	}
	err := it.iter.Close()
	it.iter = nil
	return err
}
