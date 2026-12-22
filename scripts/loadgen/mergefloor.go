package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blevesearch/bleve/v2"
	"github.com/blevesearch/bleve/v2/search/query"

	"github.com/bongo-project/bongo/internal/store"
)

// The merge-floor subcommand compares values of the merge planner's
// FloorSegmentSize on one per-user index built by the server's own code
// (store.CreateUserIndexWithMergeFloor). For each floor it grows an index by
// batches and, at each size, reports the bytes the merges have written, the
// disk settled and as closed, the files and segments, and search latency.
// Nothing is sent over a network.

func init() {
	commands["merge-floor"] = runMergeFloor
	subcommandFlags["merge-floor"] = addMergeFloorFlags
}

type mergeFloorOptions struct {
	Floors, Sizes      string
	Batch, Repeats     int
	BodyBytes, Queries int
	Unpaced, Churn     bool
	WorkDir            string
}

func addMergeFloorFlags(fs *flag.FlagSet, cfg *Config) {
	o := &cfg.MergeFloor
	fs.StringVar(&o.Floors, "floors", "100,250,500,2000", "merge floors to compare, in documents (2000 is scorch's default)")
	fs.StringVar(&o.Sizes, "sizes", "50,500,2000,5000", "index sizes, in messages, to report at, ascending")
	fs.IntVar(&o.Batch, "batch", 5, "documents per batch")
	fs.IntVar(&o.Repeats, "repeats", 1, "times each floor is run; every run is reported")
	fs.IntVar(&o.BodyBytes, "body-bytes", 1200, "bytes of body text per message")
	fs.IntVar(&o.Queries, "queries", 200, "searches timed per query kind at each size")
	fs.BoolVar(&o.Unpaced, "unpaced", false, "do not wait for the merger between batches (the merge bytes then include in-memory merges)")
	fs.BoolVar(&o.Churn, "churn", false, "after the last size, re-index a fifth and delete a tenth of the messages, then report once more")
	fs.StringVar(&o.WorkDir, "work-dir", "", "directory for the scratch indexes (default: the system temporary directory)")
}

func parseInts(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 1 {
			return nil, fmt.Errorf("%q is not a list of positive numbers", s)
		}
		out = append(out, n)
	}
	return out, nil
}

// mergeFloorRow is the state of one index at one size.
type mergeFloorRow struct {
	Floor, Size     int
	Phase           string // grow or churn
	MergeBytes      uint64
	Segments, Files uint64
	Settled, Closed measure
	Term, Prefix    time.Duration // median
	// Descriptors is what the settled, searched index holds open: the
	// entries of /dev/fd above the count before the run.
	Descriptors int
}

const mergeFloorHeader = "floor\tsize\tphase\tmerge_written_bytes\tsegments\tfiles\tsettled_bytes\tas_closed_bytes\tsettled_files\tterm_p50_us\tprefix_p50_us\tdescriptors"

func (r mergeFloorRow) String() string {
	return fmt.Sprintf("%d\t%d\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d", r.Floor, r.Size, r.Phase, r.MergeBytes, r.Segments, r.Files,
		r.Settled.Allocated, r.Closed.Allocated, r.Settled.Files, r.Term.Microseconds(), r.Prefix.Microseconds(), r.Descriptors)
}

func runMergeFloor(cfg Config, stdout, stderr io.Writer) int {
	o := cfg.MergeFloor
	floors, ferr := parseInts(o.Floors)
	sizes, serr := parseInts(o.Sizes)
	if err := errors.Join(ferr, serr); err != nil || o.Batch < 1 || o.Repeats < 1 || o.BodyBytes < 1 || o.Queries < 1 || !slices.IsSorted(sizes) {
		fmt.Fprintf(stderr, "loadgen: merge-floor: bad flags (sizes ascending, all counts positive): %v\n", err)
		return exitRefuse
	}
	fmt.Fprintln(stdout, mergeFloorHeader)
	for run := range o.Repeats {
		for _, floor := range floors {
			fmt.Fprintf(stderr, "merge-floor: run %d, floor %d\n", run+1, floor)
			if err := mergeFloorRun(o, floor, sizes, func(r mergeFloorRow) { fmt.Fprintln(stdout, r) }); err != nil {
				fmt.Fprintf(stderr, "loadgen: merge-floor: %v\n", err)
				return exitFail
			}
		}
	}
	return exitOK
}

// floorDoc makes the i-th message of a run: the same for every floor.
func floorDoc(i, bodyBytes int) store.MailDocument {
	seed := uint64(max(i, 0))
	return store.MailDocument{
		Subject: wordsBody(seed+1<<32, 40),
		From:    fmt.Sprintf("sender%d@bongo.test", i%97),
		To:      []string{"user@bongo.test"},
		Body:    wordsBody(seed+1, bodyBytes),
		Date:    int64(i),
	}
}

// waitMerged polls scorch until the merger and the persister have caught up
// with the root. It is reliable only on an index written to since it was
// opened: a reopened one reports idle before its merger has run.
func waitMerged(idx bleve.Index) error {
	deadline := time.Now().Add(settleWait)
	for {
		in, _ := idx.StatsMap()["index"].(map[string]interface{})
		if active, ok := in["index_bgthreads_active"].(bool); ok && !active {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("the merger did not go idle in time")
		}
		time.Sleep(time.Millisecond)
	}
}

func indexStat(idx bleve.Index, name string) uint64 {
	in, _ := idx.StatsMap()["index"].(map[string]interface{})
	v, _ := in[name].(uint64)
	return v
}

func mergeFloorRun(o mergeFloorOptions, floor int, sizes []int, emit func(mergeFloorRow)) (err error) {
	root, err := os.MkdirTemp(o.WorkDir, "bongo-mergefloor-")
	if err != nil {
		return fmt.Errorf("create scratch directory: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(root)) }()
	dir := filepath.Join(root, "index")
	before := openDescriptors()
	idx, err := store.CreateUserIndexWithMergeFloor(dir, floor)
	if err != nil {
		return fmt.Errorf("create index: %w", err)
	}
	defer func() {
		if idx != nil {
			err = errors.Join(err, idx.Close())
		}
	}()
	// merged holds the merge bytes of the index's earlier opens: scorch's
	// counters start at zero each time.
	var merged uint64

	batch := idx.NewBatch()
	n := 0
	write := func() error {
		if err := idx.Batch(batch); err != nil {
			return fmt.Errorf("write batch: %w", err)
		}
		// A new batch: scorch can still be reading the one just written.
		batch = idx.NewBatch()
		n = 0
		if o.Unpaced {
			return nil
		}
		return waitMerged(idx)
	}
	add := func(id, doc int) error {
		if err := batch.Index(strconv.Itoa(id), floorDoc(doc, o.BodyBytes)); err != nil {
			return fmt.Errorf("add document: %w", err)
		}
		if n++; n < o.Batch {
			return nil
		}
		return write()
	}
	report := func(size int, phase string) error {
		if n > 0 {
			if err := write(); err != nil {
				return err
			}
		}
		// As closed first: what an index the cache evicts leaves behind,
		// unpaced with whatever merges are still owed. Then reopen and let
		// the merges finish.
		row := mergeFloorRow{Floor: floor, Size: size, Phase: phase}
		merged += indexStat(idx, "TotFileMergeWrittenBytes")
		cerr := idx.Close()
		idx = nil
		if cerr != nil {
			return fmt.Errorf("close index: %w", cerr)
		}
		var err error
		if row.Closed, err = dirMeasure(dir); err != nil {
			return err
		}
		reopened, err := store.OpenOrCreateUserIndexWithMergeFloor(dir, floor)
		if err != nil {
			return fmt.Errorf("reopen index: %w", err)
		}
		idx, batch = reopened, reopened.NewBatch()
		if err := settleIndex(idx); err != nil {
			return err
		}
		row.MergeBytes = merged + indexStat(idx, "TotFileMergeWrittenBytes")
		row.Segments = indexStat(idx, "num_root_filesegments")
		row.Files = indexStat(idx, "num_files_on_disk")
		if row.Settled, err = dirMeasure(dir); err != nil {
			return err
		}
		if row.Term, row.Prefix, err = searchLatency(idx, o.Queries); err != nil {
			return err
		}
		row.Descriptors = openDescriptors() - before
		emit(row)
		return nil
	}

	have := 0
	for _, size := range sizes {
		for ; have < size; have++ {
			if err := add(have, have); err != nil {
				return err
			}
		}
		if err := report(size, "grow"); err != nil {
			return err
		}
	}
	if !o.Churn {
		return nil
	}
	// #nosec G404 -- deterministic test data, not a security boundary.
	rng := rand.New(rand.NewPCG(1, 2))
	order := rng.Perm(have)
	for i, id := range order[:have/5] {
		if err := add(id, have+i); err != nil {
			return err
		}
	}
	for _, id := range order[len(order)-have/10:] {
		batch.Delete(strconv.Itoa(id))
		if n++; n >= o.Batch {
			if err := write(); err != nil {
				return err
			}
		}
	}
	return report(have-have/10, "churn")
}

// openDescriptors counts this process's open files, 0 where /dev/fd cannot be
// read.
func openDescriptors() int {
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return 0
	}
	return len(entries)
}

// searchLatency is the median time of a two-word search and of a prefix
// search over queries drawn from the message vocabulary.
func searchLatency(idx bleve.Index, queries int) (term, prefix time.Duration, err error) {
	// #nosec G404 -- deterministic test data, not a security boundary.
	rng := rand.New(rand.NewPCG(3, 4))
	t := wordTable()
	run := func(mk func(word string) query.Query) (time.Duration, error) {
		took := make([]time.Duration, queries)
		for i := range took {
			q := mk(t.words[rng.IntN(500)])
			start := time.Now()
			if _, err := idx.Search(bleve.NewSearchRequestOptions(q, 50, 0, false)); err != nil {
				return 0, fmt.Errorf("search: %w", err)
			}
			took[i] = time.Since(start)
		}
		slices.Sort(took)
		return took[len(took)/2], nil
	}
	if term, err = run(func(w string) query.Query { return bleve.NewQueryStringQuery(w + " " + t.words[rng.IntN(5000)]) }); err != nil {
		return 0, 0, err
	}
	prefix, err = run(func(w string) query.Query { return bleve.NewPrefixQuery(w[:2]) })
	return term, prefix, err
}
