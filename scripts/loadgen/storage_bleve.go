package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/blevesearch/bleve/v2"
	"github.com/blevesearch/bleve/v2/mapping"

	"github.com/bongo-project/bongo/internal/store"
)

// The Bleve comparison builds throwaway indexes in the tool, from the very
// documents the FSM handed to the indexer during the load, under variants of
// the server's mapping. The server's mapping is not changed and not called:
// it is read back from an index the load wrote (idx.Mapping()), because the
// constructor in internal/store is unexported.

// bleveVariant says which of the mapping's flags to switch off.
type bleveVariant struct {
	Name            string `json:"name"`
	BodyStoreOff    bool   `json:"body_store_off"`
	SubjectStoreOff bool   `json:"subject_store_off"`
	TermVectorsOff  bool   `json:"term_vectors_off"`
}

// bleveVariants are the story's three comparisons plus the likely end state.
var bleveVariants = []bleveVariant{
	{Name: "current"},
	{Name: "body_store_off", BodyStoreOff: true},
	{Name: "term_vectors_off", TermVectorsOff: true},
	{Name: "body_subject_store_off_and_term_vectors_off", BodyStoreOff: true, SubjectStoreOff: true, TermVectorsOff: true},
}

// docCapture writes the documents of the first maxUsers users to a sidecar as
// JSON lines (synthetic bodies only; the file lives in the work directory and
// is removed with it).
type docCapture struct {
	mu       sync.Mutex
	maxUsers int
	// users maps a captured account's id to its index in the plan, so the
	// documents are always those of the first accounts of the plan, whatever
	// order the load workers reach them in.
	users map[string]int
	w     *bufio.Writer
	f     *os.File
	enc   *json.Encoder
	docs  int64
	err   error
}

func newDocCapture(path string, maxUsers int) (*docCapture, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a path in the tool's own work directory
	if err != nil {
		return nil, fmt.Errorf("create document sidecar: %w", err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	return &docCapture{maxUsers: maxUsers, users: map[string]int{}, w: w, f: f, enc: json.NewEncoder(w)}, nil
}

// user is the loader's onUser callback: it admits the first maxUsers accounts
// of the plan.
func (c *docCapture) user(index int, id string) {
	if index >= c.maxUsers {
		return
	}
	c.mu.Lock()
	c.users[id] = index
	c.mu.Unlock()
}

// capturedLine is one sidecar line: the plan index of the account and the
// document.
type capturedLine struct {
	Index int `json:"plan_index"`
	indexedMail
}

// hook is the loader's onIndexMail callback.
func (c *docCapture) hook(d indexedMail) {
	c.mu.Lock()
	defer c.mu.Unlock()
	idx, ok := c.users[d.UserID]
	if !ok || c.err != nil {
		return
	}
	if err := c.enc.Encode(capturedLine{Index: idx, indexedMail: d}); err != nil {
		c.err = err
		return
	}
	c.docs++
}

func (c *docCapture) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := errors.Join(c.err, c.w.Flush(), c.f.Close()); err != nil {
		return fmt.Errorf("document sidecar: %w", err)
	}
	return nil
}

// mailDoc is one captured document ready to index.
type mailDoc struct {
	guid string
	doc  store.MailDocument
}

// capturedDocs groups the sidecar's documents by user, users in plan order.
type capturedDocs struct {
	users  []string
	byUser map[string][]mailDoc
	count  int64
	// bodyBytes is the size of the text fields indexed.
	textBytes int64
}

func readCapturedDocs(path string) (*capturedDocs, error) {
	f, err := os.Open(path) // #nosec G304 -- a path in the tool's own work directory
	if err != nil {
		return nil, fmt.Errorf("open document sidecar: %w", err)
	}
	defer f.Close()
	out := &capturedDocs{byUser: map[string][]mailDoc{}}
	dec := json.NewDecoder(bufio.NewReaderSize(f, 1<<20))
	planIndex := map[string]int{}
	for {
		var line capturedLine
		if err := dec.Decode(&line); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("read document sidecar: %w", err)
		}
		d := line.indexedMail
		if _, ok := out.byUser[d.UserID]; !ok {
			out.users = append(out.users, d.UserID)
			planIndex[d.UserID] = line.Index
		}
		doc := store.MailDocument{
			Subject: d.Subject, From: d.From, To: d.To, Body: d.Body, Date: d.ReceivedAt,
			HasAttachment: d.HasAttachment, Tags: d.Tags,
		}
		if len(d.SpamScore) > 0 {
			doc.SpamScore = d.SpamScore[0]
		}
		out.byUser[d.UserID] = append(out.byUser[d.UserID], mailDoc{d.GUID, doc})
		out.count++
		out.textBytes += int64(len(d.Body) + len(d.Subject) + len(d.From))
	}
	sort.Slice(out.users, func(i, j int) bool { return planIndex[out.users[i]] < planIndex[out.users[j]] })
	return out, nil
}

// readMapping opens a loaded user index and returns the mapping it holds, as
// JSON. It is the server's mapping, however the server builds it.
func readMapping(indexDir string) ([]byte, error) {
	idx, err := bleve.Open(indexDir)
	if err != nil {
		return nil, fmt.Errorf("open index for its mapping: %w", err)
	}
	b, merr := json.Marshal(idx.Mapping())
	if err := errors.Join(merr, idx.Close()); err != nil {
		return nil, fmt.Errorf("read mapping: %w", err)
	}
	return b, nil
}

// variantMapping parses the base mapping and switches off what v asks for. A
// term-vector switch applies to every text field (keyword fields included,
// which bleve also maps as text); a store switch applies to the named field.
func variantMapping(base []byte, v bleveVariant) (*mapping.IndexMappingImpl, error) {
	m := mapping.NewIndexMapping()
	if err := json.Unmarshal(base, m); err != nil {
		return nil, fmt.Errorf("parse mapping: %w", err)
	}
	if m.DefaultMapping == nil {
		return nil, errors.New("the mapping has no default document mapping")
	}
	for name, sub := range m.DefaultMapping.Properties {
		for _, f := range sub.Fields {
			if v.TermVectorsOff && f.Type == "text" {
				f.IncludeTermVectors = false
			}
			if (name == "body" && v.BodyStoreOff) || (name == "subject" && v.SubjectStoreOff) {
				f.Store = false
			}
		}
	}
	return m, nil
}

// bleveResult is one variant's index, built from the captured documents.
type bleveResult struct {
	Variant       string   `json:"variant"`
	Mode          string   `json:"mode"` // batched or per_message
	Docs          int64    `json:"documents"`
	TextBytes     int64    `json:"indexed_text_bytes"`
	Seconds       float64  `json:"seconds"`
	DocsPerSecond *float64 `json:"documents_per_second"`
	MiBPerSecond  *float64 `json:"indexed_text_mib_per_second"`
	// Index is the directory as the close left it, with whatever merges were
	// still owed. Settled is the same after each index was reopened and left
	// to finish its background merges and file clean-up, which is where it
	// ends up in steady state and what the variants are compared on.
	Index          measure  `json:"index"`
	Settled        measure  `json:"index_settled"`
	AllocatedRatio *float64 `json:"settled_allocated_vs_current"`
}

const (
	modeBatched    = "batched"
	modePerMessage = "per_message"
)

// buildVariant indexes docs (grouped by user) under mapping m into a fresh
// directory below dir and returns the timing and the size on disk after close.
// Batched mode uses the loader's batch limits; per_message indexes one
// document at a time, as the server does.
func buildVariant(dir string, m mapping.IndexMapping, v bleveVariant, mode string, users []string, byUser map[string][]mailDoc) (*bleveResult, error) {
	res := &bleveResult{Variant: v.Name, Mode: mode}
	root := filepath.Join(dir, mode+"-"+v.Name)
	start := time.Now()
	for i, u := range users {
		// Created with the server's per-user page size and scorch settings
		// (store.CreateUserIndex), so the comparison is of what the server builds.
		idx, err := store.CreateUserIndex(filepath.Join(root, fmt.Sprint(i)), m)
		if err != nil {
			return nil, fmt.Errorf("create index: %w", err)
		}
		var ierr error
		switch mode {
		case modePerMessage:
			ierr = indexPerMessage(idx, byUser[u], res)
		default:
			ierr = indexBatched(idx, byUser[u], res)
		}
		if err := errors.Join(ierr, idx.Close()); err != nil {
			return nil, fmt.Errorf("index %s: %w", v.Name, err)
		}
	}
	res.Seconds = time.Since(start).Seconds()
	res.DocsPerSecond = perSecond(res.Docs, res.Seconds)
	res.MiBPerSecond = mbPerSecond(res.TextBytes, res.Seconds)
	w, err := walkDataDir(root)
	if err != nil {
		return nil, err
	}
	res.Index = w.Total
	for i := range users {
		idx, err := bleve.Open(filepath.Join(root, fmt.Sprint(i)))
		if err != nil {
			return nil, fmt.Errorf("reopen index: %w", err)
		}
		serr := settleIndex(idx)
		if err := errors.Join(serr, idx.Close()); err != nil {
			return nil, fmt.Errorf("settle index: %w", err)
		}
	}
	if w, err = walkDataDir(root); err != nil {
		return nil, err
	}
	res.Settled = w.Total
	return res, nil
}

// settleWait bounds how long one index may take to finish its merges.
const settleWait = 2 * time.Minute

// settleIndex waits until scorch has nothing left to merge or persist: the
// merge and persist counters and the file count stop changing for a second.
// Without it a size reflects whichever merges happened to be in flight when
// the index closed, and variants cannot be compared.
func settleIndex(idx bleve.Index) error {
	const tick, stable = 250 * time.Millisecond, 4
	deadline := time.Now().Add(settleWait)
	var last string
	same := 0
	for time.Now().Before(deadline) {
		in, _ := idx.StatsMap()["index"].(map[string]interface{})
		key := fmt.Sprint(in["CurRootEpoch"], in["LastPersistedEpoch"], in["num_files_on_disk"], in["TotFileMergePlanTasks"],
			in["TotFileMergePlanTasksDone"], in["TotFileMergeZapBeg"], in["TotFileMergeZapEnd"], in["CurFilesIneligibleForRemoval"])
		if key == last && fmt.Sprint(in["CurFilesIneligibleForRemoval"]) == "0" {
			same++
		} else {
			same = 0
		}
		if same >= stable {
			return nil
		}
		last = key
		time.Sleep(tick)
	}
	return errors.New("the index did not settle in time")
}

func perSecond(n int64, seconds float64) *float64 {
	if seconds <= 0 {
		return nil
	}
	v := float64(n) / seconds
	return &v
}

func docText(d mailDoc) int64 { return int64(len(d.doc.Body) + len(d.doc.Subject) + len(d.doc.From)) }

func indexPerMessage(idx bleve.Index, docs []mailDoc, res *bleveResult) error {
	for _, d := range docs {
		if err := idx.Index(d.guid, d.doc); err != nil {
			return fmt.Errorf("index document: %w", err)
		}
		res.Docs++
		res.TextBytes += docText(d)
	}
	return nil
}

func indexBatched(idx bleve.Index, docs []mailDoc, res *bleveResult) error {
	batch := idx.NewBatch()
	var n, size int
	flush := func() error {
		if n == 0 {
			return nil
		}
		if err := idx.Batch(batch); err != nil {
			return fmt.Errorf("write batch: %w", err)
		}
		// A new batch, not Reset: scorch may still be reading the old one.
		batch = idx.NewBatch()
		n, size = 0, 0
		return nil
	}
	for _, d := range docs {
		if err := batch.Index(d.guid, d.doc); err != nil {
			return fmt.Errorf("add document: %w", err)
		}
		n++
		size += int(docText(d))
		res.Docs++
		res.TextBytes += docText(d)
		if n >= store.DefaultBatchDocs || size >= store.DefaultBatchBytes {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

// bleveReport is the whole comparison.
type bleveReport struct {
	Users     int            `json:"users"`
	Documents int64          `json:"documents"`
	TextBytes int64          `json:"indexed_text_bytes"`
	Batched   []*bleveResult `json:"batched"`
	// PerMessage indexes the first PerMessageDocs documents of the first user
	// one at a time, as the server does.
	PerMessageDocs int            `json:"per_message_documents"`
	PerMessage     []*bleveResult `json:"per_message"`
	// LoadedAllocated is what the loaded indexes of the same users take;
	// CurrentBatchedAllocated is the tool's rebuild under the unchanged
	// mapping. They should agree to within a few percent.
	LoadedAllocated         int64    `json:"loaded_indexes_allocated_bytes"`
	CurrentBatchedAllocated int64    `json:"current_batched_allocated_bytes"`
	CrossCheckDiffPercent   *float64 `json:"cross_check_difference_percent"`
	CrossCheckOK            bool     `json:"cross_check_within_5_percent"`
	// EmptyIndex and OneSmallDocIndex are the fixed cost of one per-user
	// index under the current mapping: created and closed with nothing in it,
	// and with a single one-line message. What an account with few messages
	// pays before its mail is counted.
	EmptyIndex       *bleveResult `json:"fixed_cost_empty_index"`
	OneSmallDocIndex *bleveResult `json:"fixed_cost_one_small_document_index"`
}

// crossCheckTolerance is how far the rebuilt index may differ from the loaded
// one before the report says so.
const crossCheckTolerance = 5.0

// runBleveComparison reads the captured documents, takes the mapping from the
// first loaded index and builds every variant, batched and per message.
func runBleveComparison(workDir, docsPath, shapeDataDir string, perMessageDocs int) (*bleveReport, error) {
	docs, err := readCapturedDocs(docsPath)
	if err != nil {
		return nil, err
	}
	if docs.count == 0 {
		return nil, errors.New("no documents were captured: the large shape indexed no mail")
	}
	baseMapping, err := readMapping(searchIndexDir(shapeDataDir, docs.users[0]))
	if err != nil {
		return nil, err
	}
	rep := &bleveReport{Users: len(docs.users), Documents: docs.count, TextBytes: docs.textBytes}
	scratch := filepath.Join(workDir, "bleve-variants")
	for _, v := range bleveVariants {
		m, err := variantMapping(baseMapping, v)
		if err != nil {
			return nil, err
		}
		r, err := buildVariant(scratch, m, v, modeBatched, docs.users, docs.byUser)
		if err != nil {
			return nil, err
		}
		rep.Batched = append(rep.Batched, r)
	}
	first := docs.users[0]
	slice := docs.byUser[first]
	if perMessageDocs > 0 && len(slice) > perMessageDocs {
		slice = slice[:perMessageDocs]
	}
	rep.PerMessageDocs = len(slice)
	for _, v := range bleveVariants {
		m, err := variantMapping(baseMapping, v)
		if err != nil {
			return nil, err
		}
		r, err := buildVariant(scratch, m, v, modePerMessage, []string{first}, map[string][]mailDoc{first: slice})
		if err != nil {
			return nil, err
		}
		rep.PerMessage = append(rep.PerMessage, r)
	}
	fillRatios(rep.Batched)
	fillRatios(rep.PerMessage)
	if err := measureFixedCost(scratch, baseMapping, rep); err != nil {
		return nil, err
	}
	for _, u := range docs.users {
		m, err := dirMeasure(searchIndexDir(shapeDataDir, u))
		if err != nil {
			return nil, err
		}
		rep.LoadedAllocated += m.Allocated
	}
	rep.CurrentBatchedAllocated = rep.Batched[0].Index.Allocated
	rep.CrossCheckDiffPercent = savingPercent(rep.LoadedAllocated, rep.CurrentBatchedAllocated)
	if rep.CrossCheckDiffPercent != nil {
		d := *rep.CrossCheckDiffPercent
		rep.CrossCheckOK = d <= crossCheckTolerance && d >= -crossCheckTolerance
	}
	return rep, nil
}

// measureFixedCost builds one index with no document and one with a single tiny
// message, under the unchanged mapping, so the size of an index itself can be
// told from what the mail in it costs.
func measureFixedCost(dir string, baseMapping []byte, rep *bleveReport) error {
	cur := bleveVariants[0]
	m, err := variantMapping(baseMapping, cur)
	if err != nil {
		return err
	}
	empty := cur
	empty.Name = "empty_index"
	if rep.EmptyIndex, err = buildVariant(dir, m, empty, modeBatched, []string{"u"}, map[string][]mailDoc{"u": nil}); err != nil {
		return err
	}
	one := cur
	one.Name = "one_small_document_index"
	tiny := []mailDoc{{"g1", store.MailDocument{Subject: "hello", From: "a@bongo.test", To: []string{"b@bongo.test"}, Body: "hello", Date: 1}}}
	rep.OneSmallDocIndex, err = buildVariant(dir, m, one, modeBatched, []string{"u"}, map[string][]mailDoc{"u": tiny})
	return err
}

// fillRatios sets each result's allocated size relative to the first
// ("current") result.
func fillRatios(rs []*bleveResult) {
	if len(rs) == 0 {
		return
	}
	for _, r := range rs {
		r.AllocatedRatio = ratio(r.Settled.Allocated, rs[0].Settled.Allocated)
	}
}
