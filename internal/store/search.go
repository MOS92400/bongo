package store

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blevesearch/bleve/v2"
	"github.com/blevesearch/bleve/v2/index/scorch"
	"github.com/blevesearch/bleve/v2/mapping"
	"github.com/blevesearch/bleve/v2/search/query"
	zapx "github.com/blevesearch/zapx/v16"
	bolt "go.etcd.io/bbolt"

	"github.com/bongo-project/bongo/internal/observability"
)

// Zapx sizes the buffer for a new in-memory segment as the previous segment's
// bytes per document times (documents + NewSegmentBufferNumResultsBump), and
// the segment keeps that buffer until it is persisted. The default bump of
// 100 makes a one-message segment, which is what the live indexer writes,
// reserve about 101 times its size: with large bodies, hundreds of megabytes
// per message. A rebuild on a 4 GB server was killed for it. Without the bump
// the estimate fits, and the buffer still grows when a segment needs more.
func init() {
	zapx.NewSegmentBufferNumResultsBump = 0
}

// MailDocument is the document structure indexed in Bleve for mail search.
type MailDocument struct {
	Subject       string   `json:"subject"`
	From          string   `json:"from"`
	To            []string `json:"to"`
	Body          string   `json:"body"`
	Date          int64    `json:"date"`
	HasAttachment bool     `json:"has_attachment"`
	SpamScore     float64  `json:"spam_score"`
	Tags          []string `json:"tags"`
}

// SearchResult represents a single search hit.
type SearchResult struct {
	GUID  string
	Score float64
}

// GALEntry represents a Global Address List entry.
type GALEntry struct {
	UserID      string
	Email       string
	DisplayName string
}

// galDocument is the Bleve document for the GAL index.
type galDocument struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
}

// SearchManager manages per-user Bleve indexes with an LRU cache,
// plus a global GAL index.
type SearchManager struct {
	dataDir  string
	usersDir string

	// queue holds mail documents from QueueMail until they are written
	// (search_pending.go).
	queue mailQueue

	mu      sync.Mutex
	cond    *sync.Cond // tied to mu; signalled when a pin is released or an entry leaves
	cache   map[string]*list.Element
	lruList *list.List
	maxOpen int

	// openNow and openPeak count indexes actually opened and not yet closed,
	// per manager.
	openNow  int
	openPeak int
	// openedTotal counts every open since the manager was built.
	openedTotal int

	// legacyGone is set once a full MigrateUserFiles pass left no index at
	// the legacy path, so a cache miss no longer stats it.
	legacyGone atomic.Bool

	gal bleve.Index
}

type searchEntry struct {
	userID   string
	index    bleve.Index
	lastUsed time.Time
	// refs, cold and removed work as in lruEntry: a pinned index is never
	// evicted, and a cold one (opened by Borrow) closes on its last release.
	refs    int
	cold    bool
	removed bool
}

// DefaultMaxOpenSearchIndexes is the number of per-user search indexes held
// open when storage.max_open_search_indexes is not set.
const DefaultMaxOpenSearchIndexes = 128

// SearchManagerOption configures a SearchManager.
type SearchManagerOption func(*SearchManager)

// WithMaxOpenIndexes sets the maximum number of open per-user search indexes.
// A value below 1 is ignored: a zero limit would evict on every open.
func WithMaxOpenIndexes(n int) SearchManagerOption {
	return func(sm *SearchManager) {
		if n > 0 {
			sm.maxOpen = n
		}
	}
}

// NewSearchManager creates a SearchManager at the given data directory.
func NewSearchManager(dataDir string, opts ...SearchManagerOption) (*SearchManager, error) {
	searchDir := filepath.Join(dataDir, "search")
	usersDir := filepath.Join(searchDir, "users")
	galDir := filepath.Join(searchDir, "gal")

	if err := os.MkdirAll(usersDir, 0o750); err != nil {
		return nil, fmt.Errorf("creating search dirs: %w", err)
	}

	gal, err := openOrCreateIndex(galDir, galIndexMapping(), nil)
	if err != nil {
		return nil, fmt.Errorf("opening GAL index: %w", err)
	}

	sm := &SearchManager{
		dataDir:  searchDir,
		usersDir: usersDir,
		cache:    make(map[string]*list.Element),
		lruList:  list.New(),
		maxOpen:  DefaultMaxOpenSearchIndexes,
		gal:      gal,
	}
	sm.cond = sync.NewCond(&sm.mu)
	for _, opt := range opts {
		opt(sm)
	}
	if err := sm.initMappingVersion(); err != nil {
		_ = gal.Close()
		return nil, err
	}
	return sm, nil
}

// IndexMail indexes a mail message for a user.
func (sm *SearchManager) IndexMail(userID, guid string, subject, from string, to []string, body string, receivedAt int64, hasAttachment bool, tags []string, spamScore ...float64) error {
	sm.flushBeforeUse(userID)
	idx, release, err := sm.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()

	if err := idx.Index(guid, newMailDocument(subject, from, to, body, receivedAt, hasAttachment, tags, spamScore)); err != nil {
		return err
	}
	observability.CountIndexBleveBatch()
	return nil
}

// MailIndexDoc is one mail message for IndexMailBatch, with the same fields
// IndexMail takes.
type MailIndexDoc struct {
	GUID          string
	Subject       string
	From          string
	To            []string
	Body          string
	ReceivedAt    int64
	HasAttachment bool
	Tags          []string
	SpamScore     float64
}

// IndexMailBatch indexes several of a user's messages as one Bleve batch, so
// Scorch writes one segment for all of them instead of one per message. The
// live indexer uses it for whatever is already queued when it is behind.
// Documents with the same GUID keep the last one.
func (sm *SearchManager) IndexMailBatch(userID string, docs []MailIndexDoc) error {
	if len(docs) == 0 {
		return nil
	}
	idx, release, err := sm.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()

	// Error text names the operation only: documents hold message bodies.
	batch := idx.NewBatch()
	for _, d := range docs {
		doc := newMailDocument(d.Subject, d.From, d.To, d.Body, d.ReceivedAt, d.HasAttachment, d.Tags, []float64{d.SpamScore})
		if err := batch.Index(d.GUID, doc); err != nil {
			return fmt.Errorf("mail batch: add document: %w", err)
		}
	}
	if err := idx.Batch(batch); err != nil {
		return fmt.Errorf("mail batch: write %d documents: %w", len(docs), err)
	}
	observability.CountIndexBleveBatch()
	return nil
}

// newMailDocument builds the indexed document. The per-message path and the
// loader's batch path both call it, so the two indexes cannot differ in
// content.
func newMailDocument(subject, from string, to []string, body string, receivedAt int64, hasAttachment bool, tags []string, spamScore []float64) MailDocument {
	doc := MailDocument{
		Subject:       subject,
		From:          from,
		To:            to,
		Body:          body,
		Date:          receivedAt,
		HasAttachment: hasAttachment,
		Tags:          tags,
	}
	if len(spamScore) > 0 {
		doc.SpamScore = spamScore[0]
	}
	return doc
}

// SearchError is a failed mail search. Class is "index", "query" or "search"
// and is safe to log; Err can hold fragments of the query text and must not be.
type SearchError struct {
	Class string
	Err   error
}

func (e *SearchError) Error() string { return "search " + e.Class + ": " + e.Err.Error() }

func (e *SearchError) Unwrap() error { return e.Err }

// Search performs a full-text search in a user's index.
func (sm *SearchManager) Search(userID, query string, limit int) ([]SearchResult, error) {
	sm.flushBeforeUse(userID)
	idx, release, err := sm.acquireRead(userID)
	if err != nil {
		return nil, &SearchError{Class: "index", Err: err}
	}
	defer release()
	if idx == nil {
		return nil, nil
	}

	if limit <= 0 {
		limit = 20
	}

	q, err := mailSearchQuery(query)
	if err != nil {
		return nil, &SearchError{Class: "query", Err: fmt.Errorf("bleve search: %w", err)}
	}
	searchReq := bleve.NewSearchRequestOptions(mailOnly(q), limit, 0, false)
	result, err := idx.Search(searchReq)
	if err != nil {
		return nil, &SearchError{Class: "search", Err: fmt.Errorf("bleve search: %w", err)}
	}

	var results []SearchResult
	for _, hit := range result.Hits {
		results = append(results, SearchResult{
			GUID:  hit.ID,
			Score: hit.Score,
		})
	}
	return results, nil
}

// mailOnly restricts q to mail documents. Contacts and events share the
// per-user index under the ids "contact:{guid}" and "event:{guid}"; mail has no
// field that is always present, so the others are excluded by id prefix.
func mailOnly(q query.Query) query.Query {
	notContact := bleve.NewPrefixQuery("contact:")
	notContact.SetField("_id")
	notEvent := bleve.NewPrefixQuery("event:")
	notEvent.SetField("_id")
	bq := bleve.NewBooleanQuery()
	bq.AddMust(q)
	bq.AddMustNot(notContact, notEvent)
	return bq
}

// IndexProfile indexes a user profile in the Global Address List.
func (sm *SearchManager) IndexProfile(userID, email, displayName string) error {
	doc := galDocument{
		Email:       email,
		DisplayName: displayName,
	}
	return sm.gal.Index(userID, doc)
}

// DeleteProfile removes a user from the Global Address List. Deleting an
// entry that does not exist is not an error.
func (sm *SearchManager) DeleteProfile(userID string) error {
	return sm.gal.Delete(userID)
}

// galOverfetch is how many hits to ask Bleve for per requested result. The
// domain filter below runs after the search, so asking for exactly limit hits
// would return fewer than limit whenever other tenants' entries sort highly.
// Bounded by galMaxFetch so a broad prefix cannot pull the whole index.
const (
	galOverfetch = 10
	galMaxFetch  = 500
)

// SearchGAL searches the Global Address List by prefix, restricted to the
// address domain of callerEmail.
//
// The scoping is the point. This index is global -- every user profile on the
// server is in it, across every hosted domain -- and it backs compose
// autocomplete, so without a filter any authenticated user could enumerate
// every address of every other tenant one prefix at a time. That directly
// contradicts the multi-domain PRD, whose stated goal is full tenant isolation
// where one tenant "cannot see or touch other tenants' users".
//
// callerEmail rather than a bare domain string is deliberate: the caller
// already has the session email to hand, and a signature taking a domain
// invites a call site that passes "" and silently restores the leak. An empty
// or domainless callerEmail returns no results, so the failure mode is an empty
// autocomplete rather than a disclosure.
//
// Single-domain deployments are unaffected: every profile shares the one
// domain, so the filter removes nothing.
func (sm *SearchManager) SearchGAL(prefix string, limit int, callerEmail string) ([]GALEntry, error) {
	if limit <= 0 {
		limit = 10
	}

	callerDomain := addressDomain(callerEmail)
	if callerDomain == "" {
		return nil, nil
	}

	fetch := limit * galOverfetch
	if fetch > galMaxFetch {
		fetch = galMaxFetch
	}

	query := bleve.NewPrefixQuery(prefix)
	searchReq := bleve.NewSearchRequestOptions(query, fetch, 0, false)
	searchReq.Fields = []string{"email", "display_name"}
	result, err := sm.gal.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("gal search: %w", err)
	}

	var entries []GALEntry
	for _, hit := range result.Hits {
		entry := GALEntry{UserID: hit.ID}
		if v, ok := hit.Fields["email"].(string); ok {
			entry.Email = v
		}
		if v, ok := hit.Fields["display_name"].(string); ok {
			entry.DisplayName = v
		}
		// Drop other tenants. A hit with no usable email is dropped too: it
		// cannot be shown to the user in any case, and a missing field must
		// never mean "unscoped".
		if addressDomain(entry.Email) != callerDomain {
			continue
		}
		entries = append(entries, entry)
		if len(entries) >= limit {
			break
		}
	}
	return entries, nil
}

// addressDomain returns the lower-cased domain part of an email address, or ""
// when there is not exactly one usable domain part.
func addressDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(email[at+1:]))
}

// ContactDocument is the document structure indexed in Bleve for contact search.
type ContactDocument struct {
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Phone       string `json:"phone"`
	Company     string `json:"company"`
}

// ContactSearchResult represents a single contact search hit.
type ContactSearchResult struct {
	GUID        string
	DisplayName string
	Email       string
	Score       float64
}

// IndexContact indexes a contact for a user.
func (sm *SearchManager) IndexContact(userID, guid, displayName, email, phone, company string) error {
	idx, release, err := sm.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()

	doc := ContactDocument{
		DisplayName: displayName,
		Email:       email,
		Phone:       phone,
		Company:     company,
	}
	return idx.Index("contact:"+guid, doc)
}

// DeleteContactIndex removes a contact from the user's search index.
func (sm *SearchManager) DeleteContactIndex(userID, guid string) error {
	idx, release, err := sm.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()
	return idx.Delete("contact:" + guid)
}

// SearchContacts searches for contacts in a user's index.
func (sm *SearchManager) SearchContacts(userID, query string, limit int) ([]ContactSearchResult, error) {
	idx, release, err := sm.acquireRead(userID)
	if err != nil {
		return nil, err
	}
	defer release()
	if idx == nil {
		return nil, nil
	}

	if limit <= 0 {
		limit = 10
	}

	q, err := withoutPhrases(bleve.NewQueryStringQuery(query))
	if err != nil {
		return nil, fmt.Errorf("bleve contact search: %w", err)
	}
	searchReq := bleve.NewSearchRequestOptions(q, limit, 0, false)
	searchReq.Fields = []string{"display_name", "email"}

	result, err := idx.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("bleve contact search: %w", err)
	}

	var results []ContactSearchResult
	for _, hit := range result.Hits {
		// Only include contact documents (prefixed with "contact:").
		if len(hit.ID) < 8 || hit.ID[:8] != "contact:" {
			continue
		}
		r := ContactSearchResult{
			GUID:  hit.ID[8:],
			Score: hit.Score,
		}
		if v, ok := hit.Fields["display_name"].(string); ok {
			r.DisplayName = v
		}
		if v, ok := hit.Fields["email"].(string); ok {
			r.Email = v
		}
		results = append(results, r)
	}
	return results, nil
}

// EventDocument is the document structure indexed in Bleve for event search.
type EventDocument struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Location    string `json:"location"`
	StartTime   int64  `json:"start_time"`
	EndTime     int64  `json:"end_time"`
}

// EventSearchResult represents a single event search hit.
type EventSearchResult struct {
	GUID  string
	Title string
	Score float64
}

// IndexEvent indexes a calendar event for a user.
func (sm *SearchManager) IndexEvent(userID, guid, title, description, location string, startTime, endTime int64) error {
	idx, release, err := sm.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()

	doc := EventDocument{
		Title:       title,
		Description: description,
		Location:    location,
		StartTime:   startTime,
		EndTime:     endTime,
	}
	return idx.Index("event:"+guid, doc)
}

// DeleteEventIndex removes an event from the user's search index.
func (sm *SearchManager) DeleteEventIndex(userID, guid string) error {
	idx, release, err := sm.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()
	return idx.Delete("event:" + guid)
}

// DeleteMailIndex removes a mail document from a user's search index. Mail is
// indexed under the bare guid (see IndexMail), so deletion uses the guid directly.
func (sm *SearchManager) DeleteMailIndex(userID, guid string) error {
	sm.flushBeforeUse(userID)
	idx, release, err := sm.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()
	return idx.Delete(guid)
}

// SearchEvents searches for events in a user's index.
func (sm *SearchManager) SearchEvents(userID, query string, limit int) ([]EventSearchResult, error) {
	idx, release, err := sm.acquireRead(userID)
	if err != nil {
		return nil, err
	}
	defer release()
	if idx == nil {
		return nil, nil
	}

	if limit <= 0 {
		limit = 20
	}

	q, err := withoutPhrases(bleve.NewQueryStringQuery(query))
	if err != nil {
		return nil, fmt.Errorf("bleve event search: %w", err)
	}
	searchReq := bleve.NewSearchRequestOptions(q, limit, 0, false)
	searchReq.Fields = []string{"title"}

	result, err := idx.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("bleve event search: %w", err)
	}

	var results []EventSearchResult
	for _, hit := range result.Hits {
		if len(hit.ID) < 6 || hit.ID[:6] != "event:" {
			continue
		}
		r := EventSearchResult{
			GUID:  hit.ID[6:],
			Score: hit.Score,
		}
		if v, ok := hit.Fields["title"].(string); ok {
			r.Title = v
		}
		results = append(results, r)
	}
	return results, nil
}

// SearchWithRequest performs a search using a raw Bleve SearchRequest.
// This allows callers to build complex queries (boolean, date range, etc.).
// Phrase queries in req.Query are rewritten in place to all-words matches
// (withoutPhrases), so the caller's request is changed; build a fresh request
// per call.
func (sm *SearchManager) SearchWithRequest(userID string, req *bleve.SearchRequest) (*bleve.SearchResult, error) {
	sm.flushBeforeUse(userID)
	// The index keeps no term vectors, so phrases in any query string inside
	// the request are served as all-words matches (see withoutPhrases).
	q, err := withoutPhrases(req.Query)
	if err != nil {
		return nil, err
	}
	req.Query = q
	idx, release, err := sm.acquireRead(userID)
	if err != nil {
		return nil, err
	}
	defer release()
	if idx == nil {
		return &bleve.SearchResult{}, nil
	}
	return idx.Search(req)
}

// Close closes all open indexes. It does not wait for pinned entries:
// shutdown stops every worker before it runs, and a leaked pin must not hang it.
func (sm *SearchManager) Close() error {
	sm.closeQueue()
	sm.mu.Lock()
	defer sm.mu.Unlock()

	var errs []error
	for sm.lruList.Len() > 0 {
		entry := sm.lruList.Back().Value.(*searchEntry)
		if err := sm.removeLocked(entry); err != nil {
			errs = append(errs, fmt.Errorf("closing search index %q: %w", entry.userID, err))
		}
	}
	sm.cond.Broadcast()

	if err := sm.gal.Close(); err != nil {
		errs = append(errs, fmt.Errorf("closing GAL index: %w", err))
	}

	if len(errs) > 0 {
		return fmt.Errorf("search manager close errors: %v", errs)
	}
	return nil
}

// acquire returns the user's index pinned until release is called, with the
// same rules as MetadataManager.acquire: eviction skips pinned entries, a full
// cache of pinned entries waits for a release, and one pin is never held while
// acquiring another from the same manager. A background acquire (Borrow) does
// not promote a cached entry, and closes an index it opened on the last release.
func (sm *SearchManager) acquire(userID string, background bool) (bleve.Index, func(), error) {
	return sm.acquireMode(userID, background, false)
}

// acquireRead is acquire for a read-only call. A user with no index yet (an
// account that has no mail) gets a nil index and a no-op release, and the call
// creates no directory: callers treat a nil index as empty.
func (sm *SearchManager) acquireRead(userID string) (bleve.Index, func(), error) {
	return sm.acquireMode(userID, false, true)
}

func (sm *SearchManager) acquireMode(userID string, background, readOnly bool) (bleve.Index, func(), error) {
	if !IsValidUserID(userID) {
		return nil, nil, fmt.Errorf("invalid user id")
	}

	sm.mu.Lock()
	defer sm.mu.Unlock()

	for {
		if elem, ok := sm.cache[userID]; ok {
			entry := elem.Value.(*searchEntry)
			if !background {
				entry.lastUsed = time.Now()
				entry.cold = false
				sm.lruList.MoveToFront(elem)
			}
			entry.refs++
			return entry.index, sm.releaser(entry), nil
		}
		// Not cached, so no handle is open on the directory: move a legacy
		// index into its bucket before the existence check.
		if _, err := sm.migrateUserLocked(userID); err != nil {
			return nil, nil, fmt.Errorf("moving user search index %q: %w", userID, err)
		}
		if readOnly {
			if _, err := os.Stat(sm.indexDir(userID)); errors.Is(err, os.ErrNotExist) {
				return nil, func() {}, nil
			}
		}
		if sm.lruList.Len() < sm.maxOpen {
			break
		}
		if !sm.evictOldestUnpinnedLocked() {
			sm.cond.Wait()
		}
	}

	idxDir := sm.indexDir(userID)
	if err := os.MkdirAll(filepath.Dir(idxDir), 0o750); err != nil {
		return nil, nil, fmt.Errorf("creating user search index bucket for %q: %w", userID, err)
	}
	idx, err := OpenOrCreateUserIndex(idxDir)
	if err != nil {
		return nil, nil, fmt.Errorf("opening user search index %q: %w", userID, err)
	}
	sm.openNow++
	sm.openedTotal++
	if sm.openNow > sm.openPeak {
		sm.openPeak = sm.openNow
	}

	entry := &searchEntry{userID: userID, index: idx, lastUsed: time.Now(), refs: 1, cold: background}
	if background {
		sm.cache[userID] = sm.lruList.PushBack(entry)
	} else {
		sm.cache[userID] = sm.lruList.PushFront(entry)
	}
	observability.SearchIndexesOpen.Inc()
	return idx, sm.releaser(entry), nil
}

func (sm *SearchManager) releaser(entry *searchEntry) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			sm.mu.Lock()
			defer sm.mu.Unlock()
			entry.refs--
			if entry.refs == 0 && entry.cold && !entry.removed {
				_ = sm.removeLocked(entry)
			}
			sm.cond.Broadcast()
		})
	}
}

// removeLocked drops entry from the cache and closes its index.
func (sm *SearchManager) removeLocked(entry *searchEntry) error {
	if entry.removed {
		return nil
	}
	entry.removed = true
	if elem, ok := sm.cache[entry.userID]; ok && elem.Value.(*searchEntry) == entry {
		sm.lruList.Remove(elem)
		delete(sm.cache, entry.userID)
	}
	observability.SearchIndexesOpen.Dec()
	sm.openNow--
	return entry.index.Close()
}

func (sm *SearchManager) evictOldestUnpinnedLocked() bool {
	for elem := sm.lruList.Back(); elem != nil; elem = elem.Prev() {
		entry := elem.Value.(*searchEntry)
		if entry.refs > 0 {
			continue
		}
		observability.SearchIndexEvictions.Inc()
		_ = sm.removeLocked(entry)
		return true
	}
	return false
}

// PeakOpen returns the most per-user indexes this manager has held open at once.
func (sm *SearchManager) PeakOpen() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.openPeak
}

// OpenedTotal returns how many per-user indexes this manager has opened since
// it was built.
func (sm *SearchManager) OpenedTotal() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.openedTotal
}

// OpenCount returns the number of per-user indexes currently open.
func (sm *SearchManager) OpenCount() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.lruList.Len()
}

// BorrowedMailIndex is a user's search index held for background indexing.
// It is valid until the release function returned with it is called.
type BorrowedMailIndex struct {
	idx bleve.Index

	pending []pendingMail
	bytes   int
}

// borrowedBatchBytes caps the text in one rebuild batch. Analysing a batch
// costs many times its text in memory, so it is well under DefaultBatchBytes:
// the rebuild runs on the server, not on a loader machine.
var borrowedBatchBytes = 2 << 20

// QueueMail buffers a mail document and writes the buffer as one Bleve batch
// once it holds DefaultBatchDocs documents or borrowedBatchBytes of text. A
// rebuild indexes a whole mailbox: one Index call per message makes Scorch
// write and merge a segment per message, which is slow and leaves the merger
// far behind. The caller calls Flush before releasing the index. A failed
// write drops the buffered documents and returns the error, so the caller can
// count them.
func (b *BorrowedMailIndex) QueueMail(guid, subject, from string, to []string, body string, receivedAt int64, hasAttachment bool, tags []string) error {
	b.pending = append(b.pending, pendingMail{guid, newMailDocument(subject, from, to, body, receivedAt, hasAttachment, tags, nil)})
	b.bytes += len(body) + len(subject) + len(from)
	if len(b.pending) >= DefaultBatchDocs || b.bytes >= borrowedBatchBytes {
		return b.Flush()
	}
	return nil
}

// Pending returns how many queued documents a Flush would write.
func (b *BorrowedMailIndex) Pending() int { return len(b.pending) }

// Flush writes the queued documents as one batch. The buffer is emptied
// whether or not the write succeeds.
func (b *BorrowedMailIndex) Flush() error {
	if len(b.pending) == 0 {
		return nil
	}
	pending := b.pending
	b.pending, b.bytes = nil, 0
	// Error text names the operation only: documents hold message bodies.
	batch := b.idx.NewBatch()
	for _, p := range pending {
		if err := batch.Index(p.guid, p.doc); err != nil {
			return fmt.Errorf("mail batch: add document: %w", err)
		}
	}
	if err := b.idx.Batch(batch); err != nil {
		return fmt.Errorf("mail batch: write %d documents: %w", len(pending), err)
	}
	observability.CountIndexBleveBatch()
	return nil
}

// MailIDs returns the id of every mail document in the index, which is the
// message guid. Contacts and events share the index under prefixed ids and are
// left out. A catch-up compares the ids with Pebble to find messages deleted
// while the index was not following.
func (b *BorrowedMailIndex) MailIDs() ([]string, error) {
	adv, err := b.idx.Advanced()
	if err != nil {
		return nil, fmt.Errorf("opening index reader: %w", err)
	}
	r, err := adv.Reader()
	if err != nil {
		return nil, fmt.Errorf("opening index reader: %w", err)
	}
	defer r.Close()
	ids, err := r.DocIDReaderAll()
	if err != nil {
		return nil, fmt.Errorf("listing index documents: %w", err)
	}
	defer ids.Close()
	var out []string
	for {
		internal, err := ids.Next()
		if err != nil {
			return nil, fmt.Errorf("listing index documents: %w", err)
		}
		if internal == nil {
			return out, nil
		}
		id, err := r.ExternalID(internal)
		if err != nil {
			return nil, fmt.Errorf("reading index document id: %w", err)
		}
		if strings.HasPrefix(id, "contact:") || strings.HasPrefix(id, "event:") {
			continue
		}
		out = append(out, id)
	}
}

// Delete removes a mail document from the index.
func (b *BorrowedMailIndex) Delete(guid string) error {
	return b.idx.Delete(guid)
}

// IndexMail indexes a mail message, with the same document as
// SearchManager.IndexMail.
func (b *BorrowedMailIndex) IndexMail(guid, subject, from string, to []string, body string, receivedAt int64, hasAttachment bool, tags []string, spamScore ...float64) error {
	if err := b.idx.Index(guid, newMailDocument(subject, from, to, body, receivedAt, hasAttachment, tags, spamScore)); err != nil {
		return err
	}
	observability.CountIndexBleveBatch()
	return nil
}

// BorrowMail returns the user's index for background work (a rebuild) without
// promoting it, and closes it again on release when it had to open it. See
// MetadataManager.Borrow for the rules the caller keeps.
func (sm *SearchManager) BorrowMail(userID string) (*BorrowedMailIndex, func(), error) {
	sm.flushBeforeUse(userID)
	idx, release, err := sm.acquire(userID, true)
	if err != nil {
		return nil, nil, err
	}
	return &BorrowedMailIndex{idx: idx}, release, nil
}

// DeleteUser closes the user's search index and removes its directory.
//
// Bleve holds file handles and a directory lock, so the index must leave the
// LRU cache before the directory is removed; otherwise a later flush recreates
// segment files under a half-deleted directory. A caller still using the index
// is waited for, and the manager lock is held while the directory goes so
// nobody reopens it in between. Idempotent: a user that was never opened, or
// whose directory is already gone, is not an error.
func (sm *SearchManager) DeleteUser(userID string) error {
	if !IsValidUserID(userID) {
		return fmt.Errorf("invalid user id")
	}

	sm.dropQueuedMail(userID)
	sm.mu.Lock()
	defer sm.mu.Unlock()
	for {
		elem, ok := sm.cache[userID]
		if !ok {
			break
		}
		entry := elem.Value.(*searchEntry)
		if entry.refs > 0 {
			sm.cond.Wait()
			continue
		}
		if err := sm.removeLocked(entry); err != nil {
			return fmt.Errorf("closing search index %q: %w", userID, err)
		}
		break
	}

	// Both locations: an index not yet moved from the legacy layout, and one
	// that was.
	for _, idxDir := range []string{sm.indexDir(userID), sm.legacyIndexDir(userID)} {
		if err := os.RemoveAll(idxDir); err != nil {
			return fmt.Errorf("removing search index %q: %w", idxDir, err)
		}
	}
	return nil
}

// indexDir is where a user's index lives: users/{bucket}/{id}/.
func (sm *SearchManager) indexDir(userID string) string {
	return filepath.Join(sm.usersDir, UserBucket(userID), userID)
}

// legacyIndexDir is where it lived before the bucketed layout: users/{id}/.
func (sm *SearchManager) legacyIndexDir(userID string) string {
	return filepath.Join(sm.usersDir, userID)
}

// migrateUserLocked moves a user's index directory from the legacy path into
// its bucket with one rename, and reports whether it did. The caller holds
// sm.mu and has checked that the user is not cached, so Bleve holds no handle
// or lock in it. A directory rename is atomic: after a crash the index is at
// one path or the other. When both exist the bucketed one wins, nothing is
// deleted and the result is layoutConflict.
//
// A name of exactly two lower-case hex digits is a bucket, never a legacy
// user: user ids are generated UUIDs, and such an id is not supported by this
// move.
func (sm *SearchManager) migrateUserLocked(userID string) (layoutMove, error) {
	if sm.legacyGone.Load() || isHexPair(userID) {
		return layoutNothing, nil
	}
	legacy := sm.legacyIndexDir(userID)
	if fi, err := os.Lstat(legacy); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return layoutNothing, nil
		}
		return layoutNothing, err
	} else if !fi.IsDir() {
		return layoutNothing, nil
	}
	current := sm.indexDir(userID)
	if _, err := os.Stat(current); err == nil {
		warnLayoutConflict(layoutKindSearch)
		return layoutConflict, nil
	}
	if err := os.MkdirAll(filepath.Dir(current), 0o750); err != nil {
		return layoutNothing, err
	}
	if err := os.Rename(legacy, current); err != nil {
		return layoutNothing, err
	}
	return layoutMoved, nil
}

// MigrateUserFiles moves every per-user index still at the legacy path into
// its bucket, one lock acquisition per user, and returns how many it moved and
// how many users it found in both layouts (an open user's legacy copy counts
// as one: the open index is the bucketed one). Conflicts are not work left, so
// a pass that ends with no error records that cache misses need not look at
// the legacy path any more. Bucket directories are skipped.
func (sm *SearchManager) MigrateUserFiles(ctx context.Context) (moved, conflicts int, err error) {
	err = forEachLegacyEntry(ctx, sm.usersDir, func(e fs.DirEntry) error {
		id := e.Name()
		if !e.IsDir() || isHexPair(id) || !IsValidUserID(id) {
			return nil
		}
		sm.mu.Lock()
		_, open := sm.cache[id]
		result := layoutConflict
		var merr error
		if open {
			warnLayoutConflict(layoutKindSearch)
		} else {
			result, merr = sm.migrateUserLocked(id)
		}
		sm.mu.Unlock()
		switch {
		case merr != nil:
			return fmt.Errorf("moving user search index: %w", merr)
		case result == layoutMoved:
			moved++
		case result == layoutConflict:
			conflicts++
		}
		return nil
	})
	if err == nil {
		sm.legacyGone.Store(true)
	}
	return moved, conflicts, err
}

// IndexBoltPageSize is the page size of the root.bolt file of a Bleve index
// created by this binary.
const IndexBoltPageSize = 4096

// init sets the page size bbolt uses for new Bleve index files. bbolt takes
// os.Getpagesize() when it is zero, which is 16 KiB on Apple Silicon and
// 64 KiB on some arm64 Linux kernels, and scorch passes a copy of
// bolt.DefaultOptions to bbolt with no config key to override it: an empty
// per-user index was 256 KiB for that one file. This mutates a process-wide
// variable of a third-party package, the same kind of precedent as ldapauth
// setting ber.MaxPacketLengthBytes. Bleve is the only bbolt user in the binary.
// It runs in init, before any index is opened, and is never written again. An
// existing file keeps the page size in its meta page.
func init() {
	bolt.DefaultOptions.PageSize = IndexBoltPageSize
}

// userIndexConfig is the scorch runtime configuration of a per-user mail index.
// Thousands of small indexes share one process, so each gets one persister
// worker, and the merge planner's floor is userIndexMergeFloor. The rest of
// the merge plan stays at scorch's defaults.
//
// It is passed to both New and Open, so indexes created before it get it too.
// bleve also saves the creation config in the index's index_meta.json and
// overlays the runtime config on it key by key, so dropping the key would not
// return an index created with it to scorch's default: pass
// FloorSegmentSize 2000 to do that. scorch ignores a misspelt field in the
// merge plan, so TestUserIndexSmallBatchesDoNotRewriteIndex checks behaviour.
//
// The floor counts documents only while the persister option
// MaxSizeInMemoryMergePerWorker is unset: setting it makes the planner budget
// by file size instead. The measurements are in docs/storage.md ("The merge
// floor of a per-user index").
func userIndexConfig() map[string]interface{} {
	return userIndexConfigWithFloor(userIndexMergeFloor)
}

// userIndexConfigWithFloor is userIndexConfig with the merge planner's
// FloorSegmentSize given. It returns a new map each time: bleve writes the
// index path and create flags into the map it is given.
func userIndexConfigWithFloor(floor int) map[string]interface{} {
	return map[string]interface{}{
		"scorchPersisterOptions": map[string]interface{}{
			"NumPersisterWorkers": 1,
		},
		"scorchMergePlanOptions": map[string]interface{}{
			"FloorSegmentSize": floor,
		},
	}
}

// userIndexMergeFloor is the merge planner's FloorSegmentSize of a per-user
// index, in documents. The planner counts a segment smaller than the floor as
// that large, so scorch's default of 2,000 allows an index under 2,000
// documents one segment and merges every batch with the whole of it. The same
// holds below any other floor, so it must be well under the size of a small
// mailbox: 100 made no difference on a server with 50 messages per mailbox.
const userIndexMergeFloor = 20

// OpenOrCreateUserIndex opens the per-user mail index in dir, creating it with
// the mail mapping when it does not exist. It is the one place a per-user index
// is opened, so the storage tool measures what the server builds.
func OpenOrCreateUserIndex(dir string) (bleve.Index, error) {
	return openOrCreateIndex(dir, mailIndexMapping(), userIndexConfig())
}

// CreateUserIndex creates a per-user index in dir under mapping m with the
// per-user scorch settings. It exists for the storage tool's mapping comparison.
func CreateUserIndex(dir string, m mapping.IndexMapping) (bleve.Index, error) {
	return bleve.NewUsing(dir, m, bleve.Config.DefaultIndexType, scorch.Name, userIndexConfig())
}

// CreateUserIndexWithMergeFloor creates a per-user index in dir as the server
// does, with another merge floor. It exists for the storage tool's comparison
// of floors.
func CreateUserIndexWithMergeFloor(dir string, floor int) (bleve.Index, error) {
	return bleve.NewUsing(dir, mailIndexMapping(), bleve.Config.DefaultIndexType, scorch.Name, userIndexConfigWithFloor(floor))
}

// OpenOrCreateUserIndexWithMergeFloor reopens an index of
// CreateUserIndexWithMergeFloor.
func OpenOrCreateUserIndexWithMergeFloor(dir string, floor int) (bleve.Index, error) {
	return openOrCreateIndex(dir, mailIndexMapping(), userIndexConfigWithFloor(floor))
}

// openOrCreateIndex opens the index in dir with the runtime config cfg (nil for
// scorch's defaults), or creates it when it does not exist. An existing index
// keeps the page size of its root.bolt, which bbolt reads from the file.
func openOrCreateIndex(dir string, m mapping.IndexMapping, cfg map[string]interface{}) (bleve.Index, error) {
	idx, err := bleve.OpenUsing(dir, cfg)
	if err == nil {
		return idx, nil
	}
	// Create new index.
	idx, err = bleve.NewUsing(dir, m, bleve.Config.DefaultIndexType, scorch.Name, cfg)
	if err != nil {
		return nil, fmt.Errorf("creating bleve index at %s: %w", dir, err)
	}
	return idx, nil
}

// mailIndexMapping is the per-user mapping for mail, contact and event
// documents. The index answers "which documents match" and returns ids;
// display reads Pebble. So nothing is stored except the contact display name
// and email and the event title, which SearchContacts and SearchEvents return,
// and no field keeps term vectors, because every phrase query is rewritten to
// an all-words match (withoutPhrases). Doc values are off because nothing
// sorts, facets or highlights: a SortBy, facet or highlighter needs them (and
// Store) back, and a new MailIndexMappingVersion. Index and IncludeInAll keep
// their defaults so `_all` holds what it always did.
func mailIndexMapping() mapping.IndexMapping {
	m := bleve.NewIndexMapping()

	mailMapping := bleve.NewDocumentMapping()

	mailMapping.AddFieldMappingsAt("subject", unstored(bleve.NewTextFieldMapping()))
	mailMapping.AddFieldMappingsAt("from", unstored(bleve.NewKeywordFieldMapping()))
	mailMapping.AddFieldMappingsAt("to", unstored(bleve.NewKeywordFieldMapping()))
	mailMapping.AddFieldMappingsAt("body", unstored(bleve.NewTextFieldMapping()))
	mailMapping.AddFieldMappingsAt("date", unstored(bleve.NewNumericFieldMapping()))
	mailMapping.AddFieldMappingsAt("has_attachment", unstored(bleve.NewBooleanFieldMapping()))
	mailMapping.AddFieldMappingsAt("spam_score", unstored(bleve.NewNumericFieldMapping()))
	mailMapping.AddFieldMappingsAt("tags", unstored(bleve.NewKeywordFieldMapping()))

	// Contact fields (shared index, contact docs use "contact:" prefix for ID).
	// Name and email are returned by SearchContacts, so they stay stored.
	contactNameField := unstored(bleve.NewTextFieldMapping())
	contactNameField.Store = true
	contactEmailField := unstored(bleve.NewTextFieldMapping())
	contactEmailField.Store = true

	mailMapping.AddFieldMappingsAt("display_name", contactNameField)
	mailMapping.AddFieldMappingsAt("email", contactEmailField)
	mailMapping.AddFieldMappingsAt("phone", unstored(bleve.NewTextFieldMapping()))
	mailMapping.AddFieldMappingsAt("company", unstored(bleve.NewTextFieldMapping()))

	// Event fields (shared index, event docs use "event:" prefix for ID).
	// The title is returned by SearchEvents, so it stays stored.
	eventTitleField := unstored(bleve.NewTextFieldMapping())
	eventTitleField.Store = true

	mailMapping.AddFieldMappingsAt("title", eventTitleField)
	mailMapping.AddFieldMappingsAt("description", unstored(bleve.NewTextFieldMapping()))
	mailMapping.AddFieldMappingsAt("location", unstored(bleve.NewTextFieldMapping()))
	mailMapping.AddFieldMappingsAt("start_time", unstored(bleve.NewNumericFieldMapping()))
	mailMapping.AddFieldMappingsAt("end_time", unstored(bleve.NewNumericFieldMapping()))

	m.DefaultMapping = mailMapping
	return m
}

func galIndexMapping() mapping.IndexMapping {
	m := bleve.NewIndexMapping()

	galMapping := bleve.NewDocumentMapping()

	emailField := bleve.NewTextFieldMapping()
	emailField.Store = true
	nameField := bleve.NewTextFieldMapping()
	nameField.Store = true

	galMapping.AddFieldMappingsAt("email", emailField)
	galMapping.AddFieldMappingsAt("display_name", nameField)

	m.DefaultMapping = galMapping
	return m
}
