package handlers

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/web/middleware"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// countingLocator counts guid lookups made through the search handler.
type countingLocator struct {
	guidLocator
	calls atomic.Int32
}

func (c *countingLocator) ListGUIDMessages(userID string, guidSet map[string]bool, exclude func(string) bool, keep func(*bongov1.MailboxMessage) bool, offset, limit int) ([]*bongov1.MailboxMessage, []string, int, error) {
	c.calls.Add(1)
	return c.guidLocator.ListGUIDMessages(userID, guidSet, exclude, keep, offset, limit)
}

type searchFixture struct {
	*viewFixture
	sm      *store.SearchManager
	locator *countingLocator
	srouter http.Handler
}

func newSearchFixture(t *testing.T) *searchFixture {
	t.Helper()
	f := newViewFixture(t)
	sm, err := store.NewSearchManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sm.Close() })
	sh := NewSearchHandler(f.ps, f.mailboxes, sm)
	loc := &countingLocator{guidLocator: f.mailboxes}
	sh.locator = loc
	f.handler.SetSearchHandler(sh)
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			user := req.Header.Get("X-Test-User")
			if user == "" {
				user = "user1"
			}
			ctx := middleware.WithUserContext(req.Context(), user, user+"@example.com")
			if loc := req.Header.Get("X-Test-Locale"); loc != "" {
				ctx = middleware.WithLocale(ctx, loc)
			}
			next.ServeHTTP(w, req.WithContext(ctx))
		})
	})
	r.Get("/search", sh.Search)
	r.Post("/search/bulk", f.handler.BulkSearch)
	return &searchFixture{viewFixture: f, sm: sm, locator: loc, srouter: r}
}

// seed delivers a message and indexes it under the word "zebra".
func (f *searchFixture) seed(user, mailbox, guid string, at int64) uint32 {
	f.t.Helper()
	uid := f.deliver(seedMsg{user: user, mailbox: mailbox, guid: guid, at: at})
	if err := f.sm.IndexMail(user, guid, "zebra "+guid, "x@y.test", nil, "", at, false, nil); err != nil {
		f.t.Fatal(err)
	}
	return uid
}

func (f *searchFixture) search(q, user string) string {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/search?"+q, nil)
	req.Header.Set("X-Test-User", user)
	w := httptest.NewRecorder()
	f.srouter.ServeHTTP(w, req)
	return w.Body.String()
}

func TestSearchResultsShowRealFolder(t *testing.T) {
	f := newSearchFixture(t)
	uidD := f.seed("user1", "DMARC", "g-dmarc", 100)
	uidJ := f.seed("user1", "Junk", "g-junk", 200)
	uidT := f.seed("user1", "Trash", "g-trash", 300)
	f.seed("user1", "Projects", "g-proj", 400)

	body := f.search("q=zebra", "user1")
	for _, want := range []string{
		fmt.Sprintf(`href="/mail/DMARC/%d"`, uidD),
		fmt.Sprintf(`href="/mail/Junk/%d"`, uidJ),
		fmt.Sprintf(`href="/mail/Trash/%d"`, uidT),
		`>DMARC<`, `>Junk<`, `>Trash<`, `>Projects<`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
	if strings.Contains(body, "/INBOX/0") {
		t.Errorf("body links to the INBOX/0 fallback")
	}
}

// A message in several folders is one hit and is listed once, as
// docs/searching-mail.md says.
func TestSearchListsAMessageInSeveralFoldersOnce(t *testing.T) {
	f := newSearchFixture(t)
	f.seed("user1", "INBOX", "single", 100)
	f.seed("user1", "INBOX", "dup", 200)
	f.deliver(seedMsg{user: "user1", mailbox: "Work", guid: "dup", at: 200})
	if got := f.countIn("user1", "Work"); got != 1 {
		t.Fatalf("Work holds %d, want the second copy", got)
	}

	body := f.search("q=zebra", "user1")
	once := strings.Count(body, "subj-single")
	if once == 0 {
		t.Fatal("the single-folder message is not listed")
	}
	if got := strings.Count(body, "subj-dup"); got != once {
		t.Errorf("the message in two folders appears %d times, a one-folder message %d", got, once)
	}
}

func TestSearchResultsDropExpunged(t *testing.T) {
	f := newSearchFixture(t)
	f.seed("user1", "INBOX", "keep", 100)
	uid := f.seed("user1", "INBOX", "gone", 200)
	f.expunge("user1", "INBOX", uid)

	body := f.search("q=zebra", "user1")
	if strings.Contains(body, "subj-gone") {
		t.Errorf("expunged message listed")
	}
	if !strings.Contains(body, "subj-keep") {
		t.Errorf("kept message missing")
	}
	if strings.Contains(body, "/INBOX/0") {
		t.Errorf("fallback link present")
	}
}

func TestSearchLocatesOncePerRequest(t *testing.T) {
	f := newSearchFixture(t)
	f.seed("user1", "INBOX", "a", 100)
	f.seed("user1", "DMARC", "b", 200)
	f.seed("user1", "Projects", "c", 300)
	f.search("q=zebra", "user1")
	if got := f.locator.calls.Load(); got != 1 {
		t.Errorf("locator calls = %d, want 1", got)
	}
}

func TestSearchResultsOwnKeyspaceOnly(t *testing.T) {
	f := newSearchFixture(t)
	f.seed("user1", "DMARC", "mine", 100)
	f.seed("user2", "DMARC", "theirs", 200)
	body := f.search("q=zebra", "user1")
	if strings.Contains(body, "subj-theirs") || !strings.Contains(body, "subj-mine") {
		t.Errorf("body should list only user1's message")
	}
}

func TestSearchCountsOnlyMail(t *testing.T) {
	f := newSearchFixture(t)
	for i := range searchResultsPerPage + 1 {
		f.seed("user1", "INBOX", fmt.Sprintf("m%02d", i), int64(100+i))
	}
	for i := range 30 {
		if err := f.sm.IndexContact("user1", fmt.Sprintf("c%d", i), "zebra person", "z@y.test", "", ""); err != nil {
			t.Fatal(err)
		}
		if err := f.sm.IndexEvent("user1", fmt.Sprintf("e%d", i), "zebra event", "", "", 1, 2); err != nil {
			t.Fatal(err)
		}
	}
	rows := func(q string) int { return strings.Count(f.search(q, "user1"), `data-sel-key="`) }
	if got := rows("q=zebra"); got != searchResultsPerPage {
		t.Errorf("page 1 rows = %d, want %d", got, searchResultsPerPage)
	}
	if got := rows("q=zebra&page=2"); got != 1 {
		t.Errorf("page 2 rows = %d, want 1", got)
	}
	if got := rows("q=zebra&page=3"); got != 0 {
		t.Errorf("page 3 rows = %d, want 0", got)
	}
}

// logBuffer captures the default slog logger for one test.
type logBuffer struct{ sb strings.Builder }

func (l *logBuffer) Write(p []byte) (int, error) { return l.sb.Write(p) }

func TestSearchUnparseableQueryFallsBack(t *testing.T) {
	f := newSearchFixture(t)
	f.deliver(seedMsg{user: "user1", mailbox: "INBOX", guid: "g-report", at: 100})
	if err := f.sm.IndexMail("user1", "g-report", "Report Domain: nectvia.work Submitter: google.com", "x@y.test", nil, "", 100, false, nil); err != nil {
		t.Fatal(err)
	}

	t.Run("trailing colon lists the message", func(t *testing.T) {
		body := f.search("q=Report%20Domain%3A", "user1")
		if !strings.Contains(body, "subj-g-report") {
			t.Errorf("message not listed: %s", body)
		}
		if strings.Contains(body, "Search could not be run") {
			t.Error("error shown for a query that falls back")
		}
	})

	t.Run("nothing searchable is the empty page", func(t *testing.T) {
		for _, q := range []string{"%3A%3A%3A", "-", "%20%20"} {
			body := f.search("q="+q, "user1")
			if strings.Contains(body, "Search could not be run") || strings.Contains(body, "results-query") {
				t.Errorf("q=%s: not the empty page", q)
			}
			if strings.Contains(body, "No messages match") {
				t.Errorf("q=%s: shows no-matches instead of the empty page", q)
			}
		}
	})
}

// Not parallel: it swaps the default logger.
func TestSearchFailureShowsErrorAndLogsClass(t *testing.T) {
	lb := &logBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lb, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	f := newSearchFixture(t)
	// A user id that fails IsValidUserID makes the index unreadable.
	req := httptest.NewRequest(http.MethodGet, "/search?q=secretquerytext", nil)
	req.Header.Set("X-Test-User", "bad.user")
	w := httptest.NewRecorder()
	f.srouter.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Search could not be run") {
		t.Errorf("error text missing: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "results-query") {
		t.Error("result count shown for a failed search")
	}
	logs := lb.sb.String()
	for _, want := range []string{"web: search failed", "user_id=bad.user", "error_class=index"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log missing %q: %s", want, logs)
		}
	}
	if strings.Contains(logs, "secretquerytext") {
		t.Errorf("query text leaked into the log: %s", logs)
	}
}

// A query the index itself rejects fails with an error whose text holds the
// query (an invalid regular expression is quoted back by the regexp parser).
// Only the class reaches the log; the page shows the search error.
func TestSearchFailureLogDoesNotCarryQueryText(t *testing.T) {
	lb := &logBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lb, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	f := newSearchFixture(t)
	f.seed("user1", "INBOX", "g-1", 100)

	// body:/secretquerytext(/ parses as a regexp query, so the store's
	// fallback never runs; bleve refuses the unclosed group at search time.
	req := httptest.NewRequest(http.MethodGet, "/search?q=body%3A%2Fsecretquerytext%28%2F", nil)
	req.Header.Set("X-Test-User", "user1")
	w := httptest.NewRecorder()
	f.srouter.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Search could not be run") {
		t.Errorf("error text missing: %s", w.Body.String())
	}
	logs := lb.sb.String()
	for _, want := range []string{"web: search failed", "user_id=user1", "error_class=search"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log missing %q: %s", want, logs)
		}
	}
	for _, leak := range []string{"secretquerytext", "error="} {
		if strings.Contains(logs, leak) {
			t.Errorf("log carries %q: %s", leak, logs)
		}
	}
}
