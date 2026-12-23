package templates

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/a-h/templ"
)

func mustContain(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q", w)
		}
	}
}

func mustNotContain(t *testing.T, out string, nots ...string) {
	t.Helper()
	for _, n := range nots {
		if strings.Contains(out, n) {
			t.Errorf("unexpected %q", n)
		}
	}
}

func TestSearchResultsUseMailboxRowGrid(t *testing.T) {
	results := []MessageSummary{{UID: 7, Mailbox: "Work/Q1", From: "ann@example.com", Subject: "Budget", Date: time.Now().AddDate(-1, 0, 0)}}
	out := renderToString(t, SearchPage("budget", results, 2, 3, len(results), false, []string{"INBOX", "Work/Q1"}, false))
	mustContain(t, out,
		`class="page-head search-head"`, `<h1>`+translated("search.results")+`</h1>`,
		`msg-row msg-row-grid`, `id="search-results"`,
		`href="/mail/Work%2FQ1/7"`, `tabindex="0"`,
		`data-uid="7"`, `data-real-mailbox="Work/Q1"`, `data-sel-key="7:Work/Q1"`,
		`type="checkbox"`, `class="tool-check"`, `class="bulk-toolbar"`,
		`data-mailbox="/search?q=budget"`, `data-bulk-url="/search/bulk?q=budget"`,
		`data-list-url="/search?q=budget&amp;page=2"`, `x-data="messageList"`,
		`<span class="result-mailbox">Work/Q1</span>`,
		`x-model="bulkMoveTo"`, `<option value="INBOX">INBOX</option>`)
	// JS selection and keyboard navigation are scoped to .msg-list.
	mustContain(t, out, `class="msg-list`)
	mustNotContain(t, out, `results-header`)
}

// The query is user-typed. The list key built from it travels in data
// attributes, where the handlers read it; no Alpine expression carries it, in
// any form.
func TestSearchListKeyStaysOutOfAlpineExpressions(t *testing.T) {
	query := `a'b"c<d>e`
	results := []MessageSummary{{UID: 1, Mailbox: "INBOX", Subject: "s"}}
	out := renderToString(t, SearchPage(query, results, 1, 1, len(results), false, []string{"INBOX"}, false))

	attrs := alpineAttr.FindAllStringSubmatch(out, -1)
	if len(attrs) == 0 {
		t.Fatal("no Alpine attributes rendered")
	}
	for _, m := range attrs {
		if v := m[2]; strings.Contains(v, "/search") || strings.Contains(v, "a%27b") || strings.Contains(v, "a'b") || strings.Contains(v, "a&#39;b") || strings.Contains(v, "c<d") {
			t.Errorf("the list key reached an Alpine attribute: %s=%q", m[1], v)
		}
	}
	mustNotContain(t, out, `a'b`, `c<d>`)
	mustContain(t, out,
		`data-mailbox="/search?q=a%27b%22c%3Cd%3Ee"`, `data-bulk-url="/search/bulk?q=a%27b%22c%3Cd%3Ee"`,
		`x-on:click="bulkAction($root.dataset.mailbox, 'delete')"`, `x-on:change="bulkMove($root.dataset.mailbox)"`,
		`x-on:contextmenu="openContextMenu($event, 1, $root.dataset.mailbox)"`)
}

// The Move control is for search only: a folder's bulk bar is unchanged.
func TestBulkToolbarMoveOnlyWithTargets(t *testing.T) {
	mustNotContain(t, renderToString(t, BulkToolbar("INBOX", nil)), `bulkMoveTo`, `bulkMove(`)
	mustContain(t, renderToString(t, BulkToolbar("INBOX", []string{"Work"})), `x-model="bulkMoveTo"`)
}

const sidebarOpenAside = `<aside class="sidebar" id="sidebar" x-bind:class="{'open': sidebarOpen}">`

func TestSearchNoSnippetOmitsPreview(t *testing.T) {
	out := renderToString(t, SearchPage("x", []MessageSummary{{UID: 1, Mailbox: "INBOX", Subject: "s"}}, 1, 1, 1, false, nil, false))
	mustNotContain(t, out, `msg-preview`)
}

// A query the index refuses shows the error alone: no count, no list and no
// empty subtitle element.
func TestSearchFailedShowsErrorOnly(t *testing.T) {
	out := renderToString(t, SearchPage("budget", nil, 1, 1, 0, false, []string{"INBOX"}, true))
	mustContain(t, out, translated("search.error"), `class="empty-text search-error"`)
	mustNotContain(t, out, `results-query`, `id="search-results"`, `<p class="empty-text"></p>`,
		translated("search.noMatches"))
}

func TestImportPagesAdoptShellAndKeepForm(t *testing.T) {
	out := renderToString(t, ImportPage([]string{"INBOX", "Work"}, "a@example.com"))
	mustContain(t, out,
		sidebarOpenAside, `class="mbox-import-form"`,
		`<main class="content" id="main-content">`, `class="page-head"`, `class="card"`,
		`method="post" action="/import" enctype="multipart/form-data"`, `name="_csrf"`,
		`name="mbox"`, `name="mailbox"`, `name="new_mailbox"`, `<option value="Work">`,
		translated("import.importMessages"), translated("import.mboxFile"), `a@example.com`)
	mustNotContain(t, out, `role="button"`, `u-ml-05`)

	res := renderToString(t, ImportResult(3, 1, "Work", "a@example.com"))
	mustContain(t, res, `<main class="content" id="main-content">`, `class="page-head"`, `class="card"`,
		`href="/mail/Work"`, `href="/import"`, `class="btn-primary"`, translated("import.messagesFailed"), `a@example.com`)
	mustNotContain(t, res, `role="button"`)
	if !strings.Contains(renderToString(t, ImportResult(3, 0, "Work", "a@example.com")), "3 ") ||
		strings.Contains(renderToString(t, ImportResult(3, 0, "Work", "a@example.com")), translated("import.messagesFailed")) {
		t.Error("failed count must only render when failed > 0")
	}
}

func TestQuotaRefusedPageCard(t *testing.T) {
	out := renderToString(t, QuotaRefusedPage("Over quota", "a@example.com"))
	mustContain(t, out, `class="page-head"`, `class="card"`, `Over quota`, `href="/mail/INBOX"`, translated("quota.title"))
}

func TestAddressVerifyPageCardAndHooks(t *testing.T) {
	addrs := []UserAddressInfo{
		{Address: "pending@example.com", PendingVerification: true},
		{Address: "new@example.com"},
		{Address: "ok@example.com", CanSend: true, Verified: true},
	}
	out := renderToString(t, AddressVerifyPage(addrs, "a@example.com", "", ""))
	mustContain(t, out,
		sidebarOpenAside, `class="page-head"`, `card-body flush`, `class="data-table"`,
		`action="/settings/addresses/pending@example.com/verify-submit"`, `name="code"`,
		`action="/settings/addresses/new@example.com/verify-request"`,
		`action="/settings/addresses"`, `name="address"`, translated("settings.sendAsAddresses"))
	mustNotContain(t, out, `admin-table`, `settings-card`, `login-card`, `<html lang="en" data-theme="auto"`)

	empty := renderToString(t, AddressVerifyPage(nil, "a@example.com", "", ""))
	mustContain(t, empty, translated("settings.noSendAsAddresses"))
	mustNotContain(t, empty, `data-table`, `card-body flush`)
}

func TestSourcePageCardAndCopyHook(t *testing.T) {
	src := MessageSourceDetail{UID: 4, Mailbox: "INBOX", Subject: "Subj", Source: "Received: <x>\nBody", Truncated: true, TotalSize: 5000, ShownSize: 1000}
	out := renderToString(t, MessageSourceFullPage(src, "a@example.com"))
	mustContain(t, out, `class="page-head"`, `class="banner warn"`, `class="card source-card"`,
		sidebarOpenAside, `href="/mail/INBOX/4/export"`, `Received: &lt;x&gt;`)
	// The copy handler reads previousElementSibling: the button must follow the <pre> directly.
	if !strings.Contains(out, "</pre>\n\t\t\t\t\t\t<button") && !strings.Contains(out, "</pre><button") {
		i := strings.Index(out, "</pre>")
		if i < 0 || !strings.HasPrefix(strings.TrimSpace(out[i+len("</pre>"):]), `<button type="button" class="btn-copy" data-copy-previous="true"`) {
			t.Error("copy button must be the element right after <pre>")
		}
	}
	banner := out[strings.Index(out, `class="banner warn"`):]
	if i := strings.Index(banner, "</div>"); i < 0 || !strings.Contains(banner[:i], "<svg") {
		t.Error("truncation banner must carry the alert icon")
	}
	mustNotContain(t, renderToString(t, MessageSourceFullPage(MessageSourceDetail{Mailbox: "INBOX", Source: "x"}, "a@example.com")), `banner warn`)
}

func TestEmojiReplacementsRenderIcons(t *testing.T) {
	for name, c := range map[string]templ.Component{
		"empty state": EmptyState("t", "s"),
	} {
		out := renderToString(t, c)
		if !strings.Contains(out, `<svg`) || strings.Contains(out, "&#") {
			t.Errorf("%s: want an svg and no entity, got %s", name, out)
		}
	}
	out := renderToString(t, RichEditorField("body", "", "compose"))
	for _, msg := range scanTemplForEmoji("richeditor.html", []byte(out)) {
		t.Errorf("rendered editor contains an emoji: %s", msg)
	}
	mustNotContain(t, out, "&#")
	mustContain(t, out, translated("editor.linkShort"), translated("editor.imageShort"),
		fmt.Sprintf(`aria-label="%s"`, translated("editor.insertLink")))
}

// The pagination links of a search escape the query, so "a&b=c" stays one value.
func TestSearchPaginationEscapesQuery(t *testing.T) {
	results := []MessageSummary{{UID: 1, Mailbox: "INBOX", Subject: "s"}}
	out := renderToString(t, SearchPage("a&b=c d", results, 1, 3, len(results), false, nil, false))
	mustContain(t, out, `href="/search?q=a%26b%3Dc+d&amp;page=2"`)
}
