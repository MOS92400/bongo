package templates

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/i18n"
)

func init() { i18n.Init("en") }

func renderRows(t *testing.T, msgs []MessageSummary, mailbox string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := MessageRows(msgs, mailbox, nil).Render(context.Background(), &buf); err != nil {
		t.Fatalf("render MessageRows: %v", err)
	}
	return buf.String()
}

func renderContent(t *testing.T, mailbox string, counts ListCounts, msgs []MessageSummary) string {
	t.Helper()
	var buf bytes.Buffer
	if err := MailboxContent(mailbox, nil, counts, msgs, 1, 1, "", false, "", "").Render(context.Background(), &buf); err != nil {
		t.Fatalf("render MailboxContent: %v", err)
	}
	return buf.String()
}

func baseMsg() MessageSummary {
	return MessageSummary{UID: 42, From: "Ann", Subject: "Quarterly plan", Date: time.Now(), Seen: true}
}

func TestMessageRowPreview(t *testing.T) {
	tests := []struct {
		name    string
		preview string
		want    []string
		absent  []string
	}{
		{"shown", "Let us meet on Thursday", []string{`class="msg-preview"`, "Let us meet on Thursday"}, nil},
		{"escaped", "<b>x</b>", []string{"&lt;b&gt;x&lt;/b&gt;"}, []string{"<b>x</b>"}},
		{"empty omits the line", "", nil, []string{"msg-preview"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := baseMsg()
			m.Preview = tc.preview
			out := renderRows(t, []MessageSummary{m}, "INBOX")
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in %s", w, out)
				}
			}
			for _, a := range tc.absent {
				if strings.Contains(out, a) {
					t.Errorf("unexpected %q in %s", a, out)
				}
			}
		})
	}
}

func TestMessageRowPaperclipOnlyWithAttachments(t *testing.T) {
	for _, has := range []bool{true, false} {
		m := baseMsg()
		m.HasAttachments = has
		out := renderRows(t, []MessageSummary{m}, "INBOX")
		got := strings.Contains(out, `class="msg-attach"`)
		if got != has {
			t.Errorf("HasAttachments=%v: paperclip present=%v", has, got)
		}
		if has && (!strings.Contains(out, "<svg") || strings.Contains(out, "mail.hasAttachments")) {
			t.Errorf("paperclip should render an icon and a translated label: %s", out)
		}
	}
}

func TestMessageRowThreadCountPill(t *testing.T) {
	tests := []struct {
		count int
		want  bool
	}{{0, false}, {1, false}, {2, true}, {7, true}}
	for _, tc := range tests {
		m := baseMsg()
		m.ThreadCount = tc.count
		m.ThreadRoot = "root9"
		out := renderRows(t, []MessageSummary{m}, "INBOX")
		if got := strings.Contains(out, `class="msg-thread-count"`); got != tc.want {
			t.Errorf("ThreadCount=%d: pill present=%v, want %v", tc.count, got, tc.want)
		}
		if got := strings.Contains(out, `id="thread-root9"`); got != tc.want {
			t.Errorf("ThreadCount=%d: thread container present=%v, want %v", tc.count, got, tc.want)
		}
		if tc.want && !strings.Contains(out, `hx-target="#thread-root9"`) {
			t.Errorf("thread pill lost its hx-target: %s", out)
		}
	}
}

func TestMessageRowTagPills(t *testing.T) {
	m := baseMsg()
	m.Tags = []TagDot{{Name: "Work", ColourIndex: 2}, {Name: "Home", ColourIndex: 5}}
	m.OverflowTags = 4
	out := renderRows(t, []MessageSummary{m}, "INBOX")
	for _, want := range []string{
		"Work", "Home", "tag-palette-bg-2", "tag-palette-bg-5", `class="msg-tags"`, "+4",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "mail.moreTags") {
		t.Errorf("overflow label is an untranslated key: %s", out)
	}
	if strings.Contains(out, `class="tag-dots" aria-hidden`) {
		t.Errorf("tag names must not be hidden from assistive tech")
	}

	m.Tags, m.OverflowTags = nil, 0
	if out := renderRows(t, []MessageSummary{m}, "INBOX"); strings.Contains(out, "msg-tags") {
		t.Errorf("untagged message rendered a tag line: %s", out)
	}
}

func TestMessageRowKeepsHooks(t *testing.T) {
	m := baseMsg()
	m.Seen = false
	m.ThreadCount = 2
	m.ThreadRoot = "r1"
	out := renderRows(t, []MessageSummary{m}, "INBOX")
	for _, want := range []string{
		`id="msg-42"`, `class="msg-row msg-row-grid unread"`, `role="listitem"`, `data-uid="42"`, `data-pane-url="/mail/INBOX/42?pane=1"`,
		`data-message-link="true"`, `hx-post="/mail/INBOX/42/flags"`, `hx-swap="outerHTML"`,
		`x-on:contextmenu`, `x-on:touchstart`, `class="msg-check"`, `id="thread-r1"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing hook %q in %s", want, out)
		}
	}
}

func TestMailboxHeaderCounts(t *testing.T) {
	out := renderContent(t, "INBOX", ListCounts{Unread: 3, Total: 7}, []MessageSummary{baseMsg()})
	if !strings.Contains(out, "3 unread") || !strings.Contains(out, "7 total") {
		t.Errorf("header counts missing: %s", out)
	}
	if strings.Contains(out, "mailbox.unreadCount") || strings.Contains(out, "mailbox.totalCount") {
		t.Errorf("count labels are untranslated keys")
	}
	swapped := renderContent(t, "INBOX", ListCounts{Unread: 7, Total: 3}, nil)
	if strings.Contains(swapped, "3 unread") || !strings.Contains(swapped, "7 unread") || !strings.Contains(swapped, "3 total") {
		t.Errorf("unread and total must not be interchangeable: %s", swapped)
	}
}

func TestMailboxContentKeepsStructure(t *testing.T) {
	out := renderContent(t, "INBOX", ListCounts{1, 2}, []MessageSummary{baseMsg()})
	for _, want := range []string{
		`id="message-list"`, `id="reading-pane"`, `class="mail-layout"`, `class="message-list-pane"`,
		`x-data="messageList"`, `data-mailbox="INBOX"`, `x-bind:class="{'mail-view-panes': layoutMode !== 'list'}"`, `x-on:click="setLayout('list')"`, `x-on:click="setLayout('two-pane')"`,
		`x-on:click="setLayout('three-pane')"`, `hx-get="/mail/INBOX"`, `hx-target="#main-content"`,
		`class="bulk-toolbar"`, `x-data="spamScan" data-mailbox="INBOX"`, `class="page-info"`, "1 of 1",
		`<h1`, `INBOX`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "&#9776;") || strings.Contains(out, "&#9707;") || strings.Contains(out, "&#9701;") {
		t.Errorf("layout toggle still uses text glyphs")
	}
	if strings.Count(out, `class="layout-opt`) != 3 {
		t.Errorf("want three layout options")
	}
}

func TestEmptyReadingPane(t *testing.T) {
	out := renderContent(t, "INBOX", ListCounts{}, nil)
	i := strings.Index(out, `id="reading-pane"`)
	if i < 0 {
		t.Fatal("no reading pane")
	}
	pane := out[i:]
	for _, want := range []string{`class="reading-empty"`, "Select a message", "<svg"} {
		if !strings.Contains(pane, want) {
			t.Errorf("empty reading pane missing %q", want)
		}
	}
	if strings.Contains(pane, "mail.selectAMessage") || strings.Contains(pane, "mail.readingKeyboardHint") {
		t.Errorf("empty reading pane shows raw i18n keys")
	}
}

func TestInfiniteScrollSentinelUnchanged(t *testing.T) {
	var buf bytes.Buffer
	if err := InfiniteScrollSentinel("INBOX", 2, "").Render(context.Background(), &buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "msg-row-grid") {
		t.Errorf("sentinel must not take the message grid")
	}
	// In the pane modes the list scrolls inside its own pane, where htmx's
	// "revealed" (window scroll) never fires; "intersect" works in both.
	if !strings.Contains(buf.String(), `hx-trigger="intersect once"`) {
		t.Errorf("sentinel must load the next page on intersect: %s", buf.String())
	}
}

func TestMessageRowsRealMailboxAttribute(t *testing.T) {
	tests := []struct {
		name, list, summaryMailbox, want string
	}{
		{"virtual view row in Archive", "starred", "Archive", `data-real-mailbox="Archive"`},
		{"virtual view row in INBOX", "starred", "INBOX", `data-real-mailbox="INBOX"`},
		{"empty falls back to the list mailbox", "INBOX", "", `data-real-mailbox="INBOX"`},
		{"name is attribute-escaped", "starred", `A"><b>`, `data-real-mailbox="A&#34;&gt;&lt;b&gt;"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := renderRows(t, []MessageSummary{{UID: 7, Subject: "s", Mailbox: tt.summaryMailbox}}, tt.list)
			if !strings.Contains(out, tt.want) {
				t.Errorf("missing %s in %s", tt.want, out)
			}
		})
	}
}

// TestVirtualMailboxRowsNameTheRealMailbox renders a row of each virtual
// mailbox for a Sent message. Every action URL and the message link must name
// Sent, and the selection key must pair the UID with Sent: UIDs are only
// unique within one mailbox, so "all-mail" plus a UID could mean an INBOX
// message with the same UID.
func TestVirtualMailboxRowsNameTheRealMailbox(t *testing.T) {
	for _, list := range []string{"all-mail", "unread", "starred"} {
		t.Run(list, func(t *testing.T) {
			out := renderRows(t, []MessageSummary{{UID: 1, Subject: "s", Mailbox: "Sent", ThreadRoot: "root", ThreadCount: 2}}, list)
			for _, want := range []string{
				`data-sel-key="1:Sent"`,
				`hx-post="/mail/Sent/1/flags"`,
				`href="/mail/Sent/1"`,
				`hx-get="/mail/Sent/thread/root"`,
			} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %s in %s", want, out)
				}
			}
			if strings.Contains(out, "/mail/"+list+"/") {
				t.Errorf("a row action names the virtual mailbox %s: %s", list, out)
			}
		})
	}
	// A folder keeps keying by UID and acting on itself.
	out := renderRows(t, []MessageSummary{{UID: 1, Subject: "s", Mailbox: "Sent"}}, "Sent")
	if strings.Contains(out, "data-sel-key") {
		t.Errorf("a folder row carries data-sel-key: %s", out)
	}
}

// TestTagViewRowsNameTheRealMailbox is the tag view's copy of the virtual
// mailbox test: a Sent row in "tag:work" names Sent in its actions and pairs
// its UID with Sent, and no action names "tag:work".
func TestTagViewRowsNameTheRealMailbox(t *testing.T) {
	out := renderRows(t, []MessageSummary{{UID: 1, Subject: "s", Mailbox: "Sent", ThreadRoot: "root", ThreadCount: 2}}, "tag:work")
	for _, want := range []string{
		`data-sel-key="1:Sent"`,
		`hx-post="/mail/Sent/1/flags"`,
		`href="/mail/Sent/1"`,
		`hx-get="/mail/Sent/thread/root"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
	if strings.Contains(out, "/mail/tag:work/") || strings.Contains(out, "/mail/tag%3Awork/") {
		t.Errorf("a row action names the tag view: %s", out)
	}
}

func TestViewBulkURL(t *testing.T) {
	tests := []struct{ list, want string }{
		{"tag:work", "/mail/tag/work/bulk"},
		{"tag:a b/c", "/mail/tag/a%20b%2Fc/bulk"},
		{"INBOX", ""},
		{"all-mail", ""},
		{"tags", ""},
	}
	for _, tt := range tests {
		if got := viewBulkURL(tt.list, nil); got != tt.want {
			t.Errorf("viewBulkURL(%q) = %q, want %q", tt.list, got, tt.want)
		}
	}
}

func TestPaginationJoinsQueryBase(t *testing.T) {
	tests := []struct{ base, want string }{
		{"/search?q=abc", "/search?q=abc&page=2"},
		{"/contacts", "/contacts?page=2"},
		{"/mail/view/to-me?unread=1", "/mail/view/to-me?unread=1&page=2"},
	}
	for _, tc := range tests {
		var buf bytes.Buffer
		if err := Pagination(1, 3, tc.base).Render(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		out := strings.ReplaceAll(buf.String(), "&amp;", "&")
		if !strings.Contains(out, `href="`+tc.want+`"`) || !strings.Contains(out, `hx-get="`+tc.want+`"`) {
			t.Errorf("base %q: want %q in %s", tc.base, tc.want, out)
		}
	}
}
