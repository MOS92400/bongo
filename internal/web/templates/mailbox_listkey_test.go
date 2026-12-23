package templates

import (
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// alpineAttrsOf returns every Alpine attribute in out as "name=value", in
// document order. The value is what the browser hands to Alpine: parsed out of
// the markup and entity-decoded.
func alpineAttrsOf(t *testing.T, out string) []string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(out))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var attrs []string
	walk(doc, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		for _, a := range n.Attr {
			if strings.HasPrefix(a.Key, "x-") || strings.HasPrefix(a.Key, ":") || strings.HasPrefix(a.Key, "@") {
				attrs = append(attrs, a.Key+"="+a.Val)
			}
		}
	})
	return attrs
}

// The list key of a message list is a folder name, and on /mail/{mailbox} it
// is whatever the URL says: the page renders for a name that is no folder at
// all. Alpine evaluates every x- attribute, so a key written into one lets a
// quote end the string literal and the rest run in the reader's session. The
// expressions must be the same constants whatever the key is, and the key must
// still arrive whole in data-mailbox, where the handlers and the spam scan
// read it.
func TestListKeyStaysOutOfAlpineExpressions(t *testing.T) {
	msgs := []MessageSummary{{UID: 7, Subject: "s", From: "a@b"}}
	render := func(key string) map[string]string {
		return map[string]string{
			"MailboxContent": renderToString(t, MailboxContent(key, nil, ListCounts{}, msgs, 1, 1, "", false, "", "")),
			"BulkToolbar":    renderToString(t, BulkToolbar(key, []string{"Work"})),
			"MessageRows":    renderToString(t, MessageRows(msgs, key, nil)),
		}
	}
	want := map[string]string{}
	for name, out := range render("Projects") {
		attrs := alpineAttrsOf(t, out)
		if len(attrs) == 0 {
			t.Fatalf("%s: no Alpine attributes found; the scan is not looking at anything", name)
		}
		want[name] = strings.Join(attrs, "\n")
		if strings.Contains(want[name], "Projects") {
			t.Errorf("%s: an Alpine attribute names the mailbox:\n%s", name, want[name])
		}
	}

	keys := []string{
		`a'+toggle(1)+toggle(2)+toggle(3)+bulkAction('INBOX','delete')+'b`,
		`it's`,
		`a\'b\`,
		`a"b`,
		"a`b${c}",
		`a[0]{b}(c)`,
		`a&#39;b`,
		`</div><script>x</script>`,
	}
	for _, key := range keys {
		outs := render(key)
		for name, out := range outs {
			if got := strings.Join(alpineAttrsOf(t, out), "\n"); got != want[name] {
				t.Errorf("%s(%q): the Alpine attributes depend on the list key:\n got %s\nwant %s", name, key, got, want[name])
			}
		}

		doc, err := html.Parse(strings.NewReader(outs["MailboxContent"]))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		carried := map[string]string{}
		walk(doc, func(n *html.Node) {
			if n.Type != html.ElementNode {
				return
			}
			m := attrMap(n)
			if v, ok := m["data-mailbox"]; ok && m["x-data"] != "" {
				carried[m["x-data"]] = v
			}
		})
		for _, component := range []string{"messageList", "spamScan"} {
			if got, ok := carried[component]; !ok || got != key {
				t.Errorf("x-data=%q carries data-mailbox %q (present: %v), want %q", component, got, ok, key)
			}
		}
	}
}
