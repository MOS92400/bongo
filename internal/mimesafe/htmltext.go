package mimesafe

import (
	"strings"

	"golang.org/x/net/html"
)

// maxQuotePrefix is the deepest quoting that htmlToText marks. Every line gets
// the marks, so the number bounds how far the text can outgrow the HTML.
const maxQuotePrefix = 8

// htmlToText derives the plain text of a message that has only HTML. It reads
// the tokens once and builds no tree, so its cost is linear in src. An HTML tree
// is not: the parser repeats every open <b> in every paragraph that follows, and
// a 20 KB message can become half a gigabyte of nodes.
func htmlToText(src string) string {
	var w textWriter
	var href string   // target of the open link
	var linkText bool // the open link has had text
	pre := 0
	z := html.NewTokenizer(strings.NewReader(src))
	raw := false // the next text is a script, a style sheet or the title
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return w.b.String()
		case html.TextToken:
			if !raw && w.text(z.Text(), pre > 0) {
				linkText = true
			}
			continue
		case html.CommentToken, html.DoctypeToken:
			continue
		}
		name, hasAttr := z.TagName()
		tag, open := string(name), tt != html.EndTagToken
		raw = tt == html.StartTagToken && (tag == "script" || tag == "style" || tag == "title")
		switch tag {
		case "a":
			if href != "" {
				w.space = true
				w.word("( " + href + " )")
			}
			href, linkText = "", false
			if open && hasAttr {
				href = strings.TrimPrefix(attribute(z, "href"), "mailto:")
			}
		case "img":
			if href != "" && !linkText && hasAttr {
				linkText = w.text([]byte(attribute(z, "alt")), false)
			}
		case "br":
			w.newlines++
		case "p", "ul", "ol", "table", "h1", "h2", "h3", "h4", "h5", "h6":
			w.block(2)
		case "pre":
			w.block(2)
			pre = max(0, pre+direction(open))
		case "blockquote":
			w.block(2)
			w.quote = max(0, w.quote+direction(open))
		case "li":
			w.block(1)
			if open {
				w.word("*")
				w.space = true
			}
		case "div", "tr", "hr", "dt", "dd", "section", "article", "header", "footer", "address":
			w.block(1)
		case "td", "th":
			w.space = true
		}
	}
}

func direction(open bool) int {
	if open {
		return 1
	}
	return -1
}

// attribute returns the value of the first attribute called name of the tag z is at.
func attribute(z *html.Tokenizer, name string) string {
	for {
		key, val, more := z.TagAttr()
		if string(key) == name {
			return strings.TrimSpace(string(val))
		}
		if !more {
			return ""
		}
	}
}

// textWriter collects text and holds back the white space between two pieces of
// it until the second one arrives.
type textWriter struct {
	b        strings.Builder
	newlines int // line ends owed, at most two of which are written
	space    bool
	quote    int
}

// block makes the next text start n line ends further on.
func (w *textWriter) block(n int) { w.newlines = max(w.newlines, n) }

// text writes t with its white space collapsed, or with its lines and spaces kept
// when pre is set. It reports whether t held anything but white space.
func (w *textWriter) text(t []byte, pre bool) (wrote bool) {
	start := -1
	for i, c := range t {
		switch c {
		case ' ', '\t', '\r', '\n', '\f':
			if start >= 0 {
				w.word(string(t[start:i]))
				start = -1
			}
			switch {
			case pre && c == '\n':
				w.newlines++
			case pre && c != '\r':
				w.word(string(c))
			default:
				w.space = true
			}
		default:
			if start < 0 {
				start, wrote = i, true
			}
		}
	}
	if start >= 0 {
		w.word(string(t[start:]))
	}
	return wrote
}

// word writes s after the white space owed.
func (w *textWriter) word(s string) {
	switch {
	case w.b.Len() == 0 || w.newlines > 0:
		if w.b.Len() > 0 {
			w.b.WriteString("\n\n"[:min(w.newlines, 2)])
		}
		for range min(w.quote, maxQuotePrefix) {
			w.b.WriteString("> ")
		}
	case w.space:
		w.b.WriteByte(' ')
	}
	w.newlines, w.space = 0, false
	w.b.WriteString(s)
}
