package mimesafe

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// wantCheap parses raw and fails when it takes long or allocates much more than
// the message is worth. The bounds are loose: what they catch costs many times more.
// The time allows for the race detector on a loaded machine, where the deepest
// message takes some 15 seconds instead of one; each further level doubles that.
func wantCheap(t *testing.T, raw string, maxAlloc uint64, wantDegraded bool) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	_, degraded, err := ReadEnvelope([]byte(raw))
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if err != nil || degraded != wantDegraded {
		t.Errorf("degraded = %v, err = %v", degraded, err)
	}
	if elapsed > time.Minute {
		t.Errorf("took %v for %d KB", elapsed, len(raw)>>10)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > maxAlloc {
		t.Errorf("allocated %d MB for %d KB", got>>20, len(raw)>>10)
	}
}

func TestReadEnvelopeCostIsBounded(t *testing.T) {
	htmlTop := hostileTop + "Content-Type: text/html; charset=utf-8\r\n\r\n"
	multi := hostileTop + "Content-Type: multipart/mixed; boundary=b0\r\n\r\n"
	var bold strings.Builder
	for i := range 480 {
		fmt.Fprintf(&bold, "<b a=%d>", i)
	}
	// A chain as deep and with boundaries as long as the limits allow.
	pad := strings.Repeat("q", maxBoundaryLen-3)
	var chain strings.Builder
	name := func(i int) string {
		if i == 0 {
			return "b0"
		}
		return fmt.Sprintf("L%02d", i) + pad
	}
	for i := range MaxDepth - 1 {
		fmt.Fprintf(&chain, "--%s\r\nContent-Type: multipart/mixed; boundary=%s\r\n\r\n", name(i), name(i+1))
	}
	fmt.Fprintf(&chain, "--%s\r\nContent-Type: text/plain\r\n\r\n%s\r\n", name(MaxDepth-1), strings.Repeat("\na", 200))

	tests := []struct {
		name     string
		raw      string
		maxAlloc uint64
		degraded bool
	}{
		{"open formatting before many paragraphs", htmlTop + "<p>" + bold.String() + strings.Repeat("<p>x", 30000), 64 << 20, false},
		{"text below deep formatting", htmlTop + strings.Repeat("<b>", 500) + strings.Repeat("a", 1<<20), 64 << 20, false},
		{"line ends below deep quoting", htmlTop + strings.Repeat("<blockquote>", 500) + strings.Repeat("<br>x", 100000), 64 << 20, false},
		{"base64 that is not", hostileTop + "Content-Transfer-Encoding: base64\r\n\r\n" + strings.Repeat("!", 2<<20), 64 << 20, true},
		{"base64 that is not, in a part", multi + "--b0\r\nContent-Type: application/x\r\nContent-Transfer-Encoding: BASE64\r\n\r\n" +
			strings.Repeat("!", 2<<20) + "\r\n--b0--\r\n", 64 << 20, true},
		{"deep chains at every limit", multi + strings.Repeat(chain.String(), 95) + "--b0--\r\n", 1 << 30, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { wantCheap(t, tt.raw, tt.maxAlloc, tt.degraded) })
	}
}

// Characters that are not base64 count only inside base64 parts, and a damaged
// attachment does not cost the reader the message.
func TestBadBase64IsCountedPerPart(t *testing.T) {
	msg := func(text, attachment string) []byte {
		return []byte(hostileTop + "Content-Type: multipart/mixed; boundary=b0\r\n\r\n--b0\r\nContent-Type: text/plain\r\n\r\n" + text +
			"\r\n--b0\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\n" + attachment + "\r\n--b0--\r\n")
	}
	for name, raw := range map[string][]byte{
		"punctuation in the text": msg(strings.Repeat("-!- ", maxBadBase64), "QUJD"),
		"damaged attachment":      msg("hello", "QU"+strings.Repeat("!", 1000)+"JD"),
	} {
		env, degraded, err := ReadEnvelope(raw)
		if err != nil || degraded || len(env.Attachments) != 1 || string(env.Attachments[0].Content) != "ABC" {
			t.Errorf("%s: degraded = %v, err = %v", name, degraded, err)
		}
	}
}

// A link that happens to hold boundary= is not a boundary.
func TestLongLinkDoesNotDegrade(t *testing.T) {
	link := "List-Unsubscribe: <https://x.example/u?boundary=" + strings.Repeat("a", 1000) + ">\r\n"
	for _, ct := range []string{"text/plain\r\n\r\nhello", "multipart/mixed; boundary=b0\r\n\r\n--b0\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b0--\r\n"} {
		env, degraded, err := ReadEnvelope([]byte(hostileTop + link + "Content-Type: " + ct))
		if err != nil || degraded || !strings.Contains(env.Text, "hello") {
			t.Errorf("%.20q: degraded = %v, err = %v", ct, degraded, err)
		}
	}
}

func TestHTMLToText(t *testing.T) {
	tests := []struct{ name, html, want string }{
		{"paragraphs", "<html><head><title>T</title><style>p{}</style><body><p>One\n two</p><p>Three</p>", "One two\n\nThree"},
		{"head never closed", "<head><meta charset=utf-8><body>Hi", "Hi"},
		{"inline tags join", "<b>He</b>llo <i>you</i>", "Hello you"},
		{"line breaks", "a<br>b<br><br><br>c", "a\nb\n\nc"},
		{"link", `See <a href="https://x.example/">our site</a>.`, "See our site ( https://x.example/ )."},
		{"mail link", `<a href="mailto:a@b.c">Write</a>`, "Write ( a@b.c )"},
		{"image link", `<a href="/x"><img src=y alt="Logo"></a>`, "Logo ( /x )"},
		{"list", "<ul><li>One</li><li>Two</li></ul>", "* One\n* Two"},
		{"quote", "<p>Hi</p><blockquote>a<br>b</blockquote>c", "Hi\n\n> a\n> b\n\nc"},
		{"pre", "<pre>a\n  b</pre>", "a\n  b"},
		{"table", "<table><tr><td>a<td>b<tr><td>c</table>", "a b\nc"},
		{"entities", "a &amp; b&nbsp;c", "a & b\u00a0c"},
		{"script", "a<script>alert('<p>')</script>b", "ab"},
		{"only markup", "<p><br></p>", ""},
	}
	for _, tt := range tests {
		if got := htmlToText(tt.html); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
