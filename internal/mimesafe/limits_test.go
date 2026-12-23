package mimesafe

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jhillyerd/enmime/v2"
	"github.com/jhillyerd/enmime/v2/mediatype"
)

const hostileTop = "From: sender@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n"

// hiddenMessages are messages whose structure enmime follows and Check does not
// see. body is the real structure, delimited by "b0" at the top.
var hiddenMessages = map[string]func(body string) string{
	"encoded word boundary": func(body string) string {
		return hostileTop + "Content-Type: multipart/mixed; boundary=\"=?utf-8?q?b0?=\"\r\n\r\n--=?utf-8?q?b0?=--\r\n" + body
	},
	"terminator of a boundary in another header": func(body string) string {
		return "X-Note: boundary=zz\r\n" + hostileTop + "Content-Type: multipart/mixed; boundary=b0\r\n\r\n--zz--\r\n" + body
	},
	"continued boundary beside a plain one": func(body string) string {
		return hostileTop + "Content-Type: multipart/mixed; boundary=zz; =?utf-8?q?boundary=2A0?==b0\r\n\r\n--zz--\r\n" + body
	},
	"separator in a quoted boundary": func(body string) string {
		return hostileTop + "Content-Type: multipart/mixed; boundary=\"b0;\"\r\n\r\n--b0--\r\n" + strings.ReplaceAll(body, "--b0\r\n", "--b0;\r\n")
	},
}

// unclosed is a chain of levels nested multiparts, none closed, below "b0".
func unclosed(levels int) string {
	var b strings.Builder
	for i := range levels - 1 {
		fmt.Fprintf(&b, "--b%d\r\nContent-Type: multipart/mixed; boundary=b%d\r\n\r\n", i, i+1)
	}
	fmt.Fprintf(&b, "--b%d\r\nContent-Type: text/plain\r\n\r\nleaf\r\n", levels-1)
	return b.String()
}

func flat(parts int) string {
	return strings.Repeat("--b0\r\nContent-Type: text/plain\r\n\r\nx\r\n", parts) + "--b0--\r\n"
}

// wantRefused parses raw and requires a prompt headers-only envelope.
func wantRefused(t *testing.T, raw []byte) {
	t.Helper()
	type result struct {
		env      *enmime.Envelope
		degraded bool
		err      error
	}
	done := make(chan result, 1)
	go func() {
		env, degraded, err := ReadEnvelope(raw)
		done <- result{env, degraded, err}
	}()
	select {
	case r := <-done:
		if r.err != nil || !r.degraded {
			t.Fatalf("degraded = %v, err = %v; want a degraded envelope", r.degraded, r.err)
		}
		if got := r.env.GetHeader("From"); got != "sender@example.com" {
			t.Errorf("From = %q", got)
		}
		if r.env.Text != "" || len(r.env.Attachments) != 0 {
			t.Error("degraded envelope has a body")
		}
	case <-time.After(time.Minute):
		t.Fatal("ReadEnvelope is still parsing after a minute")
	}
}

// TestLimitsHoldWhereCheckIsBlind is the reason limits.go exists. Each message
// passes Check, so only the limits inside the parse can refuse it.
func TestLimitsHoldWhereCheckIsBlind(t *testing.T) {
	bodies := map[string]string{
		"deep":                    unclosed(45),
		"one level over":          unclosed(MaxDepth + 1),
		"deep, then an outer end": unclosed(45) + "--b0--\r\n",
		"flat":                    flat(MaxParts + 1),
	}
	for name, hide := range hiddenMessages {
		for shape, body := range bodies {
			t.Run(name+"/"+shape, func(t *testing.T) {
				raw := []byte(hide(body))
				if depth, parts, err := Check(raw); err != nil {
					t.Fatalf("Check = %d, %d, %v; the message no longer gets past it", depth, parts, err)
				}
				wantRefused(t, raw)
			})
		}
		t.Run(name+"/within the limits", func(t *testing.T) {
			env, degraded, err := ReadEnvelope([]byte(hide(unclosed(MaxDepth))))
			if err != nil || degraded || !strings.Contains(env.Text, "leaf") {
				t.Fatalf("degraded = %v, err = %v", degraded, err)
			}
			if depth, _ := enmimeShape(env.Root); depth != MaxDepth {
				t.Errorf("enmime built depth %d, want %d", depth, MaxDepth)
			}
		})
	}
}

// TestLimitsHoldOnContinuedBoundary repeats at every level a header that Check
// reads as having no boundary at all.
func TestLimitsHoldOnContinuedBoundary(t *testing.T) {
	chain := func(levels int) []byte {
		return []byte(hostileTop + "Content-Type: multipart/mixed; boundary=b0\r\n\r\n" +
			strings.ReplaceAll(unclosed(levels), "Content-Type: multipart/mixed; boundary=", "Content-Type:boundary*0="))
	}
	if _, _, err := Check(chain(45)); err != nil {
		t.Fatalf("Check: %v; the message no longer gets past it", err)
	}
	wantRefused(t, chain(45))
	wantRefused(t, chain(MaxDepth+1))
	root, err := readParts(chain(MaxDepth))
	if err != nil {
		t.Fatal(err)
	}
	if depth, _ := enmimeShape(root); depth != MaxDepth {
		t.Errorf("enmime built depth %d, want %d", depth, MaxDepth)
	}
}

// TestLimiterSeesEnmimeRecursion guards the one thing limiter.depth assumes about
// enmime: siblings are not nested. If its recursion could not be seen, every
// level would count as nested and this ordinary message would be refused.
func TestLimiterSeesEnmimeRecursion(t *testing.T) {
	var b strings.Builder
	b.WriteString(hostileTop + "Content-Type: multipart/mixed; boundary=b0\r\n\r\n")
	for i := range 3 * MaxDepth {
		fmt.Fprintf(&b, "--b0\r\nContent-Type: multipart/alternative; boundary=\"a%d;\"\r\n\r\n--a%d;\r\nContent-Type: text/plain\r\n\r\nx\r\n--a%d;--\r\n", i, i, i)
	}
	b.WriteString("--b0--\r\n")
	root, err := readParts([]byte(b.String()))
	if err != nil {
		t.Fatalf("readParts: %v", err)
	}
	if depth, parts := enmimeShape(root); depth != 2 || parts != 6*MaxDepth {
		t.Errorf("tree = %d/%d", depth, parts)
	}
}

// TestLimiterWithoutRecursionRefusesMore covers the fallback of limiter.depth:
// called from outside enmime it finds no parseParts, and counts every level.
func TestLimiterWithoutRecursionRefusesMore(t *testing.T) {
	l := &limiter{}
	for i := range MaxDepth {
		if _, _, _, err := l.parseMediaType("multipart/mixed; boundary=b"); err != nil {
			t.Fatalf("level %d: %v", i+1, err)
		}
	}
	if _, _, _, err := l.parseMediaType("multipart/mixed; boundary=b"); !errors.Is(err, ErrTooComplex) {
		t.Fatalf("err = %v, want ErrTooComplex", err)
	}
	if _, _, _, err := l.parseMediaType("text/plain"); !errors.Is(err, ErrTooComplex) {
		t.Errorf("a later value: err = %v, want the limit to stick", err)
	}
}

// longMediaType returns a value of n bytes that enmime parses in quadratic time.
func longMediaType(prefix string, n int) string {
	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, ";x%d", i)
	}
	return b.String()[:n]
}

func TestMediaTypeLength(t *testing.T) {
	part := func(header string) string {
		return hostileTop + "Content-Type: multipart/mixed; boundary=b0\r\n\r\n--b0\r\n" + header + "\r\n\r\nx\r\n--b0--\r\n"
	}
	const huge = 4 << 20
	tests := map[string]string{
		"top Content-Type":         hostileTop + "Content-Type: " + longMediaType("text/plain", huge) + "\r\n\r\nx",
		"top Content-Disposition":  hostileTop + "Content-Disposition: " + longMediaType("inline", huge) + "\r\n\r\nx",
		"part Content-Type":        part("Content-Type: " + longMediaType("text/plain", huge)),
		"part Content-Disposition": part("Content-Type: text/plain\r\nContent-Disposition: " + longMediaType("inline", huge)),
		"many long ones": hostileTop + "Content-Type: multipart/mixed; boundary=b0\r\n\r\n" +
			strings.Repeat("--b0\r\nContent-Type: "+longMediaType("text/plain", maxMediaTypeLen)+"\r\n\r\nx\r\n", MaxParts-1) + "--b0--\r\n",
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) { wantRefused(t, []byte(raw)) })
	}

	t.Run("at the limit", func(t *testing.T) {
		env, degraded, err := ReadEnvelope([]byte(part("Content-Type: " + longMediaType("text/plain", maxMediaTypeLen))))
		if err != nil || degraded || !strings.Contains(env.Text, "x") {
			t.Errorf("degraded = %v, err = %v", degraded, err)
		}
	})
}

// TestHeaderEnvelopeBoundsMediaType: IMAP ENVELOPE reads headers without Check.
func TestHeaderEnvelopeBoundsMediaType(t *testing.T) {
	raw := []byte(hostileTop + "Content-Disposition: " + longMediaType("inline", 4<<20) + "\r\n\r\nx")
	done := make(chan error, 1)
	go func() { _, err := ReadHeaderEnvelope(raw); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Minute):
		t.Fatal("still parsing after a minute")
	}
}

// TestLimitedParseMatchesEnmime: under the limits, the callback changes nothing.
func TestLimitedParseMatchesEnmime(t *testing.T) {
	for _, value := range []string{
		"", "text/plain", "multipart/mixed; boundary=\"a b;c\"", "BoundArY=x", "application/pdf; name==?utf-8?q?a?=",
		"multipart/", "text/html;iso-8859-1", "multi part/mixed; boundary=b", "application/x; name=\"a\"b\"",
	} {
		m1, p1, i1, e1 := mediatype.Parse(value)
		m2, p2, i2, e2 := (&limiter{}).parseMediaType(value)
		if m1 != m2 || fmt.Sprint(p1, i1) != fmt.Sprint(p2, i2) || (e1 == nil) != (e2 == nil) {
			t.Errorf("%q: %q %v %v %v, want %q %v %v %v", value, m2, p2, i2, e2, m1, p1, i1, e1)
		}
	}
}
