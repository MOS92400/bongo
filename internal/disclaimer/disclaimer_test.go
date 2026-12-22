package disclaimer

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/jhillyerd/enmime/v2"

	"github.com/bongo-project/bongo/internal/mimesafe"
)

var dtext = Text{Plain: "Confidential: for the addressee only.", HTML: "<p>Confidential: <b>for the addressee only</b>.</p>"}

func crlf(s string) []byte { return []byte(strings.ReplaceAll(s, "\n", "\r\n")) }

func parse(t *testing.T, raw []byte) *enmime.Envelope {
	t.Helper()
	env, err := enmime.ReadEnvelope(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("output does not parse: %v\n%s", err, raw)
	}
	return env
}

func nonText(env *enmime.Envelope) []*enmime.Part {
	var out []*enmime.Part
	out = append(out, env.Attachments...)
	out = append(out, env.Inlines...)
	return append(out, env.OtherParts...)
}

func applied(t *testing.T, in []byte) ([]byte, *enmime.Envelope) {
	t.Helper()
	out, res := Apply(in, dtext, "example.org")
	if !res.Applied {
		t.Fatalf("not applied: %q\n%s", res.Reason, in)
	}
	if !bytes.HasPrefix(out, []byte("X-Bongo-Disclaimer: example.org")) {
		t.Fatalf("marker missing:\n%s", out)
	}
	return out, parse(t, out)
}

const hdr = "From: a@example.org\nTo: b@x.test\nSubject: hi\nMIME-Version: 1.0\n"

func TestPlainEncodings(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("Hello base64 world\n"))
	tests := []struct {
		name, in, want string
	}{
		{"7bit", hdr + "Content-Type: text/plain; charset=us-ascii\nContent-Transfer-Encoding: 7bit\n\nHello 7bit\n", "Hello 7bit"},
		{"no headers", hdr + "\nHello default\n", "Hello default"},
		{"qp", hdr + "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\nCaf=C3=A9 au lait=\n s\n", "Café au lait s"},
		{"base64", hdr + "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64\n\n" + b64 + "\n", "Hello base64 world"},
		{"latin1", hdr + "Content-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: 8bit\n\nCaf\xe9\n", "Café"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, eol := range []string{"\n", "\r\n"} {
				in := []byte(strings.ReplaceAll(tt.in, "\n", eol))
				out, env := applied(t, in)
				if !strings.Contains(env.Text, tt.want) || !strings.Contains(env.Text, dtext.Plain) {
					t.Fatalf("text = %q", env.Text)
				}
				if eol == "\n" && bytes.Contains(out, []byte("\r")) {
					t.Fatalf("LF message gained CR:\n%q", out)
				}
				if eol == "\r\n" && bytes.Contains(bytes.ReplaceAll(out, []byte("\r\n"), nil), []byte("\n")) {
					t.Fatalf("CRLF message gained bare LF:\n%q", out)
				}
				for _, l := range bytes.Split(out, []byte(eol)) {
					if len(l) > 998 {
						t.Fatalf("line too long")
					}
				}
				out2, res := Apply(out, dtext, "example.org")
				if res.Applied || res.Reason != ReasonMarked || !bytes.Equal(out2, out) {
					t.Fatalf("second pass: %+v", res)
				}
				again, _ := Apply(in, dtext, "example.org")
				if !bytes.Equal(again, out) {
					t.Fatal("not deterministic")
				}
			}
		})
	}
}

func TestUnknownCharsetFallsBackToPart(t *testing.T) {
	in := crlf(hdr + "Content-Type: text/plain; charset=x-no-such-charset\n\nbody\n")
	out, env := applied(t, in)
	if !strings.Contains(env.Text, dtext.Plain) || !bytes.Contains(out, []byte("body")) {
		t.Fatalf("out:\n%s", out)
	}
	if !strings.HasPrefix(env.GetHeader("Content-Type"), "multipart/mixed") {
		t.Fatalf("content type %q", env.GetHeader("Content-Type"))
	}
}

func TestHTMLInsertion(t *testing.T) {
	tests := []struct {
		name, html, check string
	}{
		{"upper body", "<html><BODY><p>Hi</p></BODY></html>", "</div></BODY>"},
		{"no body", "<p>Hi</p>", `<div class="bongo-disclaimer">`},
		{"two bodies", "<body>a</body><body>b</body>", "b<div"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := crlf(hdr + "Content-Type: text/html; charset=utf-8\n\n" + tt.html + "\n")
			out, env := applied(t, in)
			if !strings.Contains(env.HTML, "for the addressee only") {
				t.Fatalf("html %q", env.HTML)
			}
			dec := strings.ReplaceAll(strings.ReplaceAll(string(out), "=\r\n", ""), "=3D", "=")
			if !strings.Contains(dec, tt.check) {
				t.Fatalf("want %q in\n%s", tt.check, dec)
			}
		})
	}
}

func TestAlternativeBothParts(t *testing.T) {
	in := crlf(hdr + `Content-Type: multipart/alternative; boundary="b1"

--b1
Content-Type: text/plain; charset=utf-8

plain body
--b1
Content-Type: text/html; charset=utf-8

<html><body><p>html body</p></body></html>
--b1--
`)
	_, env := applied(t, in)
	if !strings.Contains(env.Text, dtext.Plain) || !strings.Contains(env.HTML, "addressee only") {
		t.Fatalf("text=%q html=%q", env.Text, env.HTML)
	}
}

func TestMixedKeepsAttachmentsVerbatim(t *testing.T) {
	att := "Content-Type: text/plain; name=\"notes.txt\"\nContent-Disposition: attachment; filename=\"notes.txt\"\n\nattached text\n"
	pdf := base64.StdEncoding.EncodeToString([]byte("%PDF-1.4 fake"))
	in := crlf(hdr + `Content-Type: multipart/mixed; boundary="m1"

preamble
--m1
Content-Type: text/plain; charset=utf-8

the body
--m1
` + att + `--m1
Content-Type: application/pdf; name="a.pdf"
Content-Transfer-Encoding: base64

` + pdf + `
--m1--
epilogue
`)
	out, env := applied(t, in)
	if !strings.Contains(env.Text, dtext.Plain) {
		t.Fatalf("text %q", env.Text)
	}
	for _, keep := range []string{string(crlf(att)), pdf, "preamble", "epilogue"} {
		if !bytes.Contains(out, []byte(keep)) {
			t.Fatalf("lost %q", keep)
		}
	}
	if len(nonText(env)) != 2 {
		t.Fatalf("attachments = %d", len(nonText(env)))
	}
	for _, a := range nonText(env) {
		if bytes.Contains(a.Content, []byte("Confidential")) {
			t.Fatal("attachment changed")
		}
	}
}

func TestRelatedRootAndForwarded(t *testing.T) {
	in := crlf(hdr + `Content-Type: multipart/mixed; boundary="m1"

--m1
Content-Type: multipart/related; boundary="r1"; type="text/html"; start="<root@x>"

--r1
Content-Type: image/png
Content-ID: <img@x>
Content-Transfer-Encoding: base64

iVBORw0KGgo=
--r1
Content-Type: text/html; charset=utf-8
Content-ID: <root@x>

<body>root</body>
--r1--
--m1
Content-Type: message/rfc822

From: c@x.test
Content-Type: text/plain

forwarded body
--m1--
`)
	out, env := applied(t, in)
	if !strings.Contains(env.HTML, "addressee only") {
		t.Fatalf("html %q", env.HTML)
	}
	if !bytes.Contains(out, crlf("From: c@x.test\nContent-Type: text/plain\n\nforwarded body\n")) {
		t.Fatalf("forwarded message changed:\n%s", out)
	}
	dec := strings.ReplaceAll(string(out), "=\r\n", "")
	if strings.Count(dec, "addressee only") != 1 {
		t.Fatalf("applied %d times", strings.Count(dec, "addressee only"))
	}
}

func TestNoTextPart(t *testing.T) {
	pdf := base64.StdEncoding.EncodeToString([]byte("%PDF-1.4 fake"))
	tests := []struct{ name, in string }{
		{"single pdf", hdr + "Content-Type: application/pdf; name=\"a.pdf\"\nContent-Disposition: attachment; filename=\"a.pdf\"\nContent-Transfer-Encoding: base64\n\n" + pdf + "\n"},
		{"mixed attachments only", hdr + "Content-Type: multipart/mixed; boundary=\"m1\"\n\n--m1\nContent-Type: application/pdf\nContent-Transfer-Encoding: base64\n\n" + pdf + "\n--m1--\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, env := applied(t, crlf(tt.in))
			if !strings.Contains(env.Text, dtext.Plain) {
				t.Fatalf("text %q\n%s", env.Text, out)
			}
			if n := nonText(env); len(n) != 1 || !bytes.Equal(n[0].Content, []byte("%PDF-1.4 fake")) {
				t.Fatalf("attachments %+v", n)
			}
			if strings.Count(string(out), "MIME-Version") != 1 {
				t.Fatalf("MIME-Version count:\n%s", out)
			}
		})
	}
}

func TestLeftUntouched(t *testing.T) {
	tests := []struct{ name, in, reason string }{
		{"signed", hdr + "Content-Type: multipart/signed; boundary=\"s\"; protocol=\"application/pgp-signature\"\n\n--s\nContent-Type: text/plain\n\nbody\n--s\nContent-Type: application/pgp-signature\n\nsig\n--s--\n", ReasonSigned},
		{"pkcs7 signature", hdr + "Content-Type: application/pkcs7-mime; smime-type=signed-data\nContent-Transfer-Encoding: base64\n\nAAAA\n", ReasonSigned},
		{"pkcs7 enveloped", hdr + "Content-Type: application/x-pkcs7-mime; smime-type=enveloped-data\nContent-Transfer-Encoding: base64\n\nAAAA\n", ReasonEncrypted},
		{"encrypted", hdr + "Content-Type: multipart/encrypted; boundary=\"e\"; protocol=\"application/pgp-encrypted\"\n\n--e\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n--e--\n", ReasonEncrypted},
		{"inline pgp", hdr + "Content-Type: text/plain\n\n-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nhi\n", ReasonInlinePGP},
		{"missing closing boundary", hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: text/plain\n\nbody\n", ReasonUnparseable},
		{"same domain marker", "X-Bongo-Disclaimer: EXAMPLE.org\n" + hdr + "Content-Type: text/plain\n\nbody\n", ReasonMarked},
		{"folded marker", "X-Bongo-Disclaimer:\n example.org\n" + hdr + "Content-Type: text/plain\n\nbody\n", ReasonMarked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := crlf(tt.in)
			out, res := Apply(in, dtext, "example.org")
			if res.Applied || res.Reason != tt.reason || !bytes.Equal(out, in) {
				t.Fatalf("res=%+v changed=%v", res, !bytes.Equal(out, in))
			}
		})
	}
}

func TestOtherDomainMarkerDoesNotStop(t *testing.T) {
	in := crlf("X-Bongo-Disclaimer: other.test\n" + hdr + "Content-Type: text/plain\n\nbody\n")
	out, _ := applied(t, in)
	if !bytes.Contains(out, []byte("X-Bongo-Disclaimer: other.test")) {
		t.Fatal("old marker lost")
	}
}

func TestOnlyOneTextVariant(t *testing.T) {
	in := crlf(hdr + `Content-Type: multipart/alternative; boundary="b"

--b
Content-Type: text/plain

p
--b
Content-Type: text/html

<p>h</p>
--b--
`)
	out, res := Apply(in, Text{Plain: "only plain"}, "example.org")
	if !res.Applied {
		t.Fatal(res.Reason)
	}
	env := parse(t, out)
	if !strings.Contains(env.Text, "only plain") || !strings.Contains(env.HTML, "only plain") {
		t.Fatalf("t=%q h=%q", env.Text, env.HTML)
	}
}

func TestEmptyDisclaimerAndDepth(t *testing.T) {
	in := crlf(hdr + "Content-Type: text/plain\n\nbody\n")
	if out, res := Apply(in, Text{}, "example.org"); res.Applied || !bytes.Equal(out, in) {
		t.Fatal("empty text applied")
	}
	var b strings.Builder
	b.WriteString(hdr)
	for i := range 40 {
		bd := "b" + strings.Repeat("x", i)
		b.WriteString("Content-Type: multipart/mixed; boundary=\"" + bd + "\"\n\n--" + bd + "\n")
	}
	b.WriteString("Content-Type: text/plain\n\nbody\n")
	for i := 39; i >= 0; i-- {
		b.WriteString("--b" + strings.Repeat("x", i) + "--\n")
	}
	if _, res := Apply(crlf(b.String()), dtext, "example.org"); res.Applied || res.Reason != ReasonUnparseable {
		t.Fatalf("deep: %+v", res)
	}
}

func TestLinearTime(t *testing.T) {
	mk := func(lines int) []byte {
		var b strings.Builder
		b.WriteString(hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: text/plain\n\n")
		for range lines {
			b.WriteString("a line of body text that is fairly ordinary\n")
		}
		b.WriteString("--m--\n")
		return crlf(b.String())
	}
	run := func(n int) time.Duration {
		in := mk(n)
		best := time.Hour
		for range 3 {
			s := time.Now()
			Apply(in, dtext, "example.org")
			best = min(best, time.Since(s))
		}
		return best
	}
	small, large := run(5000), run(80000)
	if large > small*100 {
		t.Fatalf("16x input grew %v -> %v", small, large)
	}
}

func TestLinearTimeHeaders(t *testing.T) {
	foldedPart := func(n int) []byte {
		var b strings.Builder
		b.WriteString(hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: text/plain\n\nbody\n--m\nContent-Type: application/octet-stream\nX-Long: a\n")
		for range n {
			b.WriteString(" b\n")
		}
		b.WriteString("\nzz\n--m--\n")
		return crlf(b.String())
	}
	manyParts := func(n int) []byte {
		var b strings.Builder
		b.WriteString(hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: text/plain\n\nbody\n")
		for range n {
			b.WriteString("--m\nContent-Type: text/plain\nContent-Disposition: attachment\n\nx\n")
		}
		b.WriteString("--m--\n")
		return crlf(b.String())
	}
	run := func(in []byte) time.Duration {
		best := time.Hour
		for range 3 {
			s := time.Now()
			Apply(in, dtext, "example.org")
			best = min(best, time.Since(s))
		}
		return best
	}
	// Oversized folded header blocks are refused outright and cheaply.
	if _, res := Apply(foldedPart(200000), dtext, "example.org"); res.Applied || res.Reason != ReasonUnparseable {
		t.Fatalf("oversized part header: %+v", res)
	}
	// Large but allowed header blocks scale linearly.
	small, large := run(foldedPart(1000)), run(foldedPart(15000))
	if large > small*100 {
		t.Fatalf("folded header grew %v -> %v", small, large)
	}
	small, large = run(manyParts(100)), run(manyParts(mimesafe.MaxParts-5))
	if large > small*(time.Duration(mimesafe.MaxParts)/10) && large > time.Second {
		t.Fatalf("many parts grew %v -> %v", small, large)
	}
}

func TestLeadingWhitespaceIdempotent(t *testing.T) {
	in := []byte(" 0")
	out, _ := Apply(in, dtext, "example.org")
	out2, _ := Apply(out, dtext, "example.org")
	if !bytes.Equal(out, out2) {
		t.Fatalf("not idempotent: %q vs %q", out, out2)
	}
}

func TestFlowedParamsDropped(t *testing.T) {
	in := crlf(hdr + "Content-Type: text/plain; charset=utf-8; format=flowed; delsp=yes\n\nhello \nworld\n")
	out, res := Apply(in, dtext, "example.org")
	if !res.Applied {
		t.Fatalf("not applied: %+v", res)
	}
	if bytes.Contains(bytes.ToLower(out), []byte("format=flowed")) || bytes.Contains(bytes.ToLower(out), []byte("delsp")) {
		t.Fatalf("flowed parameters kept: %q", out)
	}
}

func TestNoHeaderSeparator(t *testing.T) {
	tests := []struct{ name, in string }{
		{"top level", hdr + "Content-Type: text/plain"},
		{"top level with line end", hdr + "Content-Type: text/plain\n"},
		{"top level no fields", "just some words"},
		{"first child of mixed", hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: text/plain\n--m\nContent-Type: application/pdf\n\nx\n--m--\n"},
		{"empty first child", hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\n--m\nContent-Type: application/pdf\n\nx\n--m--\n"},
		{"alternative child", hdr + "Content-Type: multipart/alternative; boundary=\"a\"\n\n--a\nContent-Type: text/plain\n\nplain\n--a\nContent-Type: text/html\n--a--\n"},
		{"nested", hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: multipart/alternative; boundary=\"a\"\n\n--a\nContent-Type: text/plain; charset=utf-8\n--a--\n--m--\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, eol := range []string{"\n", "\r\n"} {
				in := []byte(strings.ReplaceAll(tt.in, "\n", eol))
				out, res := Apply(in, dtext, "example.org")
				if res.Applied || res.Reason != ReasonUnparseable || !bytes.Equal(out, in) {
					t.Fatalf("res=%+v\n%q", res, out)
				}
				out2, _ := Apply(out, dtext, "example.org")
				if !bytes.Equal(out2, out) {
					t.Fatalf("not idempotent: %q", out2)
				}
			}
		})
	}
}

func TestNoHeaderSeparatorOffChain(t *testing.T) {
	// A part off the body chain is copied unchanged, separator or not.
	att := "--m\nContent-Type: application/pdf\n--m--\n"
	in := crlf(hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: text/plain\n\nbody\n" + att)
	out, env := applied(t, in)
	if !strings.Contains(env.Text, dtext.Plain) || !bytes.Contains(out, crlf(att)) {
		t.Fatalf("out:\n%s", out)
	}
	if out2, res := Apply(out, dtext, "example.org"); res.Reason != ReasonMarked || !bytes.Equal(out2, out) {
		t.Fatalf("second pass: %+v", res)
	}
}

func TestContentTypeNameIsAttachment(t *testing.T) {
	part := "Content-Type: text/plain; name=x.txt\n\nfile contents\n"
	in := crlf(hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\n" + part + "--m--\n")
	out, env := applied(t, in)
	if !bytes.Contains(out, crlf(part+"--m")) {
		t.Fatalf("named part changed:\n%s", out)
	}
	if strings.Count(env.Text, dtext.Plain) != 1 {
		t.Fatalf("text = %q", env.Text)
	}
	// An inline disposition keeps a named part in the body chain.
	in = crlf(hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: text/plain; name=x.txt\nContent-Disposition: inline\n\nbody text\n--m--\n")
	out, _ = applied(t, in)
	if bytes.Contains(out, crlf("\nbody text\n--m")) {
		t.Fatalf("inline named part not rewritten:\n%s", out)
	}
}

func TestHTMLMetaCharsetRewritten(t *testing.T) {
	body := "<html><head>\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=ISO-8859-1\">\n<meta charset='iso-8859-1'>\n<meta charset=iso-8859-1>\n</head><body><p>Caf\xe9</p><p>charset=iso-8859-1 in the text</p></body></html>\n"
	in := crlf(hdr + "Content-Type: text/html; charset=iso-8859-1\nContent-Transfer-Encoding: 8bit\n\n" + body)
	_, env := applied(t, in)
	head, rest, ok := strings.Cut(env.HTML, "<body>")
	if !ok {
		t.Fatalf("html %q", env.HTML)
	}
	if strings.Contains(strings.ToLower(head), "iso-8859-1") {
		t.Fatalf("old charset kept in head: %q", head)
	}
	for _, want := range []string{`charset=utf-8">`, `charset='utf-8'>`, `charset=utf-8>`} {
		if !strings.Contains(head, want) {
			t.Fatalf("want %q in %q", want, head)
		}
	}
	if !strings.Contains(rest, "Café") || !strings.Contains(rest, "charset=iso-8859-1 in the text") {
		t.Fatalf("body changed: %q", rest)
	}
}

func TestMetaCharsetLinear(t *testing.T) {
	mk := func(n int) string {
		return strings.Repeat(`<meta name="x" content="y; charset charset charset">`, n) + "<meta charset"
	}
	run := func(s string) time.Duration {
		best := time.Hour
		for range 5 {
			st := time.Now()
			for range 20 {
				fixMetaCharset(s)
			}
			best = min(best, time.Since(st))
		}
		return best
	}
	n := metaScanLimit / 4 / 60
	small, large := run(mk(n)), run(mk(4*n))
	if large > small*10 {
		t.Fatalf("4x head grew %v -> %v", small, large)
	}
	if got := fixMetaCharset(strings.Repeat("x", metaScanLimit) + "<meta charset=latin1>"); strings.Contains(got, "utf-8") {
		t.Fatal("scan passed its bound")
	}
}

func FuzzApply(f *testing.F) {
	f.Add([]byte(hdr + "Content-Type: text/plain\n\nbody\n"))
	f.Add(crlf(hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: text/html; charset=iso-8859-1\n\n<meta charset=iso-8859-1>x\n--m--\n"))
	f.Add([]byte(hdr + "Content-Type: multipart/mixed; boundary=\"m\"\n\n--m\nContent-Type: text/plain\n--m--\n"))
	f.Add([]byte(" 0"))
	f.Fuzz(func(t *testing.T, in []byte) {
		out, res := Apply(in, dtext, "example.org")
		if !res.Applied && !bytes.Equal(out, in) {
			t.Fatal("unchanged result differs from input")
		}
		if again, _ := Apply(in, dtext, "example.org"); !bytes.Equal(again, out) {
			t.Fatal("not deterministic")
		}
		out2, res2 := Apply(out, dtext, "example.org")
		if !bytes.Equal(out2, out) {
			t.Fatalf("not idempotent (%+v, %+v):\n%q\n%q", res, res2, out, out2)
		}
	})
}
