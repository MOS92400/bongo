package mimesafe

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jhillyerd/enmime/v2"
)

// envelopeHeaders are the headers the IMAP ENVELOPE is built from.
var envelopeHeaders = []string{"Date", "Subject", "Message-Id", "In-Reply-To"}

// envelopeAddressHeaders are the address headers of the IMAP ENVELOPE.
var envelopeAddressHeaders = []string{"From", "Sender", "Reply-To", "To", "Cc", "Bcc"}

type addrResult struct {
	Addrs []string
	Err   bool
}

func addressesOf(env *enmime.Envelope, name string) addrResult {
	list, err := env.AddressList(name)
	out := addrResult{Err: err != nil}
	for _, a := range list {
		out.Addrs = append(out.Addrs, a.Name+" <"+a.Address+">")
	}
	return out
}

// TestReadHeaderEnvelopeMatchesFullParse checks that every value the IMAP
// ENVELOPE reads is the same whether the whole message or only its header is
// parsed.
func TestReadHeaderEnvelopeMatchesFullParse(t *testing.T) {
	cases := map[string]string{
		"latin1 body without charset": "From: Ann <ann@example.com>\r\nTo: bob@example.com\r\n" +
			"Subject: Hello\r\nDate: Mon, 7 Dec 2026 10:00:00 +0100\r\nMessage-Id: <a@example.com>\r\n\r\n" +
			"Gr\xfc\xdfe aus K\xf6ln, \xe7a va tr\xe8s bien.\r\n",
		"encoded words": "From: =?UTF-8?Q?J=C3=BCrgen_M=C3=BCller?= <j@example.de>\r\n" +
			"To: =?ISO-8859-1?B?Suly9G1l?= <jerome@example.fr>, plain@example.org\r\n" +
			"Cc: \"Quoted, Name\" <q@example.com>\r\n" +
			"Subject: =?UTF-8?B?w5xiZXJzaWNodA==?= und =?ISO-8859-1?Q?=C4nderung?=\r\n" +
			"In-Reply-To: <parent@example.com>\r\n\r\nbody\r\n",
		"raw utf-8 header": "From: Zoë <zoe@example.com>\r\nSubject: Café ☕\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n\r\nbody\r\n",
		"raw latin1 header with declared charset": "From: Ren\xe9 <rene@example.fr>\r\nSubject: R\xe9sum\xe9\r\n" +
			"Content-Type: text/plain; charset=iso-8859-1\r\n\r\nd\xe9j\xe0 vu\r\n",
		"folded headers": "From: Ann\r\n <ann@example.com>\r\nSubject: a long\r\n\tsubject line\r\n" +
			"To: one@example.com,\r\n two@example.com\r\n\r\nbody\r\n",
		"lf line endings": "From: ann@example.com\nSubject: lf only\nReply-To: r@example.com\nSender: s@example.com\n\nbody\n",
		"multipart": "From: ann@example.com\r\nSubject: parts\r\nMIME-Version: 1.0\r\n" +
			"Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\n" +
			"\xe9t\xe9\r\n--XX\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
			"AAEC\r\n--XX--\r\n",
		"header only, no blank line": "From: ann@example.com\r\nSubject: no body\r\n",
		"spaces inside angle brackets": "From: <a@exam ple.com>\r\nTo: <a @example.com>, <b@ example.com >\r\n" +
			"Cc: A <x@ex ample.com>, b@example.com\r\nReply-To: <a@example.com> <b@example.com>\r\n\r\nbody\r\n",
		"bad address list": "From: <<<broken\r\nTo: ok@example.com\r\nSubject: x\r\n\r\nbody\r\n",
		"bcc":              "From: a@example.com\r\nBcc: hidden@example.com\r\nSubject: b\r\n\r\nbody\r\n",
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "demo", "mail", "eml", "*.eml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no demo messages found")
	}
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- test fixture path from Glob
		if err != nil {
			t.Fatal(err)
		}
		cases[filepath.Base(f)] = string(raw)
	}

	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			full, _, ferr := ReadEnvelope([]byte(raw))
			head, herr := ReadHeaderEnvelope([]byte(raw))
			if (ferr != nil) != (herr != nil) {
				t.Fatalf("errors differ: full %v, header %v", ferr, herr)
			}
			if ferr != nil {
				return
			}
			for _, h := range envelopeHeaders {
				if got, want := head.GetHeader(h), full.GetHeader(h); got != want {
					t.Errorf("%s: header-only %q, full %q", h, got, want)
				}
			}
			for _, h := range envelopeAddressHeaders {
				if got, want := addressesOf(head, h), addressesOf(full, h); !reflect.DeepEqual(got, want) {
					t.Errorf("%s: header-only %+v, full %+v", h, got, want)
				}
			}
		})
	}
}

// TestReadHeaderEnvelopeSkipsBody checks that the body is never parsed.
func TestReadHeaderEnvelopeSkipsBody(t *testing.T) {
	raw := "From: ann@example.com\r\nSubject: s\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n" +
		"<p>secret body text</p>\r\n"
	env, err := ReadHeaderEnvelope([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(env.Text+env.HTML, "secret") {
		t.Fatalf("body was parsed: text %q html %q", env.Text, env.HTML)
	}
	if got := env.GetHeader("Subject"); got != "s" {
		t.Fatalf("Subject = %q", got)
	}
}

// benchMessage is an 8 KiB text message with no declared charset, the shape
// that makes a full parse guess one.
func benchMessage() []byte {
	var b strings.Builder
	b.WriteString("From: Ann <ann@example.com>\r\nTo: bob@example.com\r\nSubject: load\r\n\r\n")
	for b.Len() < 8192 {
		b.WriteString("Gr\xfc\xdfe aus K\xf6ln, the quick brown fox jumps over the lazy dog.\r\n")
	}
	return []byte(b.String())
}

func BenchmarkEnvelopeFullParse(b *testing.B) {
	raw := benchMessage()
	for b.Loop() {
		if _, _, err := ReadEnvelope(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEnvelopeHeaderOnly(b *testing.B) {
	raw := benchMessage()
	for b.Loop() {
		if _, err := ReadHeaderEnvelope(raw); err != nil {
			b.Fatal(err)
		}
	}
}
