package mimesafe

import (
	"bytes"
	"encoding/base64"
	"mime/quotedprintable"
	"strings"
	"testing"

	"github.com/jhillyerd/enmime/v2"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

// Sample texts, each repeated past the 100 runes enmime needs before it will
// guess a character set.
var (
	// The guess reads this as ISO-8859-1 at confidence 98, which turns the euro
	// sign into the currency sign.
	euroFrench  = long("Le prix de la chambre est de 120 € par nuit et le petit déjeuner est à 12 € pour les clients de la maison. ")
	german      = long("Grüße aus Köln, wir würden uns über eine Rückmeldung zu den Änderungen sehr freuen. ")
	smartQuotes = long("He said “yes” – and the team’s plan for the next quarter is to ship the release. ")
	russian     = long("Здравствуйте, мы получили ваше письмо и ответим в ближайшее время. ")
	japaneseTxt = long("お世話になっております。ご連絡いただきありがとうございます。")
	simplified  = long("您好，我们已经收到您的邮件，会尽快给您回复。")
	traditional = long("您好，我們已經收到您的郵件，會盡快給您回覆。")
)

func long(s string) string {
	out := s
	for len([]rune(out)) < 130 {
		out += s
	}
	return strings.TrimRight(out, " ")
}

// encoded returns s in the given encoding.
func encoded(t testing.TB, e encoding.Encoding, s string) []byte {
	t.Helper()
	b, err := e.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return b
}

// textPart is a part's header block and body. An empty contentType writes no
// Content-Type header.
func textPart(contentType, cte string, body []byte) []byte {
	var b bytes.Buffer
	if contentType != "" {
		b.WriteString("Content-Type: " + contentType + "\r\n")
	}
	if cte != "" {
		b.WriteString("Content-Transfer-Encoding: " + cte + "\r\n")
	}
	b.WriteString("\r\n")
	switch cte {
	case "base64":
		enc := base64.StdEncoding.EncodeToString(body)
		for len(enc) > 76 {
			b.WriteString(enc[:76] + "\r\n")
			enc = enc[76:]
		}
		b.WriteString(enc)
	case "quoted-printable":
		w := quotedprintable.NewWriter(&b)
		_, _ = w.Write(body)
		_ = w.Close()
	default:
		b.Write(body)
	}
	return b.Bytes()
}

func message(contentType, cte string, body []byte) []byte {
	return append([]byte("From: a@example.com\r\nSubject: charset\r\n"), textPart(contentType, cte, body)...)
}

func mixed(parts ...[]byte) []byte {
	b := []byte("From: a@example.com\r\nSubject: mixed\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n")
	for _, p := range parts {
		b = append(append(append(b, "--XX\r\n"...), p...), "\r\n"...)
	}
	return append(b, "--XX--\r\n"...)
}

// guessed is what enmime makes of raw when it guesses every part, which is what
// every message got before declared character sets were trusted.
func guessed(t testing.TB, raw []byte) *enmime.Envelope {
	t.Helper()
	env, err := enmime.NewParser().ReadEnvelope(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("guessing parse: %v", err)
	}
	return env
}

func TestDeclaredCharsetIsTrusted(t *testing.T) {
	tests := []struct {
		name, charset string
		enc           encoding.Encoding
		text          string
	}{
		{"iso-8859-15 the guess reads as iso-8859-1", "iso-8859-15", charmap.ISO8859_15, euroFrench},
		{"iso-8859-1", "iso-8859-1", charmap.ISO8859_1, german},
		{"latin1 alias", "latin1", charmap.Windows1252, german},
		{"windows-1252", "windows-1252", charmap.Windows1252, smartQuotes},
		{"koi8-r", "koi8-r", charmap.KOI8R, russian},
		{"shift_jis", "shift_jis", japanese.ShiftJIS, japaneseTxt},
		{"gb2312", "gb2312", simplifiedchinese.GBK, simplified},
		{"big5", "big5", traditionalchinese.Big5, traditional},
		{"utf-8", "utf-8", encoding.Nop, german},
		{"utf-8 holding a replacement character", "UTF-8", encoding.Nop, long("a literal \ufffd stays as sent. ")},
		{"us-ascii", "us-ascii", encoding.Nop, long("plain words only. ")},
		{"salvaged charset=charset=utf-8", `"charset=utf-8"`, encoding.Nop, german},
		{"unknown charset, 7-bit", "x-no-such-set", encoding.Nop, long("plain words only. ")},
		{"short", "iso-8859-15", charmap.ISO8859_15, "12 € s'il vous plaît"},
	}
	for _, tt := range tests {
		for _, cte := range []string{"8bit", "base64", "quoted-printable"} {
			t.Run(tt.name+"/"+cte, func(t *testing.T) {
				body := []byte(tt.text)
				if tt.enc != encoding.Nop {
					body = encoded(t, tt.enc, tt.text)
				}
				env, reparsed, err := parseFull(message("text/plain; charset="+tt.charset, cte, body))
				if err != nil {
					t.Fatal(err)
				}
				if reparsed {
					t.Error("parsed a second time")
				}
				if env.Text != tt.text {
					t.Errorf("Text = %q, want %q", env.Text, tt.text)
				}
				if env.Root.OrigCharset != "" {
					t.Errorf("OrigCharset = %q: the set was guessed", env.Root.OrigCharset)
				}
			})
		}
	}
}

func TestGuessKeptWhenDeclaredSetCannotBeRight(t *testing.T) {
	latin1 := encoded(t, charmap.ISO8859_1, german)
	tests := []struct {
		name         string
		raw          []byte
		wantReparsed bool
		// want is the text where the right answer is known; empty means only
		// that the result is the guessing parser's.
		want string
	}{
		{"us-ascii with latin-1 bytes", message("text/plain; charset=us-ascii", "8bit", latin1), true, german},
		{"us-ascii with utf-8 bytes", message("text/plain; charset=US-ASCII", "8bit", []byte(german)), true, german},
		{"ascii alias", message("text/plain; charset=ascii", "base64", []byte(german)), true, german},
		{"ansi_x3.4-1968 alias", message("text/plain; charset=ANSI_X3.4-1968", "8bit", []byte(german)), true, german},
		{"iso646-us alias", message("text/plain; charset=iso646-us", "8bit", []byte(german)), true, german},
		{"no Content-Type at all", message("", "", []byte(german)), true, german},
		{"us-ascii iso-2022-jp", message("text/plain; charset=us-ascii", "7bit", encoded(t, japanese.ISO2022JP, japaneseTxt)), true, ""},
		{"utf-8 with invalid utf-8", message("text/plain; charset=utf-8", "8bit", latin1), true, german},
		{"utf8 alias with invalid utf-8", message("text/plain; charset=utf8", "quoted-printable", latin1), true, german},
		{"unknown charset with 8-bit bytes", message("text/plain; charset=x-no-such-set", "8bit", latin1), true, ""},
		{"salvaged unknown charset with 8-bit bytes", message(`text/plain; charset="charset=x-none"`, "8bit", latin1), true, ""},
		{"windows-1252 quotes labelled iso-8859-1", message("text/plain; charset=iso-8859-1", "8bit", encoded(t, charmap.Windows1252, smartQuotes)), true, smartQuotes},
		{"invalid shift_jis", message("text/plain; charset=shift_jis", "8bit", latin1), true, ""},
		{"utf-8 labelled iso-8859-1", message("text/plain; charset=iso-8859-1", "8bit", []byte(german)), true, german},
		{"utf-8 labelled ISO_8859-1", message("text/plain; charset=ISO_8859-1", "base64", []byte(german)), true, german},
		{"utf-8 labelled iso-8859-15", message("text/plain; charset=iso-8859-15", "quoted-printable", []byte(german)), true, german},
		{"utf-8 labelled windows-1252", message("text/plain; charset=windows-1252", "8bit", []byte(german)), true, german},
		{"utf-8 labelled cp1252", message("text/plain; charset=cp1252", "8bit", []byte(german)), true, german},
		{"utf-8 labelled latin1", message("text/plain; charset=latin1", "8bit", []byte(german)), true, german},
		{"utf-8 labelled koi8-r", message("text/plain; charset=koi8-r", "8bit", []byte(russian)), true, russian},
		{"utf-8 labelled windows-1251", message("text/plain; charset=windows-1251", "base64", []byte(russian)), true, russian},
		{"utf-8 labelled windows-1250", message("text/plain; charset=windows-1250", "8bit", []byte(german)), true, german},
		{"utf-8 labelled iso-8859-2", message("text/plain; charset=iso-8859-2", "8bit", []byte(german)), true, german},
		{"no charset is guessed in the first parse", message("text/plain", "8bit", latin1), false, german},
		// Too short to guess: the bytes stay invalid utf-8, and no label says so.
		{"no charset, too short to guess", message("text/plain", "8bit", []byte("K\xf6ln")), false, ""},
		{"unknown charset with utf-8 bytes", message("text/plain; charset=x-no-such-set", "8bit", []byte(german)), true, german},
		{"empty charset", message(`text/plain; charset=""`, "8bit", latin1), false, german},
		// enmime does not convert a part whose transfer encoding it does not know.
		{"unknown transfer encoding", message("text/plain; charset=us-ascii", "x-uuencode", latin1), false, ""},
		{"not a text part", mixed(textPart("application/octet-stream; charset=us-ascii", "8bit", latin1)), false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, reparsed, err := parseFull(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			if reparsed != tt.wantReparsed {
				t.Errorf("reparsed = %v, want %v", reparsed, tt.wantReparsed)
			}
			if tt.want != "" && env.Text != tt.want {
				t.Errorf("Text = %q, want %q", env.Text, tt.want)
			}
			if tt.wantReparsed {
				if got, want := env.Text, guessed(t, tt.raw).Text; got != want {
					t.Errorf("Text = %q, guessing parser %q", got, want)
				}
			}
		})
	}
}

// A message with a part that fits its label and one that does not: only the
// second is guessed, so it cannot bring wrong guesses back to its siblings.
func TestEachPartIsJudgedAlone(t *testing.T) {
	good := textPart("text/plain; charset=iso-8859-15", "8bit", encoded(t, charmap.ISO8859_15, euroFrench))
	bad := textPart("text/plain; charset=us-ascii", "8bit", encoded(t, charmap.ISO8859_1, german))
	badHTML := textPart("text/html; charset=utf-8", "8bit", encoded(t, charmap.ISO8859_1, "<p>"+german+"</p>"))
	nested := append([]byte("Content-Type: multipart/alternative; boundary=YY\r\n\r\n--YY\r\n"),
		append(append([]byte{}, bad...), "\r\n--YY\r\n"+string(badHTML)+"\r\n--YY--"...)...)

	for name, tt := range map[string]struct {
		raw  []byte
		text string
		html string
	}{
		"good first": {mixed(good, bad), euroFrench + "\n--\n" + german, ""},
		"bad first":  {mixed(bad, good), german + "\n--\n" + euroFrench, ""},
		"nested":     {mixed(good, nested), euroFrench + "\n--\n" + german, "<p>" + german + "</p>"},
	} {
		t.Run(name, func(t *testing.T) {
			env, reparsed, err := parseFull(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			if !reparsed {
				t.Error("reparsed = false")
			}
			if env.Text != tt.text {
				t.Errorf("Text = %q, want %q", env.Text, tt.text)
			}
			if env.HTML != tt.html {
				t.Errorf("HTML = %q, want %q", env.HTML, tt.html)
			}
		})
	}
}

// The errors enmime records per part are still gathered on the envelope, once
// each, and a part taken from the second parse brings its own.
func TestEnvelopeErrorsGatheredOnce(t *testing.T) {
	bad := textPart("text/html; charset=us-ascii", "8bit", encoded(t, charmap.ISO8859_1, "<p>"+german+"</p>"))
	for name, raw := range map[string][]byte{
		"one parse":  mixed(textPart("text/html; charset=utf-8", "8bit", []byte("<p>x</p>"))),
		"two parses": mixed(bad),
	} {
		t.Run(name, func(t *testing.T) {
			env, _, err := parseFull(raw)
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]int{}
			for _, e := range env.Errors {
				seen[e.Name+": "+e.Detail]++
			}
			if seen[enmime.ErrorPlainTextFromHTML+": Message did not contain a text/plain part"] != 1 {
				t.Errorf("errors = %v", seen)
			}
			guessedWarnings := 0
			for _, e := range env.Errors {
				if e.Name == enmime.ErrorCharsetDeclaration && strings.HasPrefix(e.Detail, `declared charset "us-ascii", detected`) {
					guessedWarnings++
				}
			}
			if want := map[string]int{"two parses": 1}[name]; guessedWarnings != want {
				t.Errorf("guess warnings = %d, want %d: %v", guessedWarnings, want, seen)
			}
			for k, n := range seen {
				if n != 1 {
					t.Errorf("%q recorded %d times", k, n)
				}
			}
		})
	}
}

// A utf-7 decoding error is fatal to the whole parse, and a confident guess used
// to get past it. Trusting the label must not make such a message unreadable.
func TestFatalTrustingParseFallsBackToGuessing(t *testing.T) {
	raw := mixed(textPart("text/plain; charset=utf-7", "8bit", encoded(t, charmap.ISO8859_1, german)))
	env, reparsed, err := parseFull(raw)
	if err != nil {
		t.Fatalf("parseFull: %v", err)
	}
	if !reparsed {
		t.Error("reparsed = false")
	}
	if env.Text != german {
		t.Errorf("Text = %q", env.Text)
	}
}

// Hostile shapes must neither degrade nor return nothing without an error. That
// they cost at most two parses follows from the shape of parseFull (one fallback
// or one repair parse, no loop); this test does not count them.
func TestHostileCharsetsAreParsed(t *testing.T) {
	latin1 := encoded(t, charmap.ISO8859_1, german)
	many := func(part []byte) []byte {
		parts := make([][]byte, MaxParts)
		for i := range parts {
			parts[i] = part
		}
		return mixed(parts...)
	}
	for name, raw := range map[string][]byte{
		"many misfit parts":  many(textPart("text/plain; charset=us-ascii", "8bit", []byte("\xe9"))),
		"many invalid utf-8": many(textPart("text/plain; charset=utf-8", "8bit", latin1[:64])),
		"many unknown":       many(textPart("text/plain; charset=nope", "8bit", []byte("\x80"))),
		"bad base64":         mixed([]byte("Content-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: base64\r\n\r\n6e !!*=\xff===6Q")),
		"bad utf-7":          many(textPart("text/plain; charset=utf-7", "8bit", []byte("+\xff\xff"))),
	} {
		t.Run(name, func(t *testing.T) {
			env, degraded, err := ReadEnvelope(raw)
			if degraded {
				t.Fatal("degraded")
			}
			if err == nil && env == nil {
				t.Fatal("nil envelope without error")
			}
		})
	}
}

// Over the limits nothing is parsed twice: the message is never given to enmime
// with its body.
func TestOverLimitIsNotReparsed(t *testing.T) {
	bad := textPart("text/plain; charset=us-ascii", "8bit", []byte("\xe9"))
	parts := make([][]byte, MaxParts+1)
	for i := range parts {
		parts[i] = bad
	}
	env, degraded, err := ReadEnvelope(mixed(parts...))
	if err != nil || !degraded || env.Text != "" {
		t.Fatalf("degraded = %v, err = %v", degraded, err)
	}
}

// The second parse replaces parts only between trees of the same shape.
func TestGraftRefusesDifferentShapes(t *testing.T) {
	read := func(raw []byte) *enmime.Part {
		p, err := enmime.ReadParts(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a := textPart("text/plain", "", []byte("a"))
	one, two := mixed(a), mixed(a, a)
	for name, other := range map[string][]byte{
		"more children": two,
		"other type":    mixed(textPart("text/html", "", []byte("a"))),
		"no children":   message("text/plain", "", []byte("a")),
	} {
		t.Run(name, func(t *testing.T) {
			dst := read(one)
			if sameShape(dst, read(other)) || sameShape(read(other), dst) {
				t.Error("sameShape = true")
			}
		})
	}
	if !sameShape(read(one), read(one)) {
		t.Error("sameShape of one message with itself = false")
	}
}

func TestContentFitsCharset(t *testing.T) {
	tests := []struct {
		name, charset, content string
		unknown, want          bool
	}{
		{"ascii", "us-ascii", "plain\r\n\ttext", false, true},
		{"ascii non-ascii", "us-ascii", "é", false, false},
		{"ascii escape", "us-ascii", "\x1b$B", false, false},
		{"escape elsewhere", "iso-8859-1", "\x1b[1m", false, true},
		{"utf-8 valid", "utf-8", "é\ufffd\u0093", false, true},
		{"utf-8 invalid", "UTF-8", "\xff", false, false},
		{"utf8mb4 invalid", "utf8mb4", "\xc3", false, false},
		{"unicode-1-1-utf-8 invalid", "unicode-1-1-utf-8", "\xc3", false, false},
		{"unknown 7-bit", "nope", "plain", true, true},
		{"unknown 8-bit", "nope", "é", true, false},
		{"replacement character", "shift_jis", "a\ufffd", false, false},
		{"C1 control", "iso-8859-1", "a\u0093b", false, false},
		{"C1 control low end", "iso-8859-7", "\u0080", false, false},
		{"C1 control high end", "iso-8859-2", "\u009f", false, false},
		{"next line", "iso-8859-1", "a\u0085b", false, true},
		{"no-break space", "iso-8859-1", "a\u00a0b", false, true},
		{"latin-1 text", "iso-8859-1", "Grüße", false, true},
		// The runes below are what utf-8 bytes look like after a Western decode.
		{"utf-8 read as latin-1", "iso-8859-1", "GrÃ¼n", false, false},
		{"utf-8 read as windows-1252", "windows-1252", "â‚¬", false, false},
		{"utf-8 read as iso-8859-15", "iso-8859-15", "Ã©", false, false},
		{"utf-8 read as iso-8859-2", "iso-8859-2", "GrĂźn", false, false},
		{"utf-8 read as an iso-8859-2 alias", "csisolatin2", "GrĂźn", false, false},
		{"utf-8 read as windows-1251", "windows-1251", "Р”Р°", false, false},
		{"utf-8 read as koi8-r", "koi8-r", "п■п╟", false, false},
		{"Russian in koi8-r", "koi8-r", "Привет", false, true},
		{"Polish in iso-8859-2", "iso-8859-2", "Zażółć", false, true},
		{"multi-byte set", "shift_jis", "日本", false, true},
		{"mixed latin-1 and utf-8", "iso-8859-1", "é Ã©", false, true},
		{"empty", "us-ascii", "", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := contentFits(tt.charset, []byte(tt.content), tt.unknown); got != tt.want {
				t.Errorf("contentFits(%q, %q, %v) = %v, want %v", tt.charset, tt.content, tt.unknown, got, tt.want)
			}
		})
	}
}

// FuzzParseFull feeds the two-parse path: it must not panic, whatever labels and
// bytes a message holds.
func FuzzParseFull(f *testing.F) {
	f.Add("us-ascii", "8bit", []byte("\xe9"))
	f.Add("utf-7", "8bit", []byte("+\xff"))
	f.Add("iso-8859-1", "base64", []byte("w6k="))
	f.Add("x-none", "quoted-printable", []byte("=C3=A9"))
	f.Fuzz(func(t *testing.T, charset, cte string, body []byte) {
		if len(body) > 1<<14 || len(charset)+len(cte) > 200 {
			return
		}
		part := textPart("text/plain; charset="+charset, "", body)
		html := append([]byte("Content-Type: text/html; charset="+charset+"\r\nContent-Transfer-Encoding: "+cte+"\r\n\r\n"), body...)
		env, _, err := ReadEnvelope(mixed(part, html))
		if err == nil && env == nil {
			t.Fatal("nil envelope without error")
		}
	})
}

// benchDeclared is an 8 KiB plain text message that declares us-ascii and is
// us-ascii: ordinary mail.
func benchDeclared(extra string) []byte {
	var b strings.Builder
	b.WriteString("From: Ann <ann@example.com>\r\nTo: bob@example.com\r\nSubject: load\r\n" +
		"Content-Type: text/plain; charset=us-ascii\r\n\r\n" + extra)
	for b.Len() < 8192 {
		b.WriteString("Greetings from Koeln, the quick brown fox jumps over the lazy dog.\r\n")
	}
	return []byte(b.String())
}

func BenchmarkEnvelopeDeclaredASCII(b *testing.B) {
	raw := benchDeclared("")
	for b.Loop() {
		if _, _, err := ReadEnvelope(raw); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkEnvelopeMislabelled is the two-parse path.
func BenchmarkEnvelopeMislabelled(b *testing.B) {
	raw := benchDeclared("K\xf6ln\r\n")
	for b.Loop() {
		if _, _, err := ReadEnvelope(raw); err != nil {
			b.Fatal(err)
		}
	}
}
