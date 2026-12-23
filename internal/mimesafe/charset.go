// Character sets. A part that declares a character set its bytes fit is decoded
// with it; enmime guesses only for a part with no declared set, or a declared
// one that cannot be right (docs/design/mail.md). Guessing costs far more than
// decoding, and a confident guess can be wrong.
//
// enmime's option to guess or not belongs to the parser, not to a part, so a
// message is parsed trusting its labels and, only when some part does not fit,
// parsed once more with guessing on; just the parts that did not fit are taken
// from the second parse.

package mimesafe

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jhillyerd/enmime/v2"
	"github.com/jhillyerd/enmime/v2/mediatype"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/htmlindex"
)

// trustLabels makes enmime decode a part with the character set it declares.
var trustLabels = enmime.DisableCharacterDetection(true)

// trustingParser reads header blocks and builds envelopes from parsed parts. It
// is not written after this and its methods take the Parser by value, so it is
// safe to share. It must not parse a body: only readParts applies the limits.
var trustingParser = enmime.NewParser(trustLabels, enmime.DisableTextConversion(true),
	enmime.MaxStoredPartErrors(maxPartErrors), enmime.SetCustomParseMediaType(parseBoundedMediaType))

// parseFull parses a message, at most twice whatever it holds; reparsed reports
// the second parse. An error that wraps ErrTooComplex means it is over a limit.
func parseFull(raw []byte) (env *enmime.Envelope, reparsed bool, err error) {
	if err := checkBase64(raw); err != nil {
		return nil, false, err
	}
	root, err := readParts(raw, trustLabels)
	if errors.Is(err, ErrTooComplex) {
		return nil, false, err
	}
	if err != nil {
		// Some decoding errors are fatal to the whole parse (bad utf-7 is one)
		// and a confident guess gets past them.
		if root, err = readParts(raw); err != nil {
			return nil, true, err
		}
		env, err = buildEnvelope(root)
		return env, true, err
	}
	if marked := misfitParts(root, nil); len(marked) > 0 {
		reparsed = true
		// Should the guessing parse fail, the trusted tree still stands.
		if other, gerr := readParts(raw); gerr == nil {
			if sameShape(root, other) {
				graft(root, other, marked)
			} else {
				root = other
			}
		}
	}
	// Text and HTML are copied out of the parts here, so parts are replaced first.
	env, err = buildEnvelope(root)
	return env, reparsed, err
}

// buildEnvelope collects the text, HTML and attachments of parsed parts. The text
// of a message with only HTML comes from htmlToText, not from enmime's conversion.
func buildEnvelope(root *enmime.Part) (*enmime.Envelope, error) {
	env, err := trustingParser.EnvelopeFromPart(root)
	if err != nil {
		return nil, fmt.Errorf("mimesafe: build envelope: %w", err)
	}
	if env.Text == "" && env.HTML != "" {
		env.Text = htmlToText(env.HTML)
	}
	if err := env.GatherNestedErrors(); err != nil {
		return nil, fmt.Errorf("mimesafe: gather part errors: %w", err)
	}
	return env, nil
}

// misfitParts adds to marked every part under and including p whose declared
// character set does not fit its bytes. readParts has bounded the depth.
func misfitParts(p *enmime.Part, marked map[*enmime.Part]bool) map[*enmime.Part]bool {
	if misfit(p) {
		if marked == nil {
			marked = map[*enmime.Part]bool{}
		}
		marked[p] = true
	}
	for c := p.FirstChild; c != nil; c = c.NextSibling {
		marked = misfitParts(c, marked)
	}
	return marked
}

// misfit reports whether p is a text part that enmime converted from a declared
// character set which cannot have been the right one.
func misfit(p *enmime.Part) bool {
	if p.FirstChild != nil || !strings.HasPrefix(p.ContentType, "text/") {
		return false
	}
	// enmime converts no text behind a transfer encoding it does not know, so
	// guessing would change nothing.
	switch strings.ToLower(p.Header.Get("Content-Transfer-Encoding")) {
	case "", "7bit", "8bit", "binary", "quoted-printable", "base64":
	default:
		return false
	}
	return !contentFits(p.Charset, p.Content, unknownCharset(p)) && declaresCharset(p)
}

// unknownCharset reports whether enmime had no decoder for the part's character
// set and passed the bytes through. It is read from the warning, which names the
// set, because enmime does not export its table.
func unknownCharset(p *enmime.Part) bool {
	for _, e := range p.Errors {
		if e.Name == enmime.ErrorCharsetConversion &&
			strings.HasPrefix(e.Detail, fmt.Sprintf("failed to get reader for charset %q:", p.Charset)) {
			return true
		}
	}
	return false
}

// declaresCharset reports whether p.Charset came from the message. For a part
// with no charset parameter it holds enmime's own guess, or nothing. A message
// with no Content-Type header at all is us-ascii by RFC 2045, and enmime gives it
// that label.
func declaresCharset(p *enmime.Part) bool {
	ct := p.Header.Get("Content-Type")
	if ct == "" {
		return p.Parent == nil
	}
	_, params, _, err := mediatype.Parse(ct)
	return err == nil && params["charset"] != ""
}

// contentFits reports whether content, the bytes of a text part after conversion
// from charset to UTF-8, is consistent with that label. unknown means there was
// no decoder and content is as sent. The names are those enmime accepts.
func contentFits(charset string, content []byte, unknown bool) bool {
	switch name := strings.ToLower(charset); {
	case unknown:
		return isASCII(content)
	// ESC starts ISO-2022-JP, which is 7-bit and often sent as us-ascii.
	case name == "us-ascii" || name == "ascii" || name == "ansi_x3.4-1968" || name == "iso646-us":
		return isASCII(content) && bytes.IndexByte(content, 0x1b) < 0
	case name == "utf-8" || name == "utf8" || name == "utf8mb4" || name == "unicode-1-1-utf-8":
		return utf8.Valid(content)
	default:
		// A byte the set does not define decodes to U+FFFD. C1 controls are not
		// text: they are what Windows punctuation labelled iso-8859-x becomes.
		if bytes.IndexFunc(content, func(r rune) bool {
			return r == utf8.RuneError || (r >= 0x80 && r <= 0x9f && r != 0x85)
		}) >= 0 {
			return false
		}
		set := singleByteSet(name)
		return set == nil || !sentAsUTF8(content, set)
	}
}

// singleByteSet returns the table of a single-byte set, and nil for any other
// set. The Western sets are listed by every name enmime knows them by, because
// htmlindex reads iso-8859-1 as windows-1252; it has the rest.
func singleByteSet(name string) *charmap.Charmap {
	switch name {
	case "iso-8859-1", "iso8859-1", "iso8859_1", "iso88591", "iso_8859-1", "iso_8859-1:1987":
		return charmap.ISO8859_1
	case "iso-8859-15", "iso8859-15", "iso885915", "iso_8859-15", "csisolatin9", "l9", "8859-15", "8859_15":
		return charmap.ISO8859_15
	case "windows-1252", "cp1252", "x-cp1252", "cp819", "ibm819", "csisolatin1", "iso-ir-100", "l1", "latin1",
		"iso: western", "we8iso8859p1", "8859-1", "8859_1":
		return charmap.Windows1252
	}
	enc, err := htmlindex.Get(name)
	if err != nil {
		return nil
	}
	set, _ := enc.(*charmap.Charmap)
	return set
}

// sentAsUTF8 reports whether the bytes decoded with m into content were non-ASCII
// UTF-8. Nearly every byte means something in a single-byte set, so little else
// shows that UTF-8 was sent under its name, a common mistake of senders.
func sentAsUTF8(content []byte, m *charmap.Charmap) bool {
	if isASCII(content) {
		return false
	}
	sent := make([]byte, 0, len(content))
	for len(content) > 0 {
		r, n := utf8.DecodeRune(content)
		b, ok := m.EncodeRune(r)
		if !ok {
			return false
		}
		sent = append(sent, b)
		content = content[n:]
	}
	return utf8.Valid(sent)
}

func isASCII(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// sameShape reports whether two parses of one message built the same tree.
func sameShape(a, b *enmime.Part) bool {
	if a.PartID != b.PartID || a.ContentType != b.ContentType {
		return false
	}
	x, y := a.FirstChild, b.FirstChild
	for ; x != nil && y != nil; x, y = x.NextSibling, y.NextSibling {
		if !sameShape(x, y) {
			return false
		}
	}
	return x == nil && y == nil
}

// graft gives each marked part of dst the decoding of its counterpart in src.
// The trees must have the same shape.
func graft(dst, src *enmime.Part, marked map[*enmime.Part]bool) {
	if marked[dst] {
		dst.Content, dst.Charset, dst.OrigCharset, dst.Errors = src.Content, src.Charset, src.OrigCharset, src.Errors
	}
	for d, s := dst.FirstChild, src.FirstChild; d != nil; d, s = d.NextSibling, s.NextSibling {
		graft(d, s, marked)
	}
}
