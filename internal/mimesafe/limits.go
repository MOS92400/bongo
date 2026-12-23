// The limits enforced while enmime parses. Check reads a header the way enmime
// probably will, and a header can always be spelled so that the two disagree.
// The limits here do not guess: enmime counts its own parts, and it hands every
// media type it reads to limiter.parseMediaType before it acts on the boundary,
// so a level that Check missed is still refused before it is entered.

package mimesafe

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/jhillyerd/enmime/v2"
	"github.com/jhillyerd/enmime/v2/mediatype"
)

const (
	// maxMediaTypeLen bounds one Content-Type or Content-Disposition value.
	// enmime's parser takes time quadratic in it: 16 KiB costs about 20ms and
	// 1 MiB half a minute. Long encoded file names stay well below it.
	maxMediaTypeLen = 16 << 10

	// maxMediaTypeWork bounds that cost over one parse, as the sum of the squared
	// lengths: 16 values of the longest, or thousands of ordinary ones.
	maxMediaTypeWork = 16 * maxMediaTypeLen * maxMediaTypeLen

	// maxPartErrors bounds the errors kept for one part. enmime records one per
	// malformed header line, at some 60 times the size of a short line.
	maxPartErrors = 100

	// maxBadBase64 bounds the characters in base64 parts that are not base64.
	// enmime keeps an error with a stack trace for each, about 460 bytes, and
	// its other limits do not cover them.
	maxBadBase64 = 64 << 10
)

// limiter holds the state of one parse. It must not be shared between parses.
type limiter struct {
	// err is the first limit exceeded. enmime ignores an error from a
	// Content-Disposition, so it is kept here and returned from then on.
	err    error
	work   int  // see maxMediaTypeWork
	levels int  // values seen with a boundary
	parsed bool // ReadParts is over; only the envelope is still being built
}

// readParts is enmime's ReadParts under the limits. An error that wraps
// ErrTooComplex means the message must not be parsed any further.
func readParts(raw []byte, ops ...enmime.Option) (*enmime.Part, error) {
	l := &limiter{}
	ops = append(ops, enmime.MaxMIMEParts(MaxParts), enmime.MaxStoredPartErrors(maxPartErrors),
		enmime.SetCustomParseMediaType(l.parseMediaType))
	root, err := enmime.NewParser(ops...).ReadParts(bytes.NewReader(raw))
	l.parsed = true // the parts keep the parser, which building the envelope calls
	if l.err != nil {
		return nil, l.err
	}
	var tooMany *enmime.TooManyPartsError
	if errors.As(err, &tooMany) {
		return nil, fmt.Errorf("%w: more than %d parts", ErrTooComplex, tooMany.Limit)
	}
	return root, err
}

// parseMediaType is enmime's own media type parser, refusing a value that is too
// long or that would open a level deeper than MaxDepth.
func (l *limiter) parseMediaType(value string) (string, map[string]string, []string, error) {
	if l.err == nil && !l.parsed {
		if len(value) > maxMediaTypeLen {
			l.err = errMediaTypeLen(value)
		} else if l.work += len(value) * len(value); l.work > maxMediaTypeWork {
			l.err = fmt.Errorf("%w: too many long media types", ErrTooComplex)
		}
	}
	if l.err != nil {
		return "", nil, nil, l.err
	}
	mtype, params, invalid, err := parseBoundedMediaType(value)
	if err != nil || l.parsed || params["boundary"] == "" {
		return mtype, params, invalid, err
	}
	if n := len(params["boundary"]); n > maxBoundaryLen {
		l.err = fmt.Errorf("%w: boundary of %d bytes exceeds %d", ErrTooComplex, n, maxBoundaryLen)
		return "", nil, nil, l.err
	}
	l.levels++
	if depth := l.depth(); depth > MaxDepth {
		l.err = fmt.Errorf("%w: depth exceeds %d", ErrTooComplex, MaxDepth)
		return "", nil, nil, l.err
	}
	return mtype, params, invalid, nil
}

// checkBase64 refuses a message whose base64 parts hold more than maxBadBase64
// characters that are not base64. Only a message that has that many of them
// somewhere, and names the encoding, is parsed for it: once, without decoding,
// so that the parts looked at are the ones enmime will decode.
func checkBase64(raw []byte) error {
	if !mentionsBase64(raw) || badBase64(raw) <= maxBadBase64 {
		return nil
	}
	root, err := readParts(raw, enmime.RawContent(true))
	if errors.Is(err, ErrTooComplex) {
		return err
	}
	if err != nil {
		return nil //nolint:nilerr // the parse proper meets the same error and reports it
	}
	if n := badBase64InParts(root); n > maxBadBase64 {
		return fmt.Errorf("%w: %d invalid base64 characters exceed %d", ErrTooComplex, n, maxBadBase64)
	}
	return nil
}

func badBase64InParts(p *enmime.Part) int {
	n := 0
	if strings.EqualFold(p.Header.Get("Content-Transfer-Encoding"), "base64") {
		n = badBase64(p.Content)
	}
	for c := p.FirstChild; c != nil; c = c.NextSibling {
		n += badBase64InParts(c)
	}
	return n
}

// mentionsBase64 reports whether b holds the word base64 in any case.
func mentionsBase64(b []byte) bool {
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte("64"))
		if j < 0 {
			return false
		}
		i += j
		if i >= 4 && bytes.EqualFold(b[i-4:i], []byte("base")) {
			return true
		}
		i += 2
	}
}

// badBase64 counts the bytes that enmime strips from base64 with an error. It
// looks at the low seven bits of each, as enmime does.
func badBase64(b []byte) int {
	n := 0
	for _, c := range b {
		switch c &= 0x7f; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '+', c == '/', c == '=', c == ' ', c == '\t', c == '\r', c == '\n':
		default:
			n++
		}
	}
	return n
}

// parseBoundedMediaType is enmime's media type parser for a value of bounded length.
func parseBoundedMediaType(value string) (string, map[string]string, []string, error) {
	if len(value) > maxMediaTypeLen {
		return "", nil, nil, errMediaTypeLen(value)
	}
	return mediatype.Parse(value)
}

func errMediaTypeLen(value string) error {
	return fmt.Errorf("%w: media type of %d bytes exceeds %d", ErrTooComplex, len(value), maxMediaTypeLen)
}

// parsePartsFunc is the enmime function that calls itself once per level.
const parsePartsFunc = "github.com/jhillyerd/enmime/v2.parseParts"

// depth returns the level that the boundary being parsed would open. enmime
// tells its callback nothing about where it is, but it recurses once per level,
// so the calls to parseParts on the stack are the levels already open.
//
// Should enmime rename the function none is found, and every level seen counts
// as nested. That refuses more mail than it should and never less;
// TestLimiterSeesEnmimeRecursion fails first.
func (l *limiter) depth() int {
	// Room for MaxDepth levels and the few calls between the last and here.
	var pcs [MaxDepth + 16]uintptr
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs[:])])
	open := 0
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, parsePartsFunc) {
			open++
		}
		if !more {
			break
		}
	}
	if open == 0 {
		return l.levels
	}
	return open + 1
}
