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
	ops = append(ops, enmime.MaxMIMEParts(MaxParts), enmime.SetCustomParseMediaType(l.parseMediaType))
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
	l.levels++
	if depth := l.depth(); depth > MaxDepth {
		l.err = fmt.Errorf("%w: depth exceeds %d", ErrTooComplex, MaxDepth)
		return "", nil, nil, l.err
	}
	return mtype, params, invalid, nil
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
