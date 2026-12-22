// Package smime checks the S/MIME signature of a stored message so the web view
// can show whether it holds up. It reads the message and nothing else: it never
// fetches anything (no AIA, OCSP or CRL), writes nothing and keeps no state
// beyond a small concurrency limit.
//
// A "Valid" result means only that the signature covers the signed content,
// that the signer certificate chains to a root in the system trust store, was
// valid when the message was received, and names the From address. It is not
// DMARC alignment and says nothing about revocation.
//
// On Linux, which is the only release target, crypto/x509 never makes network
// requests while verifying. On darwin and windows the system pool goes through
// the platform verifier, which may; that is accepted for development builds
// only.
package smime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"mime"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jhillyerd/enmime/v2/mediatype"
	"github.com/smallstep/pkcs7"
)

// Limits. Anything beyond them is reported as unsupported, never verified.
const (
	// MaxMessageSize is the largest stored message that is inspected.
	MaxMessageSize = 32 << 20
	// MaxSignatureSize is the largest decoded signature part.
	MaxSignatureSize = 256 << 10
	// MaxCertificates is the most certificates a signature may embed.
	MaxCertificates = 16
	// MaxChainLength is the longest verified chain, leaf and root included.
	MaxChainLength = 6
	// maxHeaderSize bounds the header block that is parsed.
	maxHeaderSize = 64 << 10
	// maxSignerRunes caps the displayed signer name.
	maxSignerRunes = 128
	// maxConcurrent is the per-node number of verifications at once.
	maxConcurrent = 4
	// defaultTimeout is the time one verification may take.
	defaultTimeout = time.Second
)

// Status is the outcome class.
type Status int

const (
	// None means the message carries no S/MIME structure at its top level.
	None Status = iota
	// Valid means the signature verified and the signer matches From.
	Valid
	// Invalid means a signed message whose signature did not verify.
	Invalid
	// Encrypted means an application/pkcs7-mime message (encrypted or
	// opaque-signed); it is not opened.
	Encrypted
)

// Reason says why an Invalid result is invalid.
type Reason int

const (
	reasonNone Reason = iota
	// BadSignature means the signature does not match the signed content.
	BadSignature
	// Untrusted means the chain does not end at a trusted root.
	Untrusted
	// Expired means the certificate was outside its validity period when the
	// message was received.
	Expired
	// AddressMismatch means the certificate does not name the From address.
	AddressMismatch
	// Unsupported means the structure, algorithm or size cannot be checked.
	Unsupported
)

// Key is the suffix of the message catalogue key for the reason.
func (r Reason) Key() string {
	switch r {
	case BadSignature:
		return "BadSignature"
	case Untrusted:
		return "Untrusted"
	case Expired:
		return "Expired"
	case AddressMismatch:
		return "AddressMismatch"
	default:
		return "Unsupported"
	}
}

// Result is what the message view shows.
type Result struct {
	Status Status
	Reason Reason
	// Signer is the sanitised certificate subject name, set only when Valid.
	Signer string
	// Address is the certificate address that matched From, set only when Valid.
	Address string
	// Internal marks a failure of the server (the trust store could not be
	// loaded) rather than of the message; the caller may log it.
	Internal bool
	// Digest is the SHA-256 of the signed first part in canonical form, the
	// bytes the verdict is about. It is set whenever the two parts were found,
	// whatever the verdict; the caller compares it with FirstPartDigest under
	// the boundary its own MIME parser used.
	Digest [sha256.Size]byte
}

func invalid(r Reason) Result { return Result{Status: Invalid, Reason: r} }

// Verifier checks signatures. Build it with NewVerifier.
type Verifier struct {
	// roots returns the trust store. It is a seam for tests, never configuration.
	roots   func() (*x509.CertPool, error)
	sem     chan struct{}
	timeout time.Duration
}

// NewVerifier returns a verifier that trusts the system roots.
func NewVerifier() *Verifier {
	return &Verifier{
		roots:   x509.SystemCertPool,
		sem:     make(chan struct{}, maxConcurrent),
		timeout: defaultTimeout,
	}
}

// newVerifierWithRoots returns a verifier that trusts only roots (none when nil).
// It is a test seam and deliberately unexported: the web handler tests reach it
// with go:linkname from a _test.go file so they can render a trusted verdict
// end to end. Nothing in the server calls it and no configuration reaches it.
func newVerifierWithRoots(roots *x509.CertPool) *Verifier {
	if roots == nil {
		roots = x509.NewCertPool()
	}
	return &Verifier{
		roots:   func() (*x509.CertPool, error) { return roots, nil },
		sem:     make(chan struct{}, maxConcurrent),
		timeout: defaultTimeout,
	}
}

var (
	signatureProtocols = map[string]bool{
		"application/pkcs7-signature":   true,
		"application/x-pkcs7-signature": true,
	}
	pkcs7MailTypes = map[string]bool{
		"application/pkcs7-mime":   true,
		"application/x-pkcs7-mime": true,
	}
)

// Verify inspects the top level of raw, a complete stored message. from is the
// message's From header value and at is the time the server received it. Only
// the top level is examined: a signed message nested inside another is not.
func (v *Verifier) Verify(ctx context.Context, raw []byte, from string, at time.Time) Result {
	hdr, block, body, malformed, ok := splitHeader(raw)
	if !ok {
		return Result{}
	}
	ctValue := hdr.Get("Content-Type")
	ct, params, err := mime.ParseMediaType(ctValue)
	if err != nil {
		return Result{}
	}
	switch {
	case pkcs7MailTypes[ct]:
		return Result{Status: Encrypted}
	case ct == "multipart/signed" && signatureProtocols[strings.ToLower(params["protocol"])]:
	default:
		return Result{}
	}
	// A header line without a colon ends Go's header parse while enmime folds
	// it into the field before, so the two would read different headers.
	if len(raw) > MaxMessageSize || malformed || params["boundary"] == "" || !sameBoundaryAsDisplay(block, ctValue, ct, params["boundary"]) {
		return invalid(Unsupported)
	}
	content, sigPart, err := splitSigned(body, params["boundary"])
	if err != nil {
		return invalid(Unsupported)
	}
	canon := canonical(content)
	digest := sha256.Sum256(canon)
	bound := func(r Result) Result {
		r.Digest = digest
		return r
	}
	sig, err := decodeSignature(sigPart)
	if err != nil {
		return bound(invalid(Unsupported))
	}
	fromFields := countFields(block, "From")
	if at.IsZero() {
		at = time.Now()
	}

	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	select {
	case v.sem <- struct{}{}:
	case <-ctx.Done():
		return bound(invalid(Unsupported))
	}
	done := make(chan Result, 1)
	go func() {
		defer func() { <-v.sem }()
		defer func() {
			// The ASN.1 parser reads untrusted input.
			if recover() != nil {
				done <- invalid(Unsupported)
			}
		}()
		done <- v.check(canon, sig, from, fromFields, at)
	}()
	select {
	case res := <-done:
		return bound(res)
	case <-ctx.Done():
		return bound(invalid(Unsupported))
	}
}

// sameBoundaryAsDisplay reports whether the MIME parser that renders the body
// (enmime) reads the same media type and boundary from the root Content-Type
// as the strict parse above. enmime decodes RFC 2047 words in parameter values
// and repairs mangled headers, so a boundary such as "=?utf-8?q?Z?=" is split
// here on "--=?utf-8?q?Z?=" and there on "--Z": the verdict would be about one
// set of bytes and the page would show another. Such a header is refused
// outright, and any other disagreement between the two parses as well.
func sameBoundaryAsDisplay(block []byte, value, ct, boundary string) bool {
	if countFields(block, "Content-Type") != 1 || strings.Contains(value, "=?") {
		return false
	}
	ect, eparams, _, err := mediatype.Parse(value)
	if err != nil {
		return false
	}
	return ect == ct && eparams["boundary"] == boundary
}

// FirstPartDigest returns the SHA-256 of the canonical first part of the
// multipart/signed message raw when it is split on boundary, by the same rules
// Verify uses. ok is false when the body does not split into two parts there.
func FirstPartDigest(raw []byte, boundary string) (digest [sha256.Size]byte, ok bool) {
	if boundary == "" || len(raw) > MaxMessageSize {
		return digest, false
	}
	_, _, body, _, found := splitHeader(raw)
	if !found {
		return digest, false
	}
	first, _, err := splitSigned(body, boundary)
	if err != nil {
		return digest, false
	}
	return sha256.Sum256(canonical(first)), true
}

// check verifies one detached signature over the canonical content.
// fromFields is the number of From fields in the raw root header.
func (v *Verifier) check(content, sig []byte, from string, fromFields int, at time.Time) Result {
	roots, err := v.roots()
	if err != nil {
		return Result{Status: Invalid, Reason: Unsupported, Internal: true}
	}
	if roots == nil {
		// A nil store would make the library skip the chain check; an empty
		// one trusts nothing.
		roots = x509.NewCertPool()
	}
	p7, err := pkcs7.Parse(sig)
	if err != nil || p7 == nil || len(p7.Signers) != 1 || len(p7.Certificates) > MaxCertificates {
		return invalid(Unsupported)
	}
	if !supportedDigest(p7.Signers[0].DigestAlgorithm.Algorithm) {
		return invalid(Unsupported)
	}
	leaf := p7.GetOnlySigner()
	if leaf == nil {
		return invalid(Unsupported)
	}
	if r := checkChain(leaf, p7.Certificates, roots, at); r != reasonNone {
		return invalid(r)
	}
	// A signature must be detached; whatever it embeds is replaced.
	p7.Content = content
	if err := p7.VerifyWithChainAtTime(roots, at); err != nil {
		return invalid(classify(err))
	}
	if !usableForMail(leaf) {
		return invalid(Unsupported)
	}
	// A second From field could be the one a client shows; the stored From
	// value names only one of them.
	addr, ok := soleAddress(from)
	if fromFields > 1 || !ok || !hasAddress(leaf, addr) {
		return invalid(AddressMismatch)
	}
	// Signer may be empty; the caller then shows the address alone.
	return Result{Status: Valid, Signer: sanitiseSigner(leaf.Subject.CommonName), Address: sanitiseName(addr)}
}

// checkChain builds the chain at the receive time and maps a failure to a reason.
// Every certificate in the chain must allow email protection: an intermediate
// whose extended key usage is limited to TLS does not vouch for mail.
func checkChain(leaf *x509.Certificate, certs []*x509.Certificate, roots *x509.CertPool, at time.Time) Reason {
	inter := x509.NewCertPool()
	for _, c := range certs {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	})
	if err != nil {
		var inv x509.CertificateInvalidError
		if errors.As(err, &inv) && inv.Reason == x509.Expired {
			return Expired
		}
		return Untrusted
	}
	for _, c := range chains {
		if len(c) <= MaxChainLength {
			return reasonNone
		}
	}
	return Untrusted
}

// classify maps an error from the library's signature check. The chain has
// already been checked by checkChain, so only the typed signing-time error has
// a reason of its own; anything else means the signature does not hold.
func classify(err error) Reason {
	var st *pkcs7.SigningTimeNotValidError
	if errors.As(err, &st) {
		return Expired
	}
	return BadSignature
}

func supportedDigest(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(pkcs7.OIDDigestAlgorithmSHA256) ||
		oid.Equal(pkcs7.OIDDigestAlgorithmSHA384) ||
		oid.Equal(pkcs7.OIDDigestAlgorithmSHA512)
}

// usableForMail checks the signer certificate may sign mail.
func usableForMail(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) > 0 {
		ok := false
		for _, u := range c.ExtKeyUsage {
			if u == x509.ExtKeyUsageEmailProtection || u == x509.ExtKeyUsageAny {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if c.KeyUsage != 0 && c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return false
	}
	return true
}

// soleAddress returns the one bare address in a From header value.
func soleAddress(from string) (string, bool) {
	list, err := mail.ParseAddressList(from)
	if err != nil || len(list) != 1 {
		return "", false
	}
	return list[0].Address, true
}

// hasAddress reports whether the certificate names addr in a subjectAltName
// rfc822Name. The subject emailAddress is never read: name constraints in the
// chain apply to subjectAltName addresses only, so a sub-CA constrained to one
// domain could otherwise vouch for an address in any domain. Case is folded
// for ASCII letters only, so no Unicode folding (the Kelvin sign as "k", say)
// makes two different addresses match.
func hasAddress(c *x509.Certificate, addr string) bool {
	for _, e := range c.EmailAddresses {
		if asciiEqualFold(e, addr) {
			return true
		}
	}
	return false
}

// asciiEqualFold compares two strings with ASCII letters folded and every
// other byte compared exactly.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if asciiLower(a[i]) != asciiLower(b[i]) {
			return false
		}
	}
	return true
}

func asciiLower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// addressLike are the characters that make certificate text read as an
// address: angle brackets and at signs, with their common look-alikes. The
// signer name is shown before the address that matched From, so a name such as
// "Alice <ceo@bank.example>" must not look like a second, matched address.
var addressLike = map[rune]bool{
	'<': true, '>': true, '@': true,
	'\uFF1C': true, '\uFF1E': true, '\uFF20': true, // fullwidth < > @
	'\uFE64': true, '\uFE65': true, '\uFE6B': true, // small < > @
	'\u2039': true, '\u203A': true, // single angle quotation marks
	'\u2329': true, '\u232A': true, '\u3008': true, '\u3009': true, '\u27E8': true, '\u27E9': true, // angle brackets
}

// sanitiseSigner is sanitiseName for the certificate name shown as the signer:
// it also drops every address-like character.
func sanitiseSigner(s string) string {
	return sanitiseName(strings.Map(func(r rune) rune {
		if addressLike[r] {
			return -1
		}
		return r
	}, s))
}

// sanitiseName strips control and formatting characters from attacker-supplied
// text and caps its length.
func sanitiseName(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			continue
		}
		if n == maxSignerRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// splitHeader separates the header block of an entity from its body. block is
// the raw header block, without the blank line. malformed is true when Go's
// parser stopped before the end of the block (a line without a colon, for
// one): the header it returns is then only part of it.
func splitHeader(raw []byte) (h textproto.MIMEHeader, block, body []byte, malformed, ok bool) {
	end, sep := -1, 0
	for i := 0; i < len(raw) && i < maxHeaderSize; i++ {
		if raw[i] != '\n' {
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '\n' {
			end, sep = i+1, 2
			break
		}
		if i+2 < len(raw) && raw[i+1] == '\r' && raw[i+2] == '\n' {
			end, sep = i+1, 3
			break
		}
	}
	if end < 0 {
		return nil, nil, nil, false, false
	}
	// The blank line is included so a complete header parses without error.
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw[:end+sep-1])))
	h, err := r.ReadMIMEHeader()
	if err != nil && len(h) == 0 {
		return nil, nil, nil, false, false
	}
	return h, raw[:end], raw[end+sep-1:], err != nil, true
}

// countFields counts the fields called name in a raw header block, by its own
// scan rather than Go's parser, which stops at the first malformed line: a
// second From after a line without a colon still counts. A line starting with
// a space or tab continues the field before it; a line without a colon is no
// field.
func countFields(block []byte, name string) int {
	n := 0
	for line := range bytes.Lines(block) {
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		if asciiEqualFold(string(bytes.TrimRight(line[:colon], " \t")), name) {
			n++
		}
	}
	return n
}

// splitSigned finds the two parts of a multipart/signed body. The first is
// returned exactly as it appears, without the line break before the next
// delimiter, because that is what the signature covers.
func splitSigned(body []byte, boundary string) (first, second []byte, err error) {
	delim := []byte("--" + boundary)
	type mark struct{ start, end int } // delimiter line start, and the start of the next line
	var marks []mark
	closed := false
	pos := 0
	for pos < len(body) && !closed {
		eol := bytes.IndexByte(body[pos:], '\n')
		next := len(body)
		line := body[pos:]
		if eol >= 0 {
			line = body[pos : pos+eol]
			next = pos + eol + 1
		}
		if bytes.Contains(line, delim) {
			rest := bytes.TrimRight(line[len(delim):], " \t\r")
			switch {
			case bytes.HasPrefix(line, delim) && len(rest) == 0:
				marks = append(marks, mark{pos, next})
			case bytes.HasPrefix(line, delim) && string(rest) == "--":
				marks = append(marks, mark{pos, next})
				closed = true
			default:
				// A line a looser parser (the one that renders the body)
				// might take for a delimiter, though this one does not. The
				// signed bytes and the displayed body could then differ.
				return nil, nil, errors.New("smime: ambiguous boundary line")
			}
		}
		pos = next
	}
	if closed && pos < len(body) {
		// Epilogue: scan it too, for the same reason.
		if bytes.Contains(body[pos:], delim) {
			return nil, nil, errors.New("smime: boundary in epilogue")
		}
	}
	if !closed || len(marks) != 3 {
		return nil, nil, errors.New("smime: not a two-part signed body")
	}
	trim := func(b []byte) []byte {
		b = bytes.TrimSuffix(b, []byte("\n"))
		return bytes.TrimSuffix(b, []byte("\r"))
	}
	return trim(body[marks[0].end:marks[1].start]), trim(body[marks[1].end:marks[2].start]), nil
}

// canonical turns bare LF into CRLF, the form S/MIME signs; a stored copy may
// have lost the CRs.
func canonical(b []byte) []byte {
	out := make([]byte, 0, len(b)+len(b)/32)
	var prev byte
	for _, c := range b {
		if c == '\n' && prev != '\r' {
			out = append(out, '\r')
		}
		out = append(out, c)
		prev = c
	}
	return out
}

// Errors from decodeSignature that tests tell apart. Every one is reported to
// the user as Unsupported.
var (
	// errSignatureTooLarge is a part over MaxSignatureSize, refused before any
	// of it is decoded as base64 or parsed as ASN.1.
	errSignatureTooLarge = errors.New("smime: signature too large")
	// errNotBase64 is a signature part in any transfer encoding but base64.
	errNotBase64 = errors.New("smime: signature is not base64")
	// errNotOneObject is a signature that is not exactly one well-formed BER
	// SEQUENCE, or that nests deeper or holds more elements than allowed.
	errNotOneObject = errors.New("smime: signature is not one BER object")
)

// decodeSignature returns the DER bytes of the signature part.
//
// Only base64 is accepted, which is what clients send: a base64 body cannot
// hold a MIME delimiter line, so the part cannot also be read as a multipart
// with children of its own. Its header must parse whole and carry no boundary
// parameter, and the decoded bytes must be one BER object with nothing after
// it, because the library ignores trailing bytes.
func decodeSignature(part []byte) ([]byte, error) {
	h, block, body, malformed, ok := splitHeader(part)
	if !ok || malformed {
		return nil, errors.New("smime: bad signature part")
	}
	if bytes.Contains(bytes.ToLower(block), []byte("boundary")) {
		return nil, errors.New("smime: signature part names a boundary")
	}
	ct, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || !signatureProtocols[strings.ToLower(ct)] || countFields(block, "Content-Type") != 1 {
		return nil, errors.New("smime: second part is not a signature")
	}
	if countFields(block, "Content-Transfer-Encoding") != 1 ||
		!strings.EqualFold(strings.TrimSpace(h.Get("Content-Transfer-Encoding")), "base64") {
		return nil, errNotBase64
	}
	if len(body) > MaxSignatureSize*2 {
		return nil, errSignatureTooLarge
	}
	clean := make([]byte, 0, len(body))
	for _, c := range body {
		if c != '\r' && c != '\n' && c != ' ' && c != '\t' {
			clean = append(clean, c)
		}
	}
	if base64.StdEncoding.DecodedLen(len(clean)) > MaxSignatureSize+2 {
		return nil, errSignatureTooLarge
	}
	der, err := base64.StdEncoding.DecodeString(string(clean))
	if err != nil || len(der) == 0 {
		return nil, errors.New("smime: bad signature encoding")
	}
	if len(der) > MaxSignatureSize {
		return nil, errSignatureTooLarge
	}
	if !oneBERObject(der) {
		return nil, errNotOneObject
	}
	return der, nil
}

// Limits of the BER walk. A real signature with MaxCertificates certificates
// nests about ten levels deep and holds a few thousand elements.
const (
	maxBERDepth    = 32
	maxBERElements = 1 << 15
)

// oneBERObject reports whether b is exactly one SEQUENCE (a ContentInfo) in
// BER, with nothing after it. Definite and indefinite lengths are both read,
// because NSS (Thunderbird) sends the outer levels with indefinite lengths. It
// runs before the PKCS #7 parser, whose BER conversion is quadratic in nesting
// depth, and is a single linear pass: it refuses nesting beyond maxBERDepth,
// more than maxBERElements elements, an indefinite length on a primitive
// element, an end-of-contents marker outside indefinite content, a length past
// the end of its parent and trailing bytes.
func oneBERObject(b []byte) bool {
	if len(b) < 2 || b[0] != 0x30 {
		return false
	}
	w := berWalker{b: b}
	end, ok := w.element(0, 1)
	return ok && end == len(b)
}

type berWalker struct {
	b        []byte
	elements int
}

// element reads the element at off and returns the offset just past it.
func (w *berWalker) element(off, depth int) (int, bool) {
	b := w.b
	w.elements++
	if depth > maxBERDepth || w.elements > maxBERElements || off >= len(b) {
		return 0, false
	}
	tag := b[off]
	constructed := tag&0x20 != 0
	i := off + 1
	if tag&0x1f == 0x1f {
		// High tag number: base-128 digits, at most four.
		for n := 0; ; n++ {
			if i >= len(b) || n == 4 {
				return 0, false
			}
			c := b[i]
			i++
			if c&0x80 == 0 {
				break
			}
		}
	} else if tag == 0 {
		// End-of-contents is only valid where indefinite content ends,
		// which the caller checks for before reading an element.
		return 0, false
	}
	if i >= len(b) {
		return 0, false
	}
	first := b[i]
	i++
	switch {
	case first == 0x80:
		if !constructed {
			return 0, false
		}
		for {
			if i+1 < len(b) && b[i] == 0 && b[i+1] == 0 {
				return i + 2, true
			}
			next, ok := w.element(i, depth+1)
			if !ok {
				return 0, false
			}
			i = next
		}
	case first < 0x80:
		return w.contents(i, int(first), constructed, depth)
	default:
		n := int(first & 0x7f)
		if n > 4 || i+n > len(b) {
			return 0, false
		}
		length := 0
		for _, c := range b[i : i+n] {
			length = length<<8 | int(c)
		}
		return w.contents(i+n, length, constructed, depth)
	}
}

// contents checks definite-length contents of length bytes at start.
func (w *berWalker) contents(start, length int, constructed bool, depth int) (int, bool) {
	if length > len(w.b)-start {
		return 0, false
	}
	end := start + length
	if !constructed {
		return end, true
	}
	for i := start; i < end; {
		next, ok := w.element(i, depth+1)
		if !ok || next > end {
			return 0, false
		}
		i = next
	}
	return end, true
}
