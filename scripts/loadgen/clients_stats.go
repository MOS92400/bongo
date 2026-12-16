package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/emersion/go-imap/v2"
)

// Operation names in the summary.
const (
	opConnect      = "connect"
	opLogin        = "login"
	opList         = "list"
	opSelect       = "select"
	opFetchHeaders = "fetch_headers"
	opFetchBody    = "fetch_body"
	opStore        = "store"
	opIdleStart    = "idle_start"
	opIdleHold     = "idle_hold"
	opDAVPropfind  = "dav_propfind"
	opDAVReport    = "dav_report"
	opDAVPut       = "dav_put"
	// opDAVLogin is the first authenticated request of each DAV client's
	// connection: Basic auth costs one password check per request, so this
	// is the DAV counterpart of an IMAP login. The same request is also
	// counted under its own operation.
	opDAVLogin = "dav_login"

	// POP3 keeps its own names, so its timings never merge into IMAP's.
	opPOP3Connect = "pop3_connect"
	opPOP3Login   = "pop3_login"
	opPOP3Stat    = "pop3_stat"
	opPOP3List    = "pop3_list"
	opPOP3Retr    = "pop3_retr"
	opPOP3Dele    = "pop3_dele"
	opPOP3Quit    = "pop3_quit"
)

// isConnectOp reports whether op only proves a connection was made, which is
// not service: a server that accepts every connection and refuses every login
// has not served the load.
func isConnectOp(op string) bool { return op == opConnect || op == opPOP3Connect }

var clientOps = []string{
	opConnect, opLogin, opList, opSelect, opFetchHeaders, opFetchBody, opStore,
	opIdleStart, opIdleHold, opDAVPropfind, opDAVReport, opDAVPut, opDAVLogin,
	opPOP3Connect, opPOP3Login, opPOP3Stat, opPOP3List, opPOP3Retr, opPOP3Dele, opPOP3Quit,
}

// errClass is the only form an error takes in the summary. Raw error text can
// carry request URLs with account names, or text the server chose to echo, so
// it is classified and dropped.
type errClass int

const (
	classAuth errClass = iota
	classRefusedOrClosed
	classTimeout
	classProtocol
	classHTTP4xx
	classHTTP5xx
	classOther
	// The next three say the run is misconfigured or its target unreachable,
	// as opposed to a server that is overloaded.
	classTLS
	classConnectRefused
	classRedirect
	// classTemporaryRefusal is the server answering "busy, try again" on
	// purpose: IMAP NO [UNAVAILABLE], POP3 -ERR [SYS/TEMP], HTTP 503. It is
	// the server shedding load as designed (limits.auth_concurrency), unlike
	// a timeout, where the client never got an answer.
	classTemporaryRefusal
	numClasses
)

var classNames = [numClasses]string{
	"auth", "refused_or_closed", "timeout", "protocol_no_bad", "http_4xx", "http_5xx", "other",
	"tls", "connect_refused", "redirect", "temporarily_refused",
}

// isConfigClass reports whether errors of class c point at the run's
// configuration or at reachability: wrong credentials, a certificate that is
// not trusted, nothing listening, a redirect that is never followed.
func isConfigClass(c errClass) bool {
	switch c {
	case classAuth, classTLS, classConnectRefused, classRedirect:
		return true
	}
	return false
}

// errNoStartTLS marks a server that offers no TLS where the run needs it. It
// is a TLS problem of the setup, not of the server's capacity.
var errNoStartTLS = errors.New("the IMAP server offers no TLS")

// classifyIMAP maps an error from the IMAP client to a class. login is true
// for the LOGIN command, where any NO is an authentication failure. The error
// text is inspected for classification only and never stored.
func classifyIMAP(err error, login bool) errClass {
	var ie *imap.Error
	switch {
	case errors.Is(err, errIMAPTimeout), errors.Is(err, context.DeadlineExceeded):
		return classTimeout
	case errors.As(err, &ie):
		if ie.Code == imap.ResponseCodeUnavailable {
			return classTemporaryRefusal
		}
		if ie.Code == imap.ResponseCodeAuthenticationFailed || ie.Code == imap.ResponseCodeAuthorizationFailed ||
			(login && ie.Type == imap.StatusResponseTypeNo) {
			return classAuth
		}
		return classProtocol
	}
	return classifyTransport(err)
}

func classifyTransport(err error) errClass {
	// TLS first: a verification failure can arrive wrapped in a dial or an
	// HTTP error that would otherwise read as a closed connection.
	var cve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	if errors.Is(err, errNoStartTLS) || errors.As(err, &cve) || errors.As(err, &ua) || errors.As(err, &hn) {
		return classTLS
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return classTimeout
	}
	// Before the generic OpError arm: a failed dial wraps ECONNREFUSED in one.
	// A server that accepts and then closes or resets is its connection
	// limit, and stays refused_or_closed.
	if errors.Is(err, syscall.ECONNREFUSED) {
		return classConnectRefused
	}
	var oe *net.OpError
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE),
		errors.As(err, &oe):
		return classRefusedOrClosed
	}
	// imapclient reports a connection closed under it, and a BYE greeting,
	// with plain errors.
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "closed") || strings.Contains(msg, "bye") || strings.Contains(msg, "eof") {
		return classRefusedOrClosed
	}
	return classOther
}

// opStat is one operation's latency histogram and error tally. The histogram
// is the log-linear one (about 6% resolution): with log2 buckets a percentile
// near a bucket edge jumped by 2x between two runs of the same build, which no
// agreement check within 10% can absorb.
type opStat struct {
	h    latHist
	errs [numClasses]atomic.Int64
}

// clientStats is shared by every worker. All fields are safe for concurrent
// use.
type clientStats struct {
	ops map[string]*opStat

	idleOpen, idleMaxOpen       atomic.Int64
	idleReconnects, idleRestart atomic.Int64

	activeCycles, activeDone, fetchSkippedEmpty, activeStoppedAuth, idleStoppedAuth atomic.Int64
	davCycles, davWrites, davStoppedAuth                                            atomic.Int64

	pop3Cycles, pop3Done, pop3Retrieved, pop3Deleted, pop3SkippedEmpty, pop3StoppedAuth atomic.Int64
}

func newClientStats() *clientStats {
	s := &clientStats{ops: make(map[string]*opStat, len(clientOps))}
	for _, n := range clientOps {
		s.ops[n] = &opStat{}
	}
	return s
}

func (s *clientStats) ok(op string, d time.Duration) { s.ops[op].h.add(d) }

func (s *clientStats) fail(op string, c errClass) { s.ops[op].errs[c].Add(1) }

// idleUp and idleDown keep the open gauge and its high-water mark.
func (s *clientStats) idleUp() {
	storeMax(&s.idleMaxOpen, s.idleOpen.Add(1))
}

func (s *clientStats) idleDown() { s.idleOpen.Add(-1) }

// totals returns the successes and errors over every operation.
func (s *clientStats) totals() (okN, errN int64) {
	for _, o := range s.ops {
		okN += o.h.count()
		for c := range o.errs {
			errN += o.errs[c].Load()
		}
	}
	return okN, errN
}
