package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	netmail "net/mail"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"
	"github.com/google/uuid"
	"golang.org/x/net/netutil"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/authlimit"
	"github.com/bongo-project/bongo/internal/config"
	"github.com/bongo-project/bongo/internal/journal"
	"github.com/bongo-project/bongo/internal/mail"
	"github.com/bongo-project/bongo/internal/netx"
	"github.com/bongo-project/bongo/internal/observability"
	"github.com/bongo-project/bongo/internal/security"
	"github.com/bongo-project/bongo/internal/srs"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// Deliverer processes an inbound email message.
type Deliverer interface {
	Deliver(from string, recipients []string, r io.Reader) error
}

// splitDeliverer is implemented by the server-role DeliveryPipeline and lets the
// session store the raw message once and route local vs. external recipients
// separately (local -> spool pipeline, external -> outbound relay queue).
type splitDeliverer interface {
	StoreBlob(r io.Reader) (string, error)
	EnqueueLocal(from string, recipients []string, blobHash string, meta *InboundMeta) ([]string, error)
}

// blobStamper is implemented by a deliverer that can store a copy of a blob
// with header lines in front, for local recipients of a group expansion.
type blobStamper interface {
	StampBlob(hash, header string) (string, error)
}

// messageJournaler copies an accepted message to its domains' journal
// addresses. *journal.Journaler is the production implementation. An error
// refuses the message with a temporary reply.
type messageJournaler interface {
	Journal(ctx context.Context, m journal.Message) error
}

// RelayQueuer enqueues an authenticated user's message for outbound relay.
type RelayQueuer interface {
	Enqueue(msg *bongov1.OutboundMessage) error
}

// Backend implements gosmtp.Backend.
type Backend struct {
	auth          profileAuthenticator
	deliverer     Deliverer
	spfChecker    *mail.SPFChecker
	resolver      RecipientResolver
	quotaChecker  QuotaChecker
	storage       atomic.Pointer[StorageGate]
	backlog       atomic.Pointer[BacklogGate]
	relayQueue    RelayQueuer
	senderPolicy  SenderPolicy
	srs           SRSVerifier
	srsAllDomains bool // agent mode: verify SRS on every domain, no hosted-domain test
	hostedDomain  func(domain string) bool
	subPort       int
	logger        *slog.Logger

	hostname string // public hostname, used in the Received header
	// outboundRL is the per-user submission messages-per-minute limiter, shared
	// with web compose (keyed by user ID). Its own limit is the global value; a
	// per-user limit overrides it per call. nil = disabled. In memory and per
	// node.
	outboundRL *mail.RateLimiter

	// maxRecipients is the global per-message recipient cap. The submission
	// listeners accept up to max(maxRecipients, store.MaxRecipientsCeiling) and
	// Session.Rcpt enforces the effective cap per user; 0 = no session cap.
	maxRecipients int

	// recipientRL is the per-user external-recipient budget shared with web
	// compose (keyed by user ID). nil = disabled. In memory and per node.
	recipientRL *mail.RateLimiter

	// disclaimers looks up the sender domain's disclaimer; nil = none.
	disclaimers DisclaimerPlanner

	// groups expands a group address at RCPT; groupFanout caps the member
	// copies one sender may cause per hour (shared with web compose). Both nil
	// on nodes without a store.
	groups      GroupExpander
	groupFanout *mail.FanoutLimiter

	connLimit *netx.PerIPLimiter  // nil = disabled; per-IP cap from config.SMTPLimits.MaxConnectionsPerIP
	inboundRL *inboundRateLimiter // nil = disabled; set from config.SMTPLimits.MessagesPerMinute

	// authFail tracks failed AUTH attempts per source IP so a source can be
	// temporarily locked out after too many failures (brute-force defence).
	// It has its own internal locking; nil is treated as disabled.
	authFail *authlimit.Limiter

	// trustedNets holds the operator-configured trusted-network CIDRs, parsed
	// by config.SMTPConfig.ParseTrustedNetworks. nil (the default) means the
	// feature is disabled: no address is trusted implicitly. Swapped
	// atomically by SetTrustedNetworks; the published slice is never mutated.
	trustedNets atomic.Pointer[[]*net.IPNet]

	// greylister defers the first attempt of an unknown triplet at RCPT on the
	// MX port. nil (the default) means greylisting is off.
	greylister atomic.Pointer[Greylister]

	// journaler writes journal reports before a message is enqueued. nil (the
	// default) journals nothing; the agent-role fallback path never journals.
	journaler messageJournaler
}

// SetJournaler sets the journaler. With none set no message is journaled.
func (b *Backend) SetJournaler(j messageJournaler) { b.journaler = j }

// Greylister decides whether a recipient on the MX port passes now. false
// means answer 451 4.7.1. Its state lives in memory, never in Raft.
type Greylister interface {
	Check(ip net.IP, sender, rcpt string) (pass bool)
}

// Greylister returns the configured greylister, or nil when greylisting is off.
func (b *Backend) Greylister() Greylister {
	if p := b.greylister.Load(); p != nil {
		return *p
	}
	return nil
}

// SetGreylister turns greylisting on (non-nil) or off (nil).
func (b *Backend) SetGreylister(g Greylister) {
	if g == nil {
		b.greylister.Store(nil)
		return
	}
	b.greylister.Store(&g)
}

// NewBackend creates a new SMTP backend.
func NewBackend(authenticator profileAuthenticator, deliverer Deliverer, logger *slog.Logger) *Backend {
	return &Backend{
		auth:      authenticator,
		deliverer: deliverer,
		logger:    logger,
		connLimit: netx.NewPerIPLimiter(0),
		authFail:  authlimit.New(maxAuthFailures, authFailWindow),
	}
}

// SetMessageLimiter sets the per-user messages-per-minute limiter used on
// authenticated submission. Share one limiter with web compose so both paths
// draw on the same allowance.
func (b *Backend) SetMessageLimiter(rl *mail.RateLimiter) {
	b.outboundRL = rl
}

// MessageLimiter returns the per-user messages-per-minute limiter, or nil.
func (b *Backend) MessageLimiter() *mail.RateLimiter { return b.outboundRL }

// SetRecipientLimiter sets the per-user external-recipient budget. Share one
// limiter with web compose so both paths draw on the same allowance.
func (b *Backend) SetRecipientLimiter(rl *mail.RateLimiter) {
	b.recipientRL = rl
}

// RecipientLimiter returns the per-user external-recipient budget, or nil.
func (b *Backend) RecipientLimiter() *mail.RateLimiter { return b.recipientRL }

// HostedDomainConfigured reports whether the hosted-domain check is wired.
// The no-relay RCPT rule depends on it independently of SRS.
func (b *Backend) HostedDomainConfigured() bool { return b.hostedDomain != nil }

// SetSPFChecker sets the SPF checker for inbound SPF verification.
func (b *Backend) SetSPFChecker(checker *mail.SPFChecker) {
	b.spfChecker = checker
}

// SetResolver sets the recipient resolver used to enforce relay policy (accept
// mail only for local recipients unless the session is authenticated).
func (b *Backend) SetResolver(r RecipientResolver) {
	b.resolver = r
}

// SRSVerifier reverses an SRS address issued by this server. An error means
// the address is not valid (bad MAC, expired or malformed); satisfied by
// *srs.Codec.
type SRSVerifier interface {
	Reverse(rcpt string) (string, error)
}

// SetSRS enables RCPT handling of SRS0/SRS1 addresses on hosted domains: they
// are accepted only for a null MAIL FROM and only when Reverse verifies them,
// and are otherwise refused like an unavailable mailbox. hosted reports whether
// this server hosts a domain. Without it SRS addresses take the ordinary
// resolver path.
func (b *Backend) SetSRS(v SRSVerifier, hosted func(domain string) bool) {
	b.srs = v
	b.hostedDomain = hosted
}

// SetSRSAnyDomain enables RCPT handling of SRS0/SRS1 addresses on every
// domain. It is the agent mode: an agent role has no store and so no list of
// hosted domains, and the HMAC check in Reverse replaces the hosted-domain
// test. It does not set a hosted-domain function, so the no-relay sender
// handling stays off.
func (b *Backend) SetSRSAnyDomain(v SRSVerifier) {
	b.srs = v
	b.srsAllDomains = true
}

// SetHostedDomain tells the backend which domains this server hosts, which the
// reserved no-relay sender address needs. SetSRS sets the same function.
func (b *Backend) SetHostedDomain(hosted func(domain string) bool) {
	b.hostedDomain = hosted
}

// SenderPolicy decides which From addresses an authenticated submission user
// may send as. It is defined here, at the consumer; store.SendAsPolicy is the
// production implementation and shares its rule with web compose.
type SenderPolicy interface {
	CanSendAs(userID, addr string) (bool, error)
}

// SetSenderPolicy sets the send-as policy enforced on authenticated
// submission. With no policy set, authenticated submission fails closed.
func (b *Backend) SetSenderPolicy(p SenderPolicy) {
	b.senderPolicy = p
}

// SetQuotaChecker sets the storage quota checker used to reject inbound mail
// to domains that are at or over their storage quota. Safe to call after Listen.
// When nil (dev/agent/edge nodes), quota checking is skipped and all local
// recipients are accepted regardless of usage.
func (b *Backend) SetQuotaChecker(qc QuotaChecker) {
	b.quotaChecker = qc
}

// StorageGate reports whether the data volume is too full to accept new work.
// *diskspace.Monitor satisfies it; a nil gate never refuses.
type StorageGate interface {
	Low() bool
}

// SetStorageGate installs the free-space gate checked at MAIL on every
// listener (MX, 587 and 465 share this Backend). Safe to call after Listen.
func (b *Backend) SetStorageGate(g StorageGate) {
	if g == nil {
		b.storage.Store(nil)
		return
	}
	b.storage.Store(&g)
}

func (b *Backend) storageLow() bool {
	g := b.storage.Load()
	return g != nil && (*g).Low()
}

// BacklogGate reports whether more accepted mail is waiting for local
// delivery than the server should take on. *pipeline.BacklogLimit satisfies
// it; a nil gate never refuses.
type BacklogGate interface {
	Full() bool
}

// SetBacklogGate installs the delivery-backlog gate checked at MAIL on every
// listener. Safe to call after Listen.
func (b *Backend) SetBacklogGate(g BacklogGate) {
	if g == nil {
		b.backlog.Store(nil)
		return
	}
	b.backlog.Store(&g)
}

func (b *Backend) backlogFull() bool {
	g := b.backlog.Load()
	return g != nil && (*g).Full()
}

// SetRelayQueue sets the outbound queue used to relay mail from authenticated
// submission sessions to external recipients.
func (b *Backend) SetRelayQueue(q RelayQueuer) {
	b.relayQueue = q
}

// SetTrustedNetworks sets the CIDR ranges whose connecting source IP is
// treated as an operator-trusted internal submitter, equivalent to an
// authenticated submission session (see inboundMeta). nets should be parsed
// via config.SMTPConfig.ParseTrustedNetworks.
//
// Safe to call at any time, including while sessions are running. The set is
// swapped atomically and each trust decision loads it once. inboundMeta makes
// that decision per message, so a swap applies to the next message on
// connections that are already established; a message already being
// classified keeps whichever set it loaded. nets is copied, so later changes
// to the caller's slice do not affect the live set. nil or empty trusts
// nothing.
//
// Security note: when smtp.proxy_protocol is enabled, the effective source IP
// can be asserted only by a peer listed in server.trusted_proxies (see
// internal/netx/proxyproto.go). In that configuration,
// trusted_networks is only as trustworthy as the set of hosts that can reach
// the SMTP listener from a listed proxy address.
func (b *Backend) SetTrustedNetworks(nets []*net.IPNet) {
	if len(nets) == 0 {
		b.trustedNets.Store(nil)
		return
	}
	cp := slices.Clone(nets)
	b.trustedNets.Store(&cp)
}

// IsTrustedSource reports whether ip falls inside one of the configured
// trusted networks. Fail-closed by construction: no networks configured, an
// empty ip, or an unparseable ip all report false. This must never default to
// true on any error path.
func (b *Backend) IsTrustedSource(ip string) bool {
	p := b.trustedNets.Load()
	if p == nil || len(*p) == 0 {
		return false
	}
	if ip == "" {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range *p {
		if n == nil {
			continue
		}
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// NewSession is called when a new SMTP connection is established.
func (b *Backend) NewSession(c *gosmtp.Conn) (gosmtp.Session, error) {
	// Detect whether this connection landed on the submission listener.
	submission := false
	if b.subPort != 0 {
		if la, ok := c.Conn().LocalAddr().(*net.TCPAddr); ok && la.Port == b.subPort {
			submission = true
		}
	}
	return b.newSession(c, submission)
}

// implicitTLSBackend is the backend of the implicit-TLS submission listener
// (465). It marks every session as submission explicitly, so the result does
// not depend on the local port, which behind PROXY protocol is the address in
// the proxy's header rather than the port this process bound.
type implicitTLSBackend struct{ *Backend }

// NewSession starts a submission session.
func (b implicitTLSBackend) NewSession(c *gosmtp.Conn) (gosmtp.Session, error) {
	return b.newSession(c, true)
}

// newSession builds a session. The per-IP connection slot taken here is
// released by Session.Logout.
func (b *Backend) newSession(c *gosmtp.Conn, submission bool) (gosmtp.Session, error) {
	var remoteIP net.IP
	if addr := c.Conn().RemoteAddr(); addr != nil {
		if tcpAddr, ok := addr.(*net.TCPAddr); ok {
			remoteIP = tcpAddr.IP
		}
	}

	// Per-IP concurrent-connection cap.
	// NOTE: behind a TCP-proxying reverse proxy without PROXY protocol, all
	// inbound connections share the proxy's IP, so this is a coarse safety net.
	if !b.connLimit.Acquire(remoteIP) {
		b.logger.Warn("smtp: too many connections from source, rejecting", "ip", remoteIP.String())
		return nil, &gosmtp.SMTPError{Code: 421, EnhancedCode: gosmtp.EnhancedCode{4, 7, 0}, Message: "Too many connections from your address"}
	}

	return &Session{
		backend:    b,
		logger:     b.logger,
		remoteIP:   remoteIP,
		submission: submission,
	}, nil
}

// Session implements gosmtp.Session.
type Session struct {
	// acceptedIDs, relayID and receivedBytes feed the one INFO line logged per
	// accepted message.
	acceptedIDs   []string
	relayID       string
	receivedBytes countingReader
	backend       *Backend
	logger        *slog.Logger
	from          string
	localRcpts    []string
	externalRcpts []string
	authed        bool
	userID        string
	epoch         string // credential fingerprint recorded at AUTH
	// appPassword is the lookup id of the app password that opened the
	// session, or "" for the account password. Reset() must not clear it.
	appPassword  string
	submission   bool
	remoteIP     net.IP
	spfResult    string
	authFailures int   // failed AUTH attempts on this connection
	declaredSize int64 // MAIL FROM SIZE parameter (RFC 1870); 0 when absent

	// limits are the account's per-user send limits as of the last account
	// check (AUTH, then every MAIL, RCPT and DATA), so a change by an admin
	// applies to the next command. nil means all global.
	limits *bongov1.SendLimits
	// rcptAccepted counts the RCPT commands accepted in this transaction.
	rcptAccepted int

	// DSN parameters (RFC 3461) of the current transaction. localDSN and
	// externalDSN line up index for index with localRcpts and externalRcpts;
	// always append through addLocal and addExternal so they cannot drift.
	dsnRet      string
	dsnEnvID    string
	localDSN    []RcptDSN
	externalDSN []RcptDSN

	// groupState is the bookkeeping for group expansion: which users a group
	// copy or a direct recipient already covers.
	groupState groupState
}

// Limits on the DSN parameters, from RFC 3461 sections 4.4 (ENVID: 100
// characters) and 4.2 (ORCPT: 500 characters).
const (
	maxDSNEnvelopeIDLen = 100
	maxDSNOriginalRcpt  = 500
)

// RcptDSN is one recipient's NOTIFY and ORCPT. Notify is a bitmask of the
// mail.Notify* values; 0 means the client gave no NOTIFY.
type RcptDSN struct {
	Notify    uint32
	ORCPTType string // "rfc822" or "utf-8"; empty when no ORCPT
	ORCPT     string
}

// rcptDSNFrom converts go-smtp's parsed RCPT options. go-smtp has already
// rejected unknown, duplicated and NEVER-combined NOTIFY values and a
// malformed ORCPT; what is left is the length limit and a defensive check for
// control characters (a UTF-8 ORCPT decodes to arbitrary Unicode).
func rcptDSNFrom(opts *gosmtp.RcptOptions) (RcptDSN, error) {
	var d RcptDSN
	if opts == nil {
		return d, nil
	}
	for _, n := range opts.Notify {
		switch n {
		case gosmtp.DSNNotifySuccess:
			d.Notify |= mail.NotifySuccess
		case gosmtp.DSNNotifyFailure:
			d.Notify |= mail.NotifyFailure
		case gosmtp.DSNNotifyDelayed:
			d.Notify |= mail.NotifyDelay
		case gosmtp.DSNNotifyNever:
			d.Notify |= mail.NotifyNever
		}
	}
	if opts.OriginalRecipient != "" {
		if len(opts.OriginalRecipient) > maxDSNOriginalRcpt || hasControlChar(opts.OriginalRecipient) {
			return d, &gosmtp.SMTPError{Code: 501, EnhancedCode: gosmtp.EnhancedCode{5, 5, 4}, Message: "Malformed ORCPT parameter value"}
		}
		d.ORCPTType = strings.ToLower(string(opts.OriginalRecipientType))
		d.ORCPT = opts.OriginalRecipient
	}
	return d, nil
}

func hasControlChar(v string) bool {
	for _, r := range v {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
	}
	return false
}

// addLocal records an accepted local recipient and its DSN parameters.
func (s *Session) addLocal(to string, d RcptDSN) {
	s.localRcpts = append(s.localRcpts, to)
	s.localDSN = append(s.localDSN, d)
}

// addExternal records an accepted relay recipient and its DSN parameters.
func (s *Session) addExternal(to string, d RcptDSN) {
	s.externalRcpts = append(s.externalRcpts, to)
	s.externalDSN = append(s.externalDSN, d)
}

// profileAuthenticator is what AUTH needs: credentials checked and the profile
// snapshot they were checked against, so the session epoch comes from that
// profile and not from a later re-read.
type profileAuthenticator interface {
	AuthenticateProtocol(feature, username, password string) (string, *bongov1.UserProfile, string, error)
}

var _ profileAuthenticator = (*auth.LocalAuth)(nil)

// accountStateReader is implemented by authenticators that can report the live
// standing of an account (auth.LocalAuth).
type accountStateReader interface {
	AccountState(userID, appPasswordID, feature string) (auth.AccountState, error)
}

func (s *Session) accountReader() accountStateReader {
	r, _ := s.backend.auth.(accountStateReader)
	return r
}

// checkAccountLive rejects further mail on an authenticated session whose
// account was disabled or deleted, had its password reset, or lost the app
// password that opened the session (one more local read), since AUTH, so a
// submission connection held open cannot keep relaying. The check fails closed:
// a missing profile is a permanent 535, a store read error a temporary 451 so
// the client retries once the store recovers (AUTH also fails closed on any
// error). An authenticator that cannot report account state is not checked;
// the only production authenticator (auth.LocalAuth) can.
func (s *Session) checkAccountLive(cmd string) error {
	reader := s.accountReader()
	if reader == nil {
		return nil
	}
	st, err := reader.AccountState(s.userID, s.appPassword, store.FeatureSubmission)
	if err != nil {
		s.logger.Warn("smtp: account state check failed, refusing command", "command", cmd, "user", s.userID, "error", err)
		return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 0}, Message: "Temporary local error, please try again later"}
	}
	if st.Live(s.epoch) {
		s.limits = st.SendLimits
		return nil
	}
	s.logger.Info("smtp: rejecting command, account no longer valid", "command", cmd, "user", s.userID,
		"missing", st.Missing, "disabled", st.Disabled, "app_password_revoked", st.AppPasswordRevoked,
		"feature_disabled", st.FeatureDisabled)
	return &gosmtp.SMTPError{Code: 535, EnhancedCode: gosmtp.EnhancedCode{5, 7, 8}, Message: "Account no longer available"}
}

// AuthPlain handles PLAIN authentication.
func (s *Session) AuthPlain(username, password string) error {
	defer observability.SMTPAuth.Since(time.Now())
	ip := ""
	if s.remoteIP != nil {
		ip = s.remoteIP.String()
	}

	// Brute-force defence: refuse further attempts once this connection or the
	// source IP has accumulated too many failures. Returning a temporary (4xx)
	// error keeps well-behaved clients backing off without permanently locking
	// out a user who later provides the right password.
	if s.authFailures >= maxAuthFailures || s.backend.authFail.Blocked(ip) {
		s.logger.Warn("smtp: auth throttled after repeated failures", "username", auth.LogUsername(username), "ip", s.remoteIP)
		return &gosmtp.SMTPError{Code: 454, EnhancedCode: gosmtp.EnhancedCode{4, 7, 0}, Message: "Too many authentication failures; try again later"}
	}

	userID, profile, appPassword, err := s.backend.auth.AuthenticateProtocol(store.FeatureSubmission, username, password)
	if errors.Is(err, auth.ErrBusy) {
		// No verdict on the credential: not a failure for this connection or
		// the IP limiter.
		s.logger.Debug("smtp: auth refused, server busy", "ip", s.remoteIP)
		return errAuthBusy
	}
	if err != nil {
		s.authFailures++
		s.backend.authFail.Fail(ip, username)
		// go-smtp writes the returned error to the client verbatim, so the
		// backend's error text (profile parsing, store failures) must stay in
		// the server log. Only the error class is logged, never the password.
		if errors.Is(err, auth.ErrBadCredentials) {
			s.logger.Warn("smtp: auth failed", "username", auth.LogUsername(username), "ip", s.remoteIP)
			return errAuthBadCredentials
		}
		s.logger.Error("smtp: auth backend error", "username", auth.LogUsername(username), "ip", s.remoteIP, "error", err)
		return errAuthTemporary
	}

	// Fail closed: the epoch must come from the profile the password was
	// verified against, not a later re-read a concurrent reset could change.
	if profile == nil || profile.Disabled {
		s.authFailures++
		s.backend.authFail.Fail(ip, username)
		s.logger.Warn("smtp: auth refused, no usable profile", "username", auth.LogUsername(username), "ip", s.remoteIP)
		return errAuthBadCredentials
	}
	s.epoch = auth.ProtocolEpoch(profile)
	s.appPassword = appPassword
	s.limits = profile.SendLimits

	s.authed = true
	s.userID = userID
	s.authFailures = 0
	// A success forgives failures only when it proves the secret they guessed.
	// An app password proves nothing about the account password, and forgiving
	// here would give its holder unlimited guesses at it.
	if appPassword == "" {
		s.backend.authFail.Succeed(ip, username)
	}
	s.logger.Info("smtp: auth succeeded", "username", auth.LogUsername(username), "user_id", s.userID, "ip", s.remoteIP)
	return nil
}

// Client-visible AUTH failures. Fixed text only: see the note in AuthPlain.
var (
	errAuthBadCredentials = &gosmtp.SMTPError{Code: 535, EnhancedCode: gosmtp.EnhancedCode{5, 7, 8}, Message: "Authentication credentials invalid"}
	errAuthTemporary      = &gosmtp.SMTPError{Code: 454, EnhancedCode: gosmtp.EnhancedCode{4, 7, 0}, Message: "Temporary authentication failure"}
	errAuthBusy           = &gosmtp.SMTPError{Code: 454, EnhancedCode: gosmtp.EnhancedCode{4, 7, 0}, Message: "Server busy; try again later"}
)

// Compile-time assertion that Session satisfies go-smtp's AuthSession add-on
// interface. go-smtp v0.24 advertises AUTH and accepts credentials only for
// sessions implementing this interface; the legacy AuthPlain method alone is
// never consulted, which is why submission previously offered no AUTH at all.
var _ gosmtp.AuthSession = (*Session)(nil)

// AuthMechanisms lists the SASL mechanisms offered on this session. Only the
// submission service (587) offers authentication; the MX service (25) does not.
// go-smtp additionally gates AUTH on TLS (AllowInsecureAuth is false outside
// dev mode), so these are never advertised on a plaintext connection.
func (s *Session) AuthMechanisms() []string {
	if !s.submission {
		return nil
	}
	return []string{sasl.Plain, sasl.Login}
}

// Auth returns a SASL server for the requested mechanism. PLAIN and LOGIN both
// funnel through AuthPlain so throttling and credential checks are identical.
func (s *Session) Auth(mech string) (sasl.Server, error) {
	if !s.submission {
		return nil, gosmtp.ErrAuthUnsupported
	}
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(_, username, password string) error {
			return s.AuthPlain(username, password)
		}), nil
	case sasl.Login:
		return &loginServer{authenticate: s.AuthPlain}, nil
	default:
		return nil, gosmtp.ErrAuthUnsupported
	}
}

// loginServer implements the non-standard but widely-supported SASL LOGIN
// mechanism (go-sasl ships only a LOGIN client). It prompts for the username,
// then the password, then authenticates.
type loginServer struct {
	authenticate func(username, password string) error
	username     string
	step         int
}

// Next drives the LOGIN challenge/response exchange. go-smtp base64-encodes the
// returned challenge and decodes the client response before calling Next again.
func (l *loginServer) Next(response []byte) (challenge []byte, done bool, err error) {
	switch l.step {
	case 0:
		l.step++
		if len(response) > 0 {
			// Some clients send the username as the initial response.
			l.username = string(response)
			l.step++
			return []byte("Password:"), false, nil
		}
		return []byte("Username:"), false, nil
	case 1:
		l.username = string(response)
		l.step++
		return []byte("Password:"), false, nil
	case 2:
		if err := l.authenticate(l.username, string(response)); err != nil {
			return nil, false, err
		}
		return nil, true, nil
	default:
		return nil, false, errors.New("sasl: unexpected LOGIN state")
	}
}

// Mail is called with the MAIL FROM command.
func (s *Session) Mail(from string, opts *gosmtp.MailOptions) error {
	defer observability.SMTPMail.Since(time.Now())
	s.declaredSize = 0
	s.dsnRet, s.dsnEnvID = "", ""
	if opts != nil && opts.Size > 0 {
		s.declaredSize = opts.Size
	}
	if opts != nil && (len(opts.EnvelopeID) > maxDSNEnvelopeIDLen || hasControlChar(opts.EnvelopeID)) {
		return &gosmtp.SMTPError{Code: 501, EnhancedCode: gosmtp.EnhancedCode{5, 5, 4}, Message: "Malformed ENVID parameter value"}
	}
	// Submission requires authentication before mail can be sent.
	if s.submission && !s.authed {
		s.logger.Warn("smtp: unauthenticated MAIL on submission port rejected", "from", from, "ip", s.remoteIP)
		return &gosmtp.SMTPError{Code: 530, EnhancedCode: gosmtp.EnhancedCode{5, 7, 0}, Message: "Authentication required"}
	}

	// Refuse before accepting a body when the disk is nearly full. Unauthenticated
	// submission has already been answered 530 above.
	if s.backend.storageLow() {
		s.logger.Debug("smtp: MAIL refused, storage low", "ip", s.remoteIP)
		return &gosmtp.SMTPError{Code: 452, EnhancedCode: gosmtp.EnhancedCode{4, 3, 1}, Message: "Insufficient system storage"}
	}
	// Refuse, temporarily, while too much accepted mail waits for delivery,
	// so a sender retries later instead of the spool growing without bound.
	if s.backend.backlogFull() {
		s.logger.Debug("smtp: MAIL refused, delivery backlog full", "ip", s.remoteIP)
		return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 2}, Message: "Too much mail waiting for delivery, try again later"}
	}

	if s.submission && s.authed {
		if err := s.checkAccountLive("MAIL"); err != nil {
			return err
		}
	}

	// Authenticated submission may only use an envelope sender the user may
	// send as (primary, or a verified CanSend identity). The header From is
	// checked in Data with the same rule.
	if s.submission && s.authed {
		if err := s.checkSendAs(from); err != nil {
			return err
		}
	}

	s.from = from
	if opts != nil {
		s.dsnRet = string(opts.Return)
		s.dsnEnvID = opts.EnvelopeID
	}
	s.logger.Debug("smtp: MAIL FROM", "from", from)

	// SPF check.
	if s.backend.spfChecker != nil && s.remoteIP != nil {
		domain := extractDomain(from)
		if domain != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			result, err := s.backend.spfChecker.Check(ctx, s.remoteIP, domain)
			if err != nil {
				s.logger.Debug("smtp: SPF check error", "domain", domain, "error", err)
			}
			s.spfResult = result
			s.logger.Debug("smtp: SPF result", "domain", domain, "result", result, "ip", s.remoteIP)
		}
	}

	return nil
}

// Rcpt is called with the RCPT TO command. It enforces relay policy: mail is
// accepted for local recipients from anyone (inbound MX), but delivery to
// external recipients is only allowed for authenticated sessions (submission).
// This is the explicit open-relay guard.
func (s *Session) Rcpt(to string, opts *gosmtp.RcptOptions) error {
	err := s.rcpt(to, opts)
	if err == nil {
		s.rcptAccepted++
	}
	return err
}

// effectiveMaxRecipients is the per-message recipient cap for this session:
// the account's own value when set, otherwise the global one.
func (s *Session) effectiveMaxRecipients() int {
	return store.EffectiveLimit(s.limits.GetMaxRecipients(), s.backend.maxRecipients)
}

// effectiveRecipientsPerHour is the account's external-recipient budget per
// hour: its own value when set, otherwise the limiter's global one.
func (s *Session) effectiveRecipientsPerHour() int {
	global := 0
	if rl := s.backend.recipientRL; rl != nil {
		global = rl.Limit()
	}
	return store.EffectiveLimit(s.limits.GetRecipientsPerHour(), global)
}

// effectiveMessagesPerMinute is the account's submission rate: its own value
// when set, otherwise the limiter's global one.
func (s *Session) effectiveMessagesPerMinute() int {
	global := 0
	if rl := s.backend.outboundRL; rl != nil {
		global = rl.Limit()
	}
	return store.EffectiveLimit(s.limits.GetMessagesPerMinute(), global)
}

func (s *Session) rcpt(to string, opts *gosmtp.RcptOptions) error {
	defer observability.SMTPRcpt.Since(time.Now())
	dsn, dsnErr := rcptDSNFrom(opts)
	if dsnErr != nil {
		return dsnErr
	}
	// Re-check revocation: a transaction started before a disable must not
	// keep adding recipients. Cheap: local Pebble reads, no bcrypt.
	if s.submission && s.authed {
		if err := s.checkAccountLive("RCPT"); err != nil {
			return err
		}
		// The per-user cap can be above the global one, so it is enforced
		// here and not by go-smtp, which counts against the listener's
		// ceiling.
		if limit := s.effectiveMaxRecipients(); limit > 0 && s.rcptAccepted >= limit {
			s.logger.Warn("smtp: recipient cap reached", "user", s.userID, "limit", limit)
			return &gosmtp.SMTPError{Code: 452, EnhancedCode: gosmtp.EnhancedCode{4, 5, 3}, Message: "Too many recipients"}
		}
	}

	// SRS addresses belong to no user. They are checked before resolution so
	// they never reach the domain catch-all, and for authenticated submission
	// too, or the relay branch below would send them out to our own MX. They
	// are also checked before the no-resolver shortcut: an agent has no
	// resolver yet still verifies them. Every refusal is the same 550 as an
	// unavailable mailbox: no oracle beyond accept or refuse.
	if handled, err := s.rcptSRS(to, dsn); handled {
		return err
	}

	// Without a resolver (dev/agent role) fall back to accepting locally; the
	// server-role deployment always wires a resolver.
	if s.backend.resolver == nil {
		s.addLocal(to, dsn)
		return nil
	}

	// The no-relay sender used for forwards of unauthenticated mail is checked
	// at the same point, for the same reasons.
	if handled, err := s.rcptNoRelay(to, dsn); handled {
		return err
	}

	userID, resolveErr := s.backend.resolver.ResolveRecipient(to)
	if resolveErr == nil {
		// Storage quota check: reject permanently if the recipient's owning
		// domain is at or over its max_storage_bytes limit. The QuotaChecker
		// derives the primary domain from the already-resolved userID so we
		// do not re-scan. Nil checker (dev/agent/edge) = unlimited.
		//
		// The declared SIZE (RFC 1870) is weighed against the domain's
		// headroom. Without SIZE the weight is 0, so only a domain already at
		// or over quota is refused; that gap remains. A declared SIZE is
		// enforced in DATA (an overrun gets 552 5.3.4), but the stored message
		// is still one Received header larger than the declared SIZE, and each
		// RCPT is weighed alone.
		if s.backend.quotaChecker != nil {
			over, qErr := s.backend.quotaChecker.RecipientWouldExceedQuota(userID, s.declaredSize)
			if qErr != nil {
				// Transient store error: fail open to avoid blocking legitimate mail.
				s.logger.Warn("smtp: quota check error (fail open)", "to", to, "user", userID, "error", qErr)
			} else if over {
				s.logger.Warn("smtp: RCPT rejected: domain over storage quota", "to", to, "user", userID)
				return &gosmtp.SMTPError{Code: 552, EnhancedCode: gosmtp.EnhancedCode{5, 2, 2}, Message: "Mailbox quota exceeded"}
			}
		}
		if err := s.greylist(to); err != nil {
			return err
		}
		// A direct recipient always keeps its own envelope, as before groups:
		// two addresses of one account (bob@ and bob+lists@, or two aliases)
		// stay two envelopes, each with its subaddress folder and DSN
		// parameters. Only a copy a group added for this user is merged into
		// it; see addDirectLocal.
		s.addDirectLocal(userID, to, dsn)
		s.logger.Debug("smtp: RCPT TO (local)", "to", to)
		return nil
	}

	// A storage read failed, so the address may well be local. It must come
	// before every branch below: a 550 would reject a real user permanently,
	// and treating it as not local would relay the mail out on an
	// authenticated session. The client retries.
	if errors.Is(resolveErr, store.ErrRecipientLookupFailed) {
		s.logger.Warn("smtp: RCPT deferred: recipient lookup failed", "to", to, "error", resolveErr)
		return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 0}, Message: "Temporary lookup failure"}
	}

	// A group address. This must precede the unavailable branch below, which
	// a group error also matches. With no expander wired the group is refused
	// like an unavailable mailbox.
	var gre *store.GroupRecipientError
	if errors.As(resolveErr, &gre) && s.backend.groups != nil {
		if err := s.greylist(to); err != nil {
			return err
		}
		return s.rcptGroup(to, gre, dsn)
	}

	if errors.Is(resolveErr, store.ErrRecipientUnavailable) {
		// A local address whose account is disabled or deleted. Reject it before
		// the relay branch, or an authenticated session would send the mail out
		// to our own MX.
		s.logger.Warn("smtp: RCPT rejected: recipient unavailable", "to", to)
		return &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 1, 1}, Message: "Mailbox unavailable"}
	}

	// A local part that does not exist on a domain we host is a typo or a
	// guess, not a recipient to relay. Without this an authenticated session
	// would send it out to our own MX, and an unauthenticated one would get
	// 5.7.1 for what is really an unknown mailbox. The reply matches every
	// other refusal here, and it sits before the budget peek below so a
	// refused recipient never touches the budget.
	if hd := s.backend.hostedDomain; hd != nil {
		addr := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(to), "<"), ">")
		if at := strings.LastIndexByte(addr, '@'); at >= 0 && at < len(addr)-1 && hd(strings.ToLower(addr[at+1:])) {
			s.logger.Warn("smtp: RCPT rejected: unknown mailbox on hosted domain", "to", to)
			return &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 1, 1}, Message: "Mailbox unavailable"}
		}
	}

	// Non-local recipient: relay is only permitted for authenticated senders.
	if !s.authed {
		s.logger.Warn("smtp: relay denied for non-local recipient", "to", to, "from", s.from, "ip", s.remoteIP)
		return &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 7, 1}, Message: "Relaying denied"}
	}
	// Per-recipient budget on authenticated submission. This only peeks: a
	// parallel session can spend the budget before DATA, which commits
	// atomically. Refusing here lets the client deliver what was accepted and
	// retry the rest (RFC 5321 s4.5.3.1.10).
	if s.submission && s.userID != "" && s.backend.recipientRL != nil &&
		s.backend.recipientRL.RemainingLimit(s.userID, s.effectiveRecipientsPerHour()) < len(s.externalRcpts)+1 {
		s.logger.Warn("smtp: outbound recipient limit reached", "user", s.userID)
		return &gosmtp.SMTPError{Code: 452, EnhancedCode: gosmtp.EnhancedCode{4, 5, 3}, Message: "Too many recipients, try again later"}
	}
	s.addExternal(to, dsn)
	s.logger.Debug("smtp: RCPT TO (relay)", "to", to)
	return nil
}

// greylist answers 451 4.7.1 for a recipient that resolved locally and whose
// triplet is not yet known. It never runs for authenticated sessions,
// submission ports, trusted networks, an unknown client address, or the null
// sender to a postmaster address (RFC 5321 s4.5.1). It runs only after the
// recipient resolved, so an unknown mailbox still gets 550 and never fills the
// table.
func (s *Session) greylist(to string) error {
	gp := s.backend.greylister.Load()
	if gp == nil || s.submission || s.authed || s.remoteIP == nil ||
		s.backend.IsTrustedSource(s.remoteIP.String()) || (s.from == "" && isPostmaster(to)) {
		return nil
	}
	if (*gp).Check(s.remoteIP, s.from, to) {
		return nil
	}
	s.logger.Debug("greylist: RCPT deferred", "ip", s.remoteIP)
	return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 7, 1}, Message: "Greylisted, try again later"}
}

// isPostmaster reports whether the local part of to is "postmaster", on any
// domain or bare (RFC 5321 s4.5.1). abuse@ is not exempt.
func isPostmaster(to string) bool {
	addr := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(to), "<"), ">")
	local := addr
	if at := strings.LastIndexByte(addr, '@'); at >= 0 {
		local = addr[:at]
	}
	return strings.EqualFold(local, "postmaster")
}

// rcptSRS handles a recipient that is an SRS address on a hosted domain (any
// domain in agent mode). It
// reports handled=false for any other address.
func (s *Session) rcptSRS(to string, dsn RcptDSN) (handled bool, err error) {
	b := s.backend
	if b.srs == nil || (!b.srsAllDomains && b.hostedDomain == nil) {
		return false, nil
	}
	addr := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(to), "<"), ">")
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || !srs.IsSRS(addr[:at]) ||
		(!b.srsAllDomains && !b.hostedDomain(strings.ToLower(addr[at+1:]))) {
		return false, nil
	}
	if s.from == "" {
		if _, verr := b.srs.Reverse(addr); verr == nil {
			s.addLocal(to, dsn)
			s.logger.Debug("smtp: RCPT TO (SRS bounce)")
			return true, nil
		}
	}
	s.logger.Warn("smtp: RCPT rejected: SRS address not accepted", "null_sender", s.from == "")
	return true, &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 1, 1}, Message: "Mailbox unavailable"}
}

// rcptNoRelay handles the reserved no-relay address on a hosted domain, the
// envelope sender of forwards of unauthenticated mail. Remote bounces come back
// to it with a null MAIL FROM and are accepted so the sending MTA is satisfied;
// the deliver stage then discards them. Anything else is the same 550 as an
// unavailable mailbox. It reports handled=false for any other address.
func (s *Session) rcptNoRelay(to string, dsn RcptDSN) (handled bool, err error) {
	b := s.backend
	if b.hostedDomain == nil {
		return false, nil
	}
	addr := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(to), "<"), ">")
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || !srs.IsNoRelay(addr[:at]) || !b.hostedDomain(strings.ToLower(addr[at+1:])) {
		return false, nil
	}
	if s.from == "" {
		s.addLocal(to, dsn)
		s.logger.Debug("smtp: RCPT TO (no-relay bounce sink)")
		return true, nil
	}
	s.logger.Warn("smtp: RCPT rejected: no-relay address takes bounces only")
	return true, &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 1, 1}, Message: "Mailbox unavailable"}
}

// inboundMeta builds the InboundMeta for the message currently being
// received. Trusted has exactly two sources here, ORed together, and a third
// outside this file: the web composer (ComposeHandler.Send) sets Trusted on the
// envelopes it spools for local recipients, because the author holds an
// authenticated web session and AuthUserId always comes from that session. Any
// further trust source must be added deliberately and named here:
//  1. s.authed — the session's own authentication state. s.authed can only be
//     true on the submission port (see AuthMechanisms, which returns nil
//     unless s.submission), so an unauthenticated MX-port session can never
//     become trusted this way.
//  2. b.IsTrustedSource(sourceIP) — the connecting source IP falls inside an
//     operator-configured trusted_networks CIDR (config.SMTPConfig). Empty by
//     default, so no address is trusted implicitly, not even loopback or
//     RFC 1918 ranges.
//
// Security note: with smtp.proxy_protocol enabled, sourceIP already reflects
// the PROXY-protocol-asserted client address rather than the TCP peer (see
// internal/netx/proxyproto.go), so the CIDR check above inherits that trust
// boundary — see SetTrustedNetworks for details.
func (s *Session) inboundMeta(sourceIP string) *InboundMeta {
	meta := &InboundMeta{
		SPFResult: s.spfResult,
		SourceIP:  sourceIP,
		Trusted:   s.authed || s.backend.IsTrustedSource(sourceIP),
	}
	if s.authed {
		meta.AuthUserID = s.userID
	}
	meta.DSNRet = s.dsnRet
	meta.DSNEnvID = s.dsnEnvID
	meta.DSNRcpts = s.localDSN
	return meta
}

// Data is called when the message data is received.
func (s *Session) Data(r io.Reader) error {
	defer observability.SMTPData.Since(time.Now())
	s.receivedBytes = countingReader{r: r}
	s.acceptedIDs, s.relayID = nil, ""
	r = &s.receivedBytes
	// A transaction whose only recipients are groups is valid even before the
	// loop check has run: that check may drop them all, and the message is then
	// accepted and discarded.
	if len(s.localRcpts)+len(s.externalRcpts)+len(s.groupState.groups) == 0 {
		observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
		return &gosmtp.SMTPError{Code: 554, EnhancedCode: gosmtp.EnhancedCode{5, 5, 1}, Message: "No valid recipients"}
	}

	// A transaction opened before the account was disabled, deleted or had its
	// password reset must not complete. Checked before the rate limiters and the
	// header read so a refused message spends no budget and stores no blob. A
	// disable that lands while the body is still being transferred is not
	// caught: the window is narrow and the check is deliberately not repeated.
	if s.submission && s.authed {
		if err := s.checkAccountLive("DATA"); err != nil {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			return err
		}
	}

	// Per-IP inbound message-rate check. Applied to MX (inbound) connections only;
	// submission (authenticated outbound) is exempt — outbound rate limiting is
	// handled separately by the compose pipeline.
	if !s.submission && s.remoteIP != nil && s.backend.inboundRL != nil {
		if !s.backend.inboundRL.Allow(s.remoteIP.String()) {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			s.logger.Warn("smtp: inbound rate limit exceeded", "ip", s.remoteIP)
			return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 7, 0}, Message: "Rate limit exceeded, try again later"}
		}
	}

	// Per-user outbound rate limit on authenticated submission. The inbound
	// limiter above exempts submission; this bounds spam volume from a single
	// compromised account relaying to external recipients.
	if s.submission && s.authed && s.userID != "" && len(s.externalRcpts) > 0 && s.backend.outboundRL != nil {
		if !s.backend.outboundRL.AllowNLimit(s.userID, 1, s.effectiveMessagesPerMinute()) {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			s.logger.Warn("smtp: outbound rate limit exceeded", "user", s.userID)
			return &gosmtp.SMTPError{Code: 452, EnhancedCode: gosmtp.EnhancedCode{4, 7, 0}, Message: "Outbound rate limit exceeded, slow down"}
		}
	}

	// Enforce the SIZE declared on MAIL FROM (RFC 1870 permits refusing a
	// larger message), with the slack in declaredSizeAllowance. The bytes
	// counted are the message as go-smtp hands it over: after dot-unstuffing,
	// excluding the terminating "." line, and before the Received and
	// Received-SPF prefix added below. The submission header read is inside
	// the count. The overrun is only seen while the body is
	// read, so the rate-limit units above are already spent when the 552 is
	// returned; this errs on the strict side, as a later StoreBlob failure does.
	if s.declaredSize > 0 {
		r = &declaredSizeReader{r: r, limit: declaredSizeAllowance(s.declaredSize)}
	}

	// The header block is read once, bounded, and replayed ahead of the body. It
	// is needed for two checks. Authenticated submission: the header From must
	// be an address the user may send as, because the outbound queue DKIM-signs
	// by the header From domain. Group expansion: a message that already names
	// a group is not expanded for it again.
	if (s.submission && s.authed) || len(s.groupState.groups) > 0 {
		hdr, replay, err := readHeaderBlock(r)
		if err != nil {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			return s.dataFailure("message header read", err)
		}
		r = replay
		parsed, parseErr := parseHeaderBlock(hdr)
		if s.submission && s.authed {
			if parseErr != nil {
				observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
				return s.dataFailure("submission header check", malformedFrom("unparseable message header"))
			}
			if err := s.checkSubmissionHeaderFrom(parsed); err != nil {
				observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
				return s.dataFailure("submission header check", err)
			}
		}
		if len(s.groupState.groups) > 0 && parseErr != nil {
			// Only an unauthenticated message gets here (submission was refused
			// above). It is delivered as before, but every group in it is
			// expanded without the loop check.
			for _, ge := range s.groupState.groups {
				s.logger.Warn("groups: message header unparseable, loop check skipped", "group", ge.groupID)
			}
		}
		if len(s.groupState.groups) > 0 && parseErr == nil {
			s.dropLoopedGroups(parsed)
			if len(s.localRcpts)+len(s.externalRcpts) == 0 {
				// Nothing is left to deliver. Accept and discard: a refusal or
				// a bounce could itself loop.
				_, _ = io.Copy(io.Discard, r)
				observability.SMTPMessagesTotal.WithLabelValues("accepted").Inc()
				s.logger.Info("groups: message discarded, every recipient was a looped group", "from", s.from)
				return nil
			}
		}
	}

	// Commit the recipient budget once the message is otherwise acceptable, so
	// a message rejected for its From header spends nothing, and before any
	// blob is stored or queue entry made so a refusal leaves nothing behind.
	// A refusal here has already spent one message-rate unit, and a later
	// StoreBlob or Enqueue failure burns recipient budget that was never
	// sent. Both err on the strict side.
	if s.submission && s.authed && s.userID != "" && len(s.externalRcpts) > 0 && s.backend.recipientRL != nil {
		if !s.backend.recipientRL.AllowNLimit(s.userID, len(s.externalRcpts), s.effectiveRecipientsPerHour()) {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			s.logger.Warn("smtp: outbound recipient limit exceeded", "user", s.userID, "recipients", len(s.externalRcpts))
			return &gosmtp.SMTPError{Code: 452, EnhancedCode: gosmtp.EnhancedCode{4, 7, 0}, Message: "Outbound recipient limit exceeded, try again later"}
		}
	}

	// Charge the group fan-out cap for the member copies that remain. The RCPT
	// check only peeked. A refusal here has already spent the units above, which
	// errs on the strict side as for the recipient budget.
	if n := s.fanoutCount(); n > 0 && s.backend.groupFanout != nil {
		if !s.backend.groupFanout.AllowN(s.fanoutKey(), n) {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			s.logger.Warn("groups: fan-out limit exceeded", "key", s.fanoutKey(), "members", n)
			return &gosmtp.SMTPError{Code: 452, EnhancedCode: gosmtp.EnhancedCode{4, 7, 0}, Message: "Too many group recipients, try again later"}
		}
	}

	// A message from an authenticated submitter may need its domain's
	// disclaimer. The setting is read before anything is stored, and a read
	// failure is a temporary error: sending without it would be the wrong
	// failure. MX traffic is never from the domain's users and is not looked up.
	plan, perr := s.disclaimerPlan()
	if perr != nil {
		observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
		return s.dataFailure("disclaimer policy", perr)
	}

	// Build the header prefix streamed ahead of the message body (no full-message
	// buffering). A Received header is added on every inbound hop so forwarding
	// loops accumulate hops and can be detected and broken downstream.
	var prefix strings.Builder
	prefix.WriteString(s.buildReceivedHeader())
	if s.spfResult != "" {
		domain := sanitizeHeaderValue(extractDomain(s.from))
		fmt.Fprintf(&prefix, "Received-SPF: %s (bongo; domain=%s)\r\n", sanitizeHeaderValue(s.spfResult), domain)
	}
	reader := io.MultiReader(strings.NewReader(prefix.String()), r)

	sourceIP := ""
	if s.remoteIP != nil {
		sourceIP = s.remoteIP.String()
	}

	// Server-role split delivery: store once, route local vs. external.
	if sd, ok := s.backend.deliverer.(splitDeliverer); ok {
		// The loop header goes only into the copy local recipients receive. The
		// blob for the relay queue must not carry group ids out to outside
		// recipients, so a message with both stores the original once and then
		// a stamped blob; the members still share exactly one blob.
		groupHdr := s.groupHeaderBlock()
		if plan != nil {
			return s.dataDisclaimer(sd, plan, r, prefix.String(), groupHdr, sourceIP)
		}
		// With a journaler the original is stored without the loop header even
		// when nobody is relayed, so the journal copy never carries an
		// internal header.
		stampApart := groupHdr != "" && (len(s.externalRcpts) > 0 || s.backend.journaler != nil)
		if groupHdr != "" && !stampApart {
			reader = io.MultiReader(strings.NewReader(groupHdr), reader)
		}
		blobHash, err := sd.StoreBlob(reader)
		if err != nil {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			return s.dataFailure("store blob", err)
		}
		localHash := blobHash
		if stampApart {
			st, ok := s.backend.deliverer.(blobStamper)
			if !ok {
				observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
				return s.dataFailure("stamp blob", errors.New("deliverer cannot stamp a group header"))
			}
			if localHash, err = st.StampBlob(blobHash, groupHdr); err != nil {
				observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
				return s.dataFailure("stamp blob", err)
			}
		}
		if err := s.journalMessage(blobHash); err != nil {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			return err
		}
		if err := s.finishSplit(sd, blobHash, localHash, sourceIP); err != nil {
			return err
		}
		observability.SMTPMessagesTotal.WithLabelValues("accepted").Inc()
		s.logAccepted(blobHash)
		return nil
	}

	// Fallback path (agent role / non-split deliverer): local recipients only.
	type spfDeliverer interface {
		DeliverWithSPF(from string, recipients []string, r io.Reader, meta *InboundMeta) error
	}
	if sd, ok := s.backend.deliverer.(spfDeliverer); ok {
		if err := sd.DeliverWithSPF(s.from, s.localRcpts, reader, s.inboundMeta(sourceIP)); err != nil {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			return s.dataFailure("delivery", err)
		}
	} else if err := s.backend.deliverer.Deliver(s.from, s.localRcpts, reader); err != nil {
		observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
		return s.dataFailure("delivery", err)
	}

	observability.SMTPMessagesTotal.WithLabelValues("accepted").Inc()
	s.logAccepted("")
	return nil
}

// finishSplit hands a stored message to its recipients: one envelope per local
// recipient for localHash and one outbound relay entry for relayHash.
func (s *Session) finishSplit(sd splitDeliverer, relayHash, localHash, sourceIP string) error {
	if len(s.localRcpts) > 0 {
		ids, err := sd.EnqueueLocal(s.from, s.localRcpts, localHash, s.inboundMeta(sourceIP))
		if err != nil {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			return s.dataFailure("local delivery", err)
		}
		s.acceptedIDs = ids
	}
	if len(s.externalRcpts) > 0 {
		if s.backend.relayQueue == nil {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			s.logger.Error("smtp: outbound relay unavailable", "from", s.from)
			return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 0}, Message: "Outbound relay temporarily unavailable"}
		}
		out := &bongov1.OutboundMessage{
			Id:          s.newRelayID(),
			SenderId:    s.userID,
			SenderEmail: s.from,
			Recipients:  s.externalRcpts,
			BlobHash:    relayHash,
			Origin:      bongov1.OutboundOrigin_OUTBOUND_ORIGIN_LOCAL,
			DsnRet:      s.dsnRet,
			DsnEnvid:    s.dsnEnvID,
		}
		for i, to := range s.externalRcpts {
			d := s.externalDSN[i]
			if d == (RcptDSN{}) {
				continue
			}
			out.RecipientDsn = append(out.RecipientDsn, &bongov1.RecipientDSN{
				Address:   to,
				Notify:    d.Notify,
				OrcptType: d.ORCPTType,
				Orcpt:     d.ORCPT,
			})
		}
		// Partial failure: EnqueueLocal above has already committed its
		// N envelopes (one per local recipient), so returning 451 here
		// makes the sender retry the whole message and the local
		// recipients receive a duplicate. That is deliberate: a
		// duplicate is recoverable, a lost message is not, and the two
		// queues cannot be committed atomically.
		if err := s.backend.relayQueue.Enqueue(out); err != nil {
			observability.SMTPMessagesTotal.WithLabelValues("rejected").Inc()
			return s.dataFailure("enqueue relay", err)
		}
		s.logger.Debug("smtp: outbound relay enqueued", "from", s.from, "recipients", s.externalRcpts)
	}
	return nil
}

// newRelayID makes the outbound queue id and remembers it for the acceptance
// log line.
func (s *Session) newRelayID() string {
	s.relayID = uuid.New().String()
	return s.relayID
}

// maxLoggedAcceptedIDs bounds the envelope ids and recipient addresses logged
// per accepted message; a group can expand to 1000 members.
const maxLoggedAcceptedIDs = 20

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func capStrings(in []string) []string {
	if len(in) > maxLoggedAcceptedIDs {
		return in[:maxLoggedAcceptedIDs]
	}
	return in
}

// logAccepted writes the single INFO line of an accepted message. Every other
// per-message line on the accept, pipeline and delivery path is DEBUG, so one
// message costs one line however many recipients it has.
func (s *Session) logAccepted(blobHash string) {
	s.logger.Info("smtp: message accepted",
		"from", s.from,
		"user_id", s.userID,
		"size", s.receivedBytes.n,
		"local_count", len(s.localRcpts),
		"relay_count", len(s.externalRcpts),
		"local", capStrings(s.localRcpts),
		"relay", capStrings(s.externalRcpts),
		"envelope_ids", capStrings(s.acceptedIDs),
		"relay_id", s.relayID,
		"blob_hash", blobHash,
	)
}

// declaredSizeAllowance is how many bytes a message that declared SIZE may
// carry. SIZE is the client's estimate (RFC 1870 section 5), and some MTAs
// count line endings as LF or estimate before adding headers, so a strict
// limit would refuse legitimate mail. A tenth plus 1 KiB covers that and
// still stops a client declaring 1 KB to pass the RCPT quota check and then
// sending up to the message cap.
func declaredSizeAllowance(declared int64) int64 {
	return declared + declared/10 + 1024
}

// declaredSizeReader fails with 552 5.3.4 once more than limit bytes have
// been read, and never hands out a byte beyond the limit.
type declaredSizeReader struct {
	r     io.Reader
	limit int64
	n     int64
}

func (d *declaredSizeReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	if over := d.n + int64(n) - d.limit; over > 0 {
		keep := max(n-int(over), 0)
		d.n = d.limit + 1
		return keep, &gosmtp.SMTPError{Code: 552, EnhancedCode: gosmtp.EnhancedCode{5, 3, 4}, Message: "Message exceeds declared SIZE"}
	}
	d.n += int64(n)
	return n, err
}

// dataFailure maps an error from the DATA phase to what the client sees.
// go-smtp turns any error that is not a bare *SMTPError into a permanent
// "554 5.0.0 Error: transaction failed: <err>", which would echo internal
// detail (paths, store errors) and make the sender give up on a transient
// fault. A deliberate *SMTPError, wrapped or not, is passed through unchanged
// so permanent policy rejections stay permanent (552 too large, 550 From not
// owned). A line over go-smtp's MaxLineLength is the sender's fault and fails
// the same way on every retry, so it is a permanent 500 (RFC 5321 section
// 4.2.4, "Line too long") logged as a warning. Anything else is logged here,
// never with the subject, and answered with a generic temporary failure so
// the sender retries.
func (s *Session) dataFailure(stage string, err error) error {
	var se *gosmtp.SMTPError
	if errors.As(err, &se) {
		return se
	}
	if errors.Is(err, gosmtp.ErrTooLongLine) {
		s.logger.Warn("smtp: message line too long", "stage", stage, "from", s.from, "ip", s.remoteIP)
		return &gosmtp.SMTPError{Code: 500, EnhancedCode: gosmtp.EnhancedCode{5, 5, 2}, Message: "Line too long"}
	}
	s.logger.Error("smtp: data phase failed", "stage", stage, "from", s.from, "ip", s.remoteIP, "error", err)
	return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 0}, Message: "Temporary local error, please try again later"}
}

// journalMessage copies the accepted message to its domains' journal
// addresses before anything is enqueued. blobHash is the message as it goes
// out, never the group-stamped copy local members receive. A failure answers
// 451 4.3.0 with the same generic text as any other temporary local error:
// users cannot see that journaling exists. Nothing has been enqueued yet, so
// the client's retry repeats the whole message; a report that was written
// before a later failure is then written again (at-least-once).
func (s *Session) journalMessage(blobHash string) error {
	if s.backend.journaler == nil {
		return nil
	}
	var groups []string
	for _, ge := range s.groupState.groups {
		groups = append(groups, ge.rcpt)
	}
	authUser := ""
	if s.authed {
		authUser = s.userID
	}
	err := s.backend.journaler.Journal(context.Background(), journal.Message{
		EnvelopeSender: s.from,
		AuthUserID:     authUser,
		Local:          s.localRcpts,
		External:       s.externalRcpts,
		Groups:         groups,
		BlobHash:       blobHash,
	})
	if err != nil {
		return s.dataFailure("journal", err)
	}
	return nil
}

// checkSendAs enforces the send-as policy for one address on an authenticated
// submission session. It fails closed: a missing policy, a null sender or a
// store error never allows the address.
func (s *Session) checkSendAs(addr string) error {
	if s.backend.senderPolicy == nil {
		s.logger.Error("smtp: submission send-as policy not configured; rejecting", "user", s.userID)
		return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 0}, Message: "Sender policy temporarily unavailable"}
	}
	ok, err := s.backend.senderPolicy.CanSendAs(s.userID, addr)
	if err != nil {
		s.logger.Error("smtp: send-as lookup failed", "user", s.userID, "error", err)
		return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 0}, Message: "Sender policy temporarily unavailable"}
	}
	if !ok {
		s.logger.Warn("smtp: submission sender not authorized", "from", addr, "user", s.userID, "ip", s.remoteIP)
		return &gosmtp.SMTPError{Code: 553, EnhancedCode: gosmtp.EnhancedCode{5, 7, 1}, Message: "Sender address not owned by authenticated user"}
	}
	return nil
}

// maxSubmissionHeaderBytes bounds the header block buffered for the From check.
const maxSubmissionHeaderBytes = 256 << 10

// readHeaderBlock reads the header block of a message (up to and including the
// blank line, at most maxSubmissionHeaderBytes) and returns it with a reader
// that replays the consumed bytes followed by the rest of the stream.
func readHeaderBlock(r io.Reader) (hdr []byte, replay io.Reader, err error) {
	br := bufio.NewReaderSize(r, 4096)
	// atLineStart is false while ReadSlice is returning pieces of one over-long
	// line; a bare line ending in such a piece is not a blank line.
	atLineStart := true
	for {
		line, err := br.ReadSlice('\n')
		hdr = append(hdr, line...)
		if len(hdr) > maxSubmissionHeaderBytes {
			return nil, nil, &gosmtp.SMTPError{Code: 552, EnhancedCode: gosmtp.EnhancedCode{5, 3, 4}, Message: "Message header too large"}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			atLineStart = false
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, nil, fmt.Errorf("reading message header: %w", err)
		}
		if atLineStart && len(line) <= 2 && strings.TrimRight(string(line), "\r\n") == "" {
			break
		}
		atLineStart = true
	}
	return hdr, io.MultiReader(bytes.NewReader(hdr), br), nil
}

// parseHeaderBlock parses hdr with net/mail, the parser the DKIM signer uses
// to pick its domain, so the From check and the signer agree. It terminates the
// block defensively so one cut off at EOF still parses.
func parseHeaderBlock(hdr []byte) (netmail.Header, error) {
	msg, err := netmail.ReadMessage(io.MultiReader(bytes.NewReader(hdr), strings.NewReader("\r\n\r\n")))
	if err != nil {
		return nil, err
	}
	return msg.Header, nil
}

// checkSubmissionHeaderFrom requires exactly one parseable From field whose
// every address the user may send as.
func (s *Session) checkSubmissionHeaderFrom(h netmail.Header) error {
	froms := h["From"]
	if len(froms) != 1 {
		return malformedFrom("exactly one From header is required")
	}
	addrs, err := netmail.ParseAddressList(froms[0])
	if err != nil || len(addrs) == 0 {
		return malformedFrom("From header is not a valid address list")
	}
	for _, a := range addrs {
		if err := s.checkSendAs(a.Address); err != nil {
			var se *gosmtp.SMTPError
			if errors.As(err, &se) && se.Code == 553 {
				return &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 7, 1}, Message: "From address not owned by authenticated user"}
			}
			return err
		}
	}
	return nil
}

func malformedFrom(msg string) error {
	return &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 6, 0}, Message: msg}
}

// Reset is called between messages on the same connection.
func (s *Session) Reset() {
	defer observability.SMTPReset.Since(time.Now())
	s.from = ""
	s.declaredSize = 0
	s.localRcpts = nil
	s.externalRcpts = nil
	s.rcptAccepted = 0
	s.localDSN = nil
	s.externalDSN = nil
	s.groupState.reset()
	s.dsnRet = ""
	s.dsnEnvID = ""
	s.spfResult = ""
}

// sanitizeHeaderValue strips control characters (including CR and LF) to
// prevent header injection when interpolating values into generated headers.
// Delegates to mail.SanitizeHeaderValue, the canonical implementation.
func sanitizeHeaderValue(v string) string {
	return mail.SanitizeHeaderValue(v)
}

// buildReceivedHeader constructs the trace Received header added to every
// inbound message. Every value is server-generated or an IP literal, but the
// hostname is sanitized defensively. Accumulating one Received header per hop
// lets the delivery stage detect and break mail-forwarding loops.
func (s *Session) buildReceivedHeader() string {
	host := s.backend.hostname
	if host == "" {
		host = "localhost"
	}
	from := "unknown"
	if s.remoteIP != nil {
		from = "[" + s.remoteIP.String() + "]"
	}
	proto := "SMTP"
	if s.authed {
		proto = "ESMTPA"
	}
	return fmt.Sprintf("Received: from %s by %s with %s; %s\r\n",
		from, sanitizeHeaderValue(host), proto, time.Now().Format(time.RFC1123Z))
}

// extractDomain extracts the domain part from an email address.
func extractDomain(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 {
		return ""
	}
	return strings.ToLower(parts[1])
}

// Logout is called when the connection is closed.
func (s *Session) Logout() error {
	s.backend.connLimit.Release(s.remoteIP)
	return nil
}

// Server wraps up to three go-smtp server instances: MX, submission (STARTTLS)
// and submissions (implicit TLS).
type Server struct {
	mx         *gosmtp.Server
	submission *gosmtp.Server
	// submissions is the implicit-TLS submission server; nil when disabled.
	submissions *gosmtp.Server
	// submissionsTLS is the certificate the 465 listener serves; non-nil
	// whenever submissions is non-nil and submissionsErr is nil.
	submissionsTLS *tls.Config
	// submissionsErr is a configured-but-unloadable smtp.tls certificate.
	// Listen returns it: 465 must never fall back to plaintext, and an
	// operator who configured a certificate wants to hear it is broken.
	submissionsErr error
	// certHolder serves smtp.tls to every listener; nil without a cert file.
	certHolder    *security.CertHolder
	backend       *Backend
	maxConn       int
	proxyProtocol bool
	// trustedProxies lists the peers whose PROXY header is honoured.
	trustedProxies *netx.TrustedProxies
	logger         *slog.Logger

	mxListener  net.Listener
	subListener net.Listener
	// handshakes caps concurrent implicit-TLS handshakes on port 465 only:
	// MX (port 25) and submission STARTTLS are never capped, because refusing
	// STARTTLS on the MX delays inbound mail. nil means uncapped.
	handshakes          *netx.HandshakeGate
	submissionsListener net.Listener
}

// SetRelayQueue wires the outbound relay queue used for authenticated
// submission to external recipients. Safe to call after Listen/Serve.
func (s *Server) SetRelayQueue(q RelayQueuer) {
	s.backend.SetRelayQueue(q)
}

// listenAddr joins the configured bind address and port. An empty or
// unspecified address (0.0.0.0, ::) yields ":port" so the listener keeps
// serving every interface, IPv6 included.
func listenAddr(bind string, port int) string {
	p := strconv.Itoa(port)
	if bind == "" {
		return ":" + p
	}
	if ip := net.ParseIP(bind); ip != nil && ip.IsUnspecified() {
		return ":" + p
	}
	return net.JoinHostPort(bind, p)
}

// ServerOption customises NewServer.
type ServerOption func(*serverOptions)

type serverOptions struct{ holder *security.CertHolder }

// WithCertHolder makes the MX, submission and implicit-TLS submission
// listeners serve h (the ACME certificate) instead of smtp.tls files. The
// holder is not file-backed, so nothing reloads it; whoever owns it calls Set.
func WithCertHolder(h *security.CertHolder) ServerOption {
	return func(o *serverOptions) { o.holder = h }
}

// NewServer creates an SMTP server from config. bindAddr is server.bind_addr.
func NewServer(cfg *config.SMTPConfig, bindAddr string, backend *Backend, isDev bool, logger *slog.Logger, opts ...ServerOption) *Server {
	var so serverOptions
	for _, o := range opts {
		o(&so)
	}
	// Dev mode supplies non-privileged DEFAULTS, but an explicitly configured
	// port wins (SMTPConfig.ListenPorts, shared with config validation).
	mxPort, subPort := cfg.ListenPorts(isDev)

	// Let the backend detect submission connections by local port.
	backend.subPort = subPort
	submissionsPort := cfg.SubmissionsListenPort(isDev)

	// EHLO/HELO banner hostname: use the configured public hostname so it aligns
	// with rDNS/SPF; fall back to localhost only when unset.
	banner := cfg.Hostname
	if banner == "" {
		banner = "localhost"
	}

	mx := gosmtp.NewServer(backend)
	mx.Addr = listenAddr(bindAddr, mxPort)
	mx.Domain = banner
	mx.ReadTimeout = 60 * time.Second
	mx.WriteTimeout = 60 * time.Second
	mx.MaxMessageBytes = cfg.Limits.MaxMessageSizeBytes()
	mx.MaxRecipients = cfg.Limits.MaxRecipients
	if mx.MaxRecipients <= 0 {
		mx.MaxRecipients = 100
	}
	mx.AllowInsecureAuth = isDev
	mx.EnableDSN = true
	mx.ErrorLog = observability.SMTPLibraryLogger(logger)

	submission := gosmtp.NewServer(backend)
	submission.Addr = listenAddr(bindAddr, subPort)
	submission.Domain = banner
	submission.ReadTimeout = 60 * time.Second
	submission.WriteTimeout = 60 * time.Second
	submission.MaxMessageBytes = mx.MaxMessageBytes
	// The per-user cap can exceed the global one, so the listener accepts up to
	// the ceiling and Session.Rcpt applies the effective cap. The MX cap stays
	// global.
	submission.MaxRecipients = max(mx.MaxRecipients, store.MaxRecipientsCeiling)
	submission.AllowInsecureAuth = isDev
	submission.EnableDSN = true
	submission.ErrorLog = mx.ErrorLog

	// Configure TLS if cert files are provided. Pin TLS 1.2 as the floor so it
	// does not depend on the toolchain default.
	var certHolder *security.CertHolder
	if so.holder != nil {
		certHolder = so.holder
		mx.TLSConfig = so.holder.TLSConfig()
		submission.TLSConfig = so.holder.TLSConfig()
	} else if cfg.TLS.CertFile != "" && cfg.TLS.KeyFile != "" {
		holder, err := security.LoadCertHolder("smtp", cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if _, statErr := os.Stat(cfg.TLS.CertFile); err != nil && errors.Is(statErr, fs.ErrNotExist) {
			// First boot: the certificate has not been issued yet. Serve a
			// self-signed one (as IMAP and POP3 do) through a holder that
			// keeps the paths, so the file is loaded when it appears (SIGHUP
			// or the poll). A file that exists but is invalid is not this
			// case: it still warns and runs without TLS, below.
			if ss, ssErr := security.SelfSignedTLSConfig([]string{banner}); ssErr == nil {
				logger.Warn("smtp: TLS certificate not found, serving a self-signed certificate that clients will NOT trust until the file appears (it is loaded on SIGHUP or within a minute)",
					"cert_file", cfg.TLS.CertFile)
				holder = security.NewFallbackCertHolder("smtp", cfg.TLS.CertFile, cfg.TLS.KeyFile, &ss.Certificates[0])
				err = nil
			}
		}
		if err != nil {
			var re *security.CertReloadError
			reason, files := "unknown", []string{cfg.TLS.CertFile}
			if errors.As(err, &re) {
				reason, files = re.Reason, re.Files
			}
			logger.Warn("smtp: failed to load TLS cert, running without TLS", "reason", reason, "files", files)
		} else {
			certHolder = holder
			mx.TLSConfig = holder.TLSConfig()
			submission.TLSConfig = holder.TLSConfig()
		}
	}

	// Implicit-TLS submission. Never plaintext: with no certificate the
	// listener is not built (dev generates a self-signed one).
	var submissions *gosmtp.Server
	var submissionsTLS *tls.Config
	var submissionsErr error
	switch {
	case submissionsPort == 0:
		// Disabled by configuration.
	case !cfg.SubmissionsEnabled(isDev) && so.holder == nil:
		logger.Warn("smtp: submissions_port is set but smtp.tls has no certificate; implicit-TLS submission is not started",
			"port", submissionsPort)
	default:
		if so.holder != nil {
			submissionsTLS = so.holder.TLSConfig()
		} else if cfg.TLS.CertFile != "" && cfg.TLS.KeyFile != "" {
			if certHolder != nil {
				submissionsTLS = certHolder.TLSConfig()
			} else if h, err := security.LoadCertHolder("smtp", cfg.TLS.CertFile, cfg.TLS.KeyFile); err != nil {
				submissionsErr = err
			} else {
				certHolder = h
				submissionsTLS = h.TLSConfig()
			}
		} else {
			submissionsTLS, submissionsErr = security.SelfSignedTLSConfig([]string{banner})
		}
		if submissionsErr != nil {
			submissionsErr = fmt.Errorf("smtp submissions TLS: %w", submissionsErr)
		}
		// TLSConfig stays nil on purpose: the connection is already TLS, so
		// go-smtp must not advertise STARTTLS. AllowInsecureAuth stays false;
		// it is not needed because the connection is a *tls.Conn.
		submissions = gosmtp.NewServer(implicitTLSBackend{backend})
		submissions.Addr = listenAddr(bindAddr, submissionsPort)
		submissions.Domain = banner
		submissions.ReadTimeout = 60 * time.Second
		submissions.WriteTimeout = 60 * time.Second
		submissions.MaxMessageBytes = mx.MaxMessageBytes
		submissions.MaxRecipients = submission.MaxRecipients
		submissions.ErrorLog = mx.ErrorLog
		submissions.EnableDSN = true
	}

	maxConn := cfg.Limits.MaxConnections
	if maxConn <= 0 {
		maxConn = 1024
	}

	// Wire per-IP limits into the backend. These are read from config so operators
	// can tune or disable them (0 = disabled).
	backend.connLimit.SetMax(cfg.Limits.MaxConnectionsPerIP)
	backend.inboundRL = newInboundRateLimiter(cfg.Limits.MessagesPerMinute)
	// The agent shares one limiter with web compose through SetMessageLimiter;
	// this default serves a backend built without one.
	if backend.outboundRL == nil {
		backend.outboundRL = mail.NewRateLimiterWindow(cfg.Limits.OutboundMessagesPerMinute, time.Minute)
	}
	backend.maxRecipients = mx.MaxRecipients
	backend.hostname = banner

	return &Server{
		mx:            mx,
		submission:    submission,
		submissions:   submissions,
		backend:       backend,
		maxConn:       maxConn,
		proxyProtocol: cfg.ProxyProtocol,
		logger:        logger,

		submissionsTLS: submissionsTLS,
		submissionsErr: submissionsErr,
		certHolder:     certHolder,
	}
}

// CertHolder returns the holder behind smtp.tls, or nil when the server has
// no file-backed certificate. The agent registers it for reload.
func (s *Server) CertHolder() *security.CertHolder { return s.certHolder }

// SetTrustedProxies sets the peers whose PROXY protocol header is honoured
// (server.trusted_proxies). Call before Listen. nil trusts nobody.
func (s *Server) SetTrustedProxies(t *netx.TrustedProxies) { s.trustedProxies = t }

// SetTLSHandshakeGate caps concurrent implicit-TLS handshakes on the
// submissions port. Call before Listen.
func (s *Server) SetTLSHandshakeGate(g *netx.HandshakeGate) { s.handshakes = g }

// Listen binds the MX, submission and (when enabled) implicit-TLS submission
// ports. Call Serve() after to start handling. Every listener is wrapped with a
// global concurrent-connection cap to bound goroutine/memory use under a
// connection flood. If any bind fails, the listeners already bound are closed.
//
// The per-IP cap is not a listener wrapper: it is enforced per session in
// Backend.NewSession, after PROXY protocol has supplied the real client IP.
func (s *Server) Listen() error {
	if s.submissionsErr != nil {
		return s.submissionsErr
	}
	mxl, err := net.Listen("tcp", s.mx.Addr)
	if err != nil {
		return fmt.Errorf("smtp mx listen: %w", err)
	}

	subl, err := net.Listen("tcp", s.submission.Addr)
	if err != nil {
		if closeErr := mxl.Close(); closeErr != nil {
			return fmt.Errorf("smtp submission listen: %w", errors.Join(err, closeErr))
		}
		return fmt.Errorf("smtp submission listen: %w", err)
	}

	var tlsl net.Listener
	if s.submissions != nil {
		tlsl, err = net.Listen("tcp", s.submissions.Addr)
		if err != nil {
			err = fmt.Errorf("smtp submissions listen: %w", err)
			for _, l := range []net.Listener{mxl, subl} {
				if closeErr := l.Close(); closeErr != nil {
					err = errors.Join(err, closeErr)
				}
			}
			return err
		}
	}

	if s.maxConn > 0 {
		mxl = netutil.LimitListener(mxl, s.maxConn)
		subl = netutil.LimitListener(subl, s.maxConn)
		if tlsl != nil {
			tlsl = netutil.LimitListener(tlsl, s.maxConn)
		}
	}
	// Read the PROXY protocol header (from a TCP-terminating proxy) so the real
	// client IP is available for SPF and logging.
	mxl = netx.MaybeProxyProtocol(mxl, s.proxyProtocol, s.trustedProxies, netx.WithRejectLogger(s.logger))
	subl = netx.MaybeProxyProtocol(subl, s.proxyProtocol, s.trustedProxies, netx.WithRejectLogger(s.logger))
	// Counting goes after the PROXY layer so only connections that got through
	// it are counted. SMTP has no per-IP limiter.
	mxConns := observability.ProtocolConns(observability.ProtocolSMTP)
	subConns := observability.ProtocolConns(observability.ProtocolSubmission)
	mxl = netx.CountConns(mxl, mxConns.Open, mxConns.Accepted)
	subl = netx.CountConns(subl, subConns.Open, subConns.Accepted)
	s.mxListener = mxl
	s.subListener = subl
	if tlsl != nil {
		// PROXY goes before TLS: the header is plaintext ahead of the handshake.
		tlsl = netx.MaybeProxyProtocol(tlsl, s.proxyProtocol, s.trustedProxies, netx.WithRejectLogger(s.logger))
		tlsl = netx.CountConns(tlsl, subConns.Open, subConns.Accepted)
		s.submissionsListener = netx.NewTLSListener(tlsl, s.submissionsTLS, s.handshakes, observability.ProtocolSubmission)
		s.logger.Info("smtp: listening", "mx", s.mxListener.Addr(), "submission", s.subListener.Addr(),
			"submissions", s.submissionsListener.Addr(), "max_conn", s.maxConn, "proxy_protocol", s.proxyProtocol)
		return nil
	}

	s.logger.Info("smtp: listening", "mx", s.mxListener.Addr(), "submission", s.subListener.Addr(), "max_conn", s.maxConn, "proxy_protocol", s.proxyProtocol)
	return nil
}

// Serve starts accepting connections on already-bound listeners. Blocks until error.
func (s *Server) Serve() error {
	errCh := make(chan error, 3)
	go func() { errCh <- s.mx.Serve(s.mxListener) }()
	go func() { errCh <- s.submission.Serve(s.subListener) }()
	if s.submissions != nil {
		go func() { errCh <- s.submissions.Serve(s.submissionsListener) }()
	}
	return <-errCh
}

// ListenAndServe binds and serves. Blocks until error.
func (s *Server) ListenAndServe() error {
	if err := s.Listen(); err != nil {
		return err
	}
	return s.Serve()
}

// Close stops all servers.
func (s *Server) Close() error {
	var errs []error
	if err := s.mx.Close(); err != nil {
		errs = append(errs, fmt.Errorf("closing mx: %w", err))
	}
	if err := s.submission.Close(); err != nil {
		errs = append(errs, fmt.Errorf("closing submission: %w", err))
	}
	if s.submissions != nil {
		if err := s.submissions.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing submissions: %w", err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("smtp close: %v", errs)
	}
	return nil
}

// Backend returns the backend all listeners share.
func (s *Server) Backend() *Backend { return s.backend }

// MXAddr returns the MX listener address (useful for tests).
func (s *Server) MXAddr() string {
	if s.mxListener != nil {
		return s.mxListener.Addr().String()
	}
	return s.mx.Addr
}

// SubmissionAddr returns the submission listener address.
func (s *Server) SubmissionAddr() string {
	if s.subListener != nil {
		return s.subListener.Addr().String()
	}
	return s.submission.Addr
}

// SubmissionsEnabled reports whether the implicit-TLS submission listener is
// built for this server.
func (s *Server) SubmissionsEnabled() bool { return s.submissions != nil }

// SubmissionsAddr returns the implicit-TLS submission listener address, or ""
// when that listener is disabled.
func (s *Server) SubmissionsAddr() string {
	if s.submissions == nil {
		return ""
	}
	if s.submissionsListener != nil {
		return s.submissionsListener.Addr().String()
	}
	return s.submissions.Addr
}
