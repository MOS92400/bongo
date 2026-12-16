package ldapd

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/store"
)

// Per-connection request rate: a token bucket with a burst of twice the rate.
// A connection that keeps sending while empty is closed after this many
// refused requests in a row.
const maxConsecutiveBusy = 10

type bucket struct {
	tokens, max, rate float64
	last              time.Time
}

func newBucket(perSecond int) *bucket {
	max := float64(2 * perSecond)
	return &bucket{tokens: max, max: max, rate: float64(perSecond), last: time.Now()}
}

func (b *bucket) allow(now time.Time) bool {
	b.tokens = min(b.max, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type session struct {
	srv      *Server
	conn     net.Conn
	br       *bufio.Reader
	bw       *bufio.Writer
	implicit bool
	isTLS    bool
	ip       string
	rate     *bucket
	busy     int
	// active is when the last request other than Abandon arrived; the idle
	// deadline counts from it, so Abandon frames cannot keep a connection.
	active time.Time

	bound  bool
	userID string
	appPW  string
	epoch  string
}

func newSession(s *Server, conn net.Conn, implicit bool) *session {
	ip := conn.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	return &session{
		srv: s, conn: conn, br: bufio.NewReader(conn), bw: bufio.NewWriter(conn),
		implicit: implicit, isTLS: implicit, ip: ip, rate: newBucket(s.set.RequestsPerSecond),
		active: time.Now(),
	}
}

func (s *session) deadline(d time.Duration) { _ = s.conn.SetDeadline(time.Now().Add(d)) }

// run serves the connection until the client leaves, a limit is hit or the
// server closes. A panic is a bug: it is logged without input and ends this
// connection only.
func (s *session) run() {
	defer func() {
		if r := recover(); r != nil {
			s.srv.logger.Error("ldap-directory: session panic recovered", "panic_type", fmt.Sprintf("%T", r))
		}
		_ = s.conn.Close()
	}()

	if tc, ok := s.conn.(*tls.Conn); ok {
		s.deadline(s.srv.set.RequestTimeout)
		if err := tc.Handshake(); err != nil {
			return
		}
	}
	for {
		_ = s.conn.SetReadDeadline(s.active.Add(s.idleLimit()))
		if _, err := s.br.Peek(1); err != nil {
			return
		}
		s.deadline(s.srv.set.RequestTimeout)
		frame, err := ReadFrame(s.br)
		if err != nil {
			if errors.Is(err, ErrMalformed) || errors.Is(err, ErrFrameTooLarge) {
				s.notice(resProtocolError, "protocol error")
			}
			return
		}
		msg, err := DecodeMessage(frame)
		if err != nil {
			s.notice(resProtocolError, "protocol error")
			return
		}
		if !s.dispatch(msg) {
			return
		}
	}
}

// idleLimit is how long the connection may wait for its next request. An
// unbound connection (new, StartTLS done, or after a failed rebind) gets the
// request timeout, so connections that never authenticate do not hold a slot
// for the full idle timeout.
func (s *session) idleLimit() time.Duration {
	if s.bound {
		return s.srv.set.IdleTimeout
	}
	return min(s.srv.set.IdleTimeout, s.srv.set.RequestTimeout)
}

// send writes one encoded message; flush pushes the buffer out.
func (s *session) send(b []byte) bool {
	_, err := s.bw.Write(b)
	return err == nil
}

func (s *session) flush() bool { return s.bw.Flush() == nil }

func (s *session) reply(b []byte) bool { return s.send(b) && s.flush() }

func (s *session) notice(code int, diag string) {
	s.deadline(s.srv.set.RequestTimeout)
	s.reply(encNotice(code, diag))
}

func (s *session) result(m *Message, code int, diag string) bool {
	tag, ok := responseTag(m.Tag)
	if !ok {
		return true
	}
	return s.reply(encResult(m.ID, tag, code, diag))
}

// dispatch handles one request and reports whether to keep the connection.
func (s *session) dispatch(m *Message) bool {
	if m.Tag == tagUnbindRequest {
		return false
	}
	_, known := responseTag(m.Tag)
	if !known && m.Tag != tagAbandonRequest {
		s.notice(resProtocolError, "protocol error")
		return false
	}

	// Abandon is charged like any request, so a stream of them is refused and
	// ends the connection like any other flood.
	if !s.rate.allow(time.Now()) {
		s.busy++
		if s.busy >= maxConsecutiveBusy {
			s.notice(resBusy, "too many requests")
			return false
		}
		return s.result(m, resBusy, "too many requests")
	}
	s.busy = 0

	if m.Tag == tagAbandonRequest {
		// Requests are handled one at a time, so there is nothing to abandon.
		// It has no response and does not count as activity for the idle
		// timeout.
		return true
	}
	s.active = time.Now()

	for _, c := range m.Controls {
		if c.Critical {
			return s.result(m, resUnavailableCritExtension, "critical control not supported")
		}
	}

	switch m.Tag {
	case tagBindRequest:
		return s.handleBind(m)
	case tagSearchRequest:
		return s.handleSearch(m)
	case tagExtRequest:
		return s.handleExtended(m)
	}
	// Add, modify, delete, modifyDN and compare: the directory is read-only.
	return s.result(m, resUnwillingToPerform, "directory is read-only")
}

// bindAddress extracts the account address from a bind name: a full address,
// or a DN whose first RDN is mail=address.
func bindAddress(name string) (string, bool) {
	addr := strings.TrimSpace(name)
	if strings.Contains(addr, "=") {
		dn, err := ldap.ParseDN(addr)
		if err != nil || len(dn.RDNs) == 0 {
			return "", false
		}
		first := dn.RDNs[0]
		if len(first.Attributes) != 1 || !strings.EqualFold(first.Attributes[0].Type, "mail") {
			return "", false
		}
		addr = strings.TrimSpace(first.Attributes[0].Value)
	}
	addr = strings.ToLower(addr)
	at := strings.IndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 || strings.Count(addr, "@") != 1 || len(addr) > 320 {
		return "", false
	}
	return addr, true
}

func (s *session) handleBind(m *Message) bool {
	// Any bind starts from anonymous; a failed rebind leaves it so.
	s.bound, s.userID, s.appPW, s.epoch = false, "", "", ""

	req, _ := m.Req.(*BindRequest)
	if m.ReqErr != nil || req == nil {
		return s.result(m, resProtocolError, "protocol error")
	}
	if req.Version != 3 {
		return s.result(m, resProtocolError, "only LDAP version 3 is supported")
	}
	if !s.isTLS {
		return s.result(m, resConfidentialityRequired, "StartTLS required")
	}
	switch {
	case req.SASL:
		return s.result(m, resAuthMethodNotSupported, "only simple bind is supported")
	case req.Name == "" && req.Password == "":
		return s.result(m, resInappropriateAuth, "anonymous bind is not allowed")
	case req.Password == "":
		return s.result(m, resUnwillingToPerform, "unauthenticated bind is not allowed")
	}

	const failed = "invalid credentials"
	addr, ok := bindAddress(req.Name)
	if !ok {
		s.srv.limiter.Fail(s.ip, "-")
		s.srv.logger.Warn("ldap-directory: bind refused, name is not an address", "ip", s.ip)
		return s.result(m, resInvalidCredentials, failed)
	}
	if s.srv.limiter.Blocked(s.ip) {
		s.srv.logger.Warn("ldap-directory: bind throttled after repeated failures", "username", auth.LogUsername(addr), "ip", s.ip)
		return s.result(m, resInvalidCredentials, failed)
	}
	userID, profile, appPW, err := s.srv.auth.AuthenticateProtocolUncached(store.FeatureDAV, addr, req.Password)
	if errors.Is(err, auth.ErrBusy) {
		// No verdict on the credential: not a failure for the limiter.
		return s.result(m, resBusy, "server busy, try again")
	}
	if err != nil {
		s.srv.limiter.Fail(s.ip, addr)
		s.srv.logger.Warn("ldap-directory: bind failed", "username", auth.LogUsername(addr), "ip", s.ip)
		return s.result(m, resInvalidCredentials, failed)
	}
	// A success forgives failures only when it proves the secret they
	// guessed: an app password proves nothing about the account password.
	if appPW == "" {
		s.srv.limiter.Succeed(s.ip, addr)
	}
	// Fail closed: the epoch must come from the profile the password was
	// verified against.
	if profile == nil || profile.Disabled {
		s.srv.logger.Warn("ldap-directory: bind refused, no usable profile", "ip", s.ip)
		return s.result(m, resInvalidCredentials, failed)
	}
	s.bound, s.userID, s.appPW, s.epoch = true, userID, appPW, auth.ProtocolEpoch(profile)
	s.srv.logger.Info("ldap-directory: bind succeeded", "user_id", userID, "ip", s.ip)
	return s.result(m, resSuccess, "")
}

// live re-reads the account on every request: a delete, a disable, a password
// reset, a revoked app password or the dav switch turned off ends the session.
// It answers the client itself when it returns false.
func (s *session) live() bool {
	st, err := s.srv.auth.AccountState(s.userID, s.appPW, store.FeatureDAV)
	if err != nil {
		s.srv.logger.Warn("ldap-directory: account state check failed, closing", "user_id", s.userID)
		s.notice(resUnavailable, "unavailable")
		return false
	}
	if st.Live(s.epoch) {
		return true
	}
	s.srv.logger.Info("ldap-directory: closing session, account no longer valid", "user_id", s.userID,
		"missing", st.Missing, "disabled", st.Disabled, "app_password_revoked", st.AppPasswordRevoked,
		"feature_disabled", st.FeatureDisabled)
	s.notice(resUnavailable, "session ended")
	return false
}

func (s *session) handleExtended(m *Message) bool {
	req, _ := m.Req.(*ExtendedRequest)
	if m.ReqErr != nil || req == nil {
		return s.result(m, resProtocolError, "protocol error")
	}
	if req.OID != oidStartTLS {
		return s.result(m, resProtocolError, "unsupported extended operation")
	}
	if s.isTLS || s.implicit || s.srv.tlsCfg == nil {
		return s.result(m, resOperationsError, "TLS is already active")
	}
	// Bytes the client sent after StartTLS but before the handshake would be
	// read as plaintext inside the session: refuse the connection.
	if s.br.Buffered() > 0 {
		s.srv.logger.Warn("ldap-directory: data after StartTLS request, closing", "ip", s.ip)
		return false
	}
	s.deadline(s.srv.set.RequestTimeout)
	if !s.reply(encStartTLSOK(m.ID)) {
		return false
	}
	tc := tls.Server(s.conn, s.srv.tlsCfg)
	if err := tc.Handshake(); err != nil {
		s.srv.logger.Info("ldap-directory: StartTLS handshake failed", "ip", s.ip)
		return false
	}
	s.conn = tc
	s.br = bufio.NewReader(tc)
	s.bw = bufio.NewWriter(tc)
	s.isTLS = true
	return true
}

// domainDN is the naming context of a domain: dc=example,dc=org.
func domainDN(domain string) string {
	labels := strings.Split(domain, ".")
	parts := make([]string, len(labels))
	for i, l := range labels {
		parts[i] = "dc=" + ldap.EscapeDN(l)
	}
	return strings.Join(parts, ",")
}

type baseKind int

const (
	baseNone baseKind = iota
	baseDomain
	basePeople
)

// classifyBase decides whether a search base names the user's own naming
// context or its people unit. Anything else, another domain's DN included, is
// none: the domain always comes from the bound account, never from the base.
func classifyBase(base, domain string) baseKind {
	dn, err := ldap.ParseDN(base)
	if err != nil || domain == "" {
		return baseNone
	}
	var got []string
	for _, rdn := range dn.RDNs {
		if len(rdn.Attributes) != 1 {
			return baseNone
		}
		got = append(got, strings.ToLower(rdn.Attributes[0].Type)+"="+strings.ToLower(rdn.Attributes[0].Value))
	}
	var want []string
	for l := range strings.SplitSeq(strings.ToLower(domain), ".") {
		want = append(want, "dc="+l)
	}
	switch {
	case slices.Equal(got, want):
		return baseDomain
	case len(got) == len(want)+1 && got[0] == "ou=people" && slices.Equal(got[1:], want):
		return basePeople
	}
	return baseNone
}

// slots turns a requested attribute list into slots. Empty or "*" is every
// attribute, "1.1" none; unknown names are dropped.
func slots(req []string) []int {
	all := func() []int {
		out := make([]int, numAttrs)
		for i := range out {
			out[i] = i
		}
		return out
	}
	if len(req) == 0 {
		return all()
	}
	var out []int
	for _, a := range req {
		switch a {
		case "*":
			return all()
		case "1.1":
			continue
		}
		if sl := canonicalAttr(a); sl != slotUnknown && !slices.Contains(out, sl) {
			out = append(out, sl)
		}
	}
	return out
}

func (s *session) handleSearch(m *Message) bool {
	if !s.isTLS {
		return s.result(m, resConfidentialityRequired, "StartTLS required")
	}
	if !s.bound {
		return s.result(m, resInsufficientAccessRights, "bind required")
	}
	if !s.live() {
		return false
	}
	req, _ := m.Req.(*SearchRequest)
	switch {
	case errors.Is(m.ReqErr, ErrTooComplex):
		return s.result(m, resUnwillingToPerform, "request too complex")
	case m.ReqErr != nil || req == nil:
		return s.result(m, resProtocolError, "protocol error")
	}

	domain, err := s.srv.dir.src.DomainOf(s.userID)
	if err != nil {
		s.srv.logger.Warn("ldap-directory: reading domain failed", "user_id", s.userID)
		return s.result(m, resUnavailable, "unavailable")
	}
	domain = strings.ToLower(domain)

	var base baseKind
	switch {
	case req.Base == "" && req.Scope == scopeBase:
		return s.rootDSE(m, req, domain)
	case req.Base == "" && domain != "":
		// Apple Mail and Outlook allow an empty search base: a one-level or
		// subtree search of "" is a search of the bound user's people unit.
		base = basePeople
	default:
		base = classifyBase(req.Base, domain)
	}
	if base == baseNone {
		return s.result(m, resNoSuchObject, "")
	}
	if req.Scope == scopeBase {
		return s.result(m, resSuccess, "")
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.srv.set.RequestTimeout)
	l, err := s.srv.dir.get(ctx, domain)
	cancel()
	// The wait may have used the whole request timeout: the answer gets its
	// own, or a reply written past the deadline would be cut mid-record.
	s.deadline(s.srv.set.RequestTimeout)
	if err != nil {
		s.srv.logger.Warn("ldap-directory: listing failed", "user_id", s.userID)
		return s.result(m, resUnavailable, "unavailable")
	}

	limit := s.srv.set.SizeLimit
	if req.SizeLimit > 0 && req.SizeLimit < limit {
		limit = req.SizeLimit
	}
	want := slots(req.Attrs)
	dnSuffix := ",ou=people," + domainDN(domain)
	deadline := time.Now().Add(s.srv.set.RequestTimeout)

	sent, code := 0, resSuccess
	for i := range l.entries {
		if i&255 == 255 && time.Now().After(deadline) {
			code = resUnavailable
			break
		}
		e := &l.entries[i]
		if req.Filter.eval(e) != triTrue {
			continue
		}
		if sent >= limit {
			code = resSizeLimitExceeded
			break
		}
		attrs := make([]attrValues, 0, len(want))
		for _, sl := range want {
			if len(e.raw[sl]) > 0 {
				attrs = append(attrs, attrValues{name: attrNames[sl], values: e.raw[sl]})
			}
		}
		if !s.send(encEntry(m.ID, "mail="+ldap.EscapeDN(e.address)+dnSuffix, attrs, req.TypesOnly)) {
			return false
		}
		sent++
	}
	// Log before the reply, so the line exists by the time the client sees
	// the result.
	s.srv.logger.Info("ldap-directory: search", "user_id", s.userID, "entries", sent, "result", code, "filter_nodes", req.Filter.nodes())
	return s.reply(encResult(m.ID, tagSearchDone, code, ""))
}

func (s *session) rootDSE(m *Message, req *SearchRequest, domain string) bool {
	vals := map[string][]string{
		"supportedLDAPVersion": {"3"},
	}
	if domain != "" {
		vals["namingContexts"] = []string{domainDN(domain)}
	}
	// StartTLS is not advertised: the rootDSE needs a bound session, which
	// needs TLS, so the extension would never be listed when it applies.
	// Clients are configured for StartTLS (or LDAPS) instead.
	order := []string{"supportedLDAPVersion", "namingContexts"}
	var attrs []attrValues
	for _, name := range order {
		v, ok := vals[name]
		if !ok || !wantsRoot(req.Attrs, name) {
			continue
		}
		attrs = append(attrs, attrValues{name: name, values: v})
	}
	if !s.send(encEntry(m.ID, "", attrs, req.TypesOnly)) {
		return false
	}
	return s.reply(encResult(m.ID, tagSearchDone, resSuccess, ""))
}

func wantsRoot(req []string, name string) bool {
	if len(req) == 0 {
		return true
	}
	for _, a := range req {
		if a == "*" || a == "+" || strings.EqualFold(a, name) {
			return true
		}
	}
	return false
}
