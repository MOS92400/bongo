package imap

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"golang.org/x/net/netutil"

	"github.com/bongo-project/bongo/internal/authlimit"
	"github.com/bongo-project/bongo/internal/netx"
	"github.com/bongo-project/bongo/internal/observability"
	"github.com/bongo-project/bongo/internal/store"
)

const (
	// imapMaxAuthFailures is the number of failed LOGINs from a source IP
	// tolerated before further attempts are throttled.
	imapMaxAuthFailures = 5
	// imapAuthFailWindow is the lockout/forget window for auth-failure counting.
	imapAuthFailWindow = 15 * time.Minute
)

// Server wraps the go-imap v2 IMAP server.
type Server struct {
	server    *imapserver.Server
	tlsServer *imapserver.Server
	logger    *slog.Logger

	plainListener net.Listener
	tlsListener   net.Listener

	// connLimit is shared by the plain and TLS servers so one client cannot
	// double its allowance by mixing port 143 and 993. maxConn is applied per
	// listener (netutil.LimitListener), as SMTP does.
	connLimit *netx.PerIPLimiter
	maxConn   int

	// handshakes caps concurrent implicit-TLS handshakes on port 993; nil
	// means uncapped (SetTLSHandshakeGate, before Listen).
	handshakes *netx.HandshakeGate

	// quota is read when each session is created, so SetQuotaChecker takes
	// effect for connections accepted after the call, even after Listen.
	quota atomic.Pointer[quotaChecker]

	// storage is read the same way as quota.
	storage atomic.Pointer[storageGate]

	// namespaces is read the same way; nil means the defaults.
	namespaces atomic.Pointer[store.IMAPNamespaces]

	// acl resolves shared folders, read the same way. Nil means nothing under
	// the other-users prefix resolves.
	acl atomic.Pointer[store.ACLStore]

	// share is what SETACL resolves and writes with, read the same way.
	share atomic.Pointer[shareDeps]

	// spam turns a client's spam report into Bayes training, read the same
	// way. Nil means client reports train nothing.
	spam atomic.Pointer[spamReporter]

	// newSession is the factory handed to go-imap; kept so tests can build a
	// session exactly as an accepted connection would.
	newSession func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error)
}

// NewServer creates an IMAP server.
func NewServer(
	authenticator profileAuthenticator,
	pebble *store.PebbleStore,
	blobs *store.BlobStore,
	mailboxes *store.MailboxStore,
	tags *store.TagStore,
	metadata *store.MetadataManager,
	search *store.SearchManager,
	notifier *Notifier,
	tlsCfg *tls.Config,
	isDev bool,
	logger *slog.Logger,
) *Server {
	caps := imap.CapSet{
		imap.CapIMAP4rev1: {},
		imap.CapIdle:      {},
		imap.CapUIDPlus:   {},
		imap.CapMove:      {},
		// Needs session.Namespace: go-imap panics at connection start when
		// the capability is advertised without it (see the assertion in
		// backend.go).
		imap.CapNamespace: {},
	}

	// Shared across all connections so per-IP failure counts survive reconnects
	// (go-imap creates a new session per connection).
	authLimiter := authlimit.New(imapMaxAuthFailures, imapAuthFailWindow)

	// Starts at the default so a lost SetConnectionLimits call fails safe.
	connLimit := netx.NewPerIPLimiter(netx.DefaultMaxConnectionsPerIP)

	var s *Server
	newSession := func(conn *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
		var remoteIP net.IP
		if conn != nil {
			if nc := conn.NetConn(); nc != nil {
				if tcpAddr, ok := nc.RemoteAddr().(*net.TCPAddr); ok {
					remoteIP = tcpAddr.IP
				}
			}
		}
		var qc quotaChecker
		if p := s.quota.Load(); p != nil {
			qc = *p
		}
		var sg storageGate
		if p := s.storage.Load(); p != nil {
			sg = *p
		}
		ns := store.DefaultIMAPNamespaces()
		if p := s.namespaces.Load(); p != nil {
			ns = *p
		}
		var sd shareDeps
		if p := s.share.Load(); p != nil {
			sd = *p
		}
		var sr spamReporter
		if p := s.spam.Load(); p != nil {
			sr = *p
		}
		sess := &session{
			spam:        sr,
			share:       sd,
			namespaces:  ns,
			acl:         s.acl.Load(),
			quota:       qc,
			storage:     sg,
			auth:        authenticator,
			pebble:      pebble,
			blobs:       blobs,
			mailboxes:   mailboxes,
			tags:        tags,
			metadata:    metadata,
			search:      search,
			notifier:    notifier,
			logger:      logger,
			remoteIP:    remoteIP,
			conn:        conn,
			authLimiter: authLimiter,
		}
		greeting := &imapserver.GreetingData{}
		return sess, greeting, nil
	}

	opts := &imapserver.Options{
		NewSession:   newSession,
		Caps:         caps,
		TLSConfig:    tlsCfg,
		InsecureAuth: isDev,
		Logger:       observability.IMAPLibraryLogger(logger),
	}

	s = &Server{
		server:    imapserver.New(opts),
		logger:    logger,
		connLimit: connLimit,
		maxConn:   netx.DefaultMaxConnections,

		newSession: newSession,
	}

	// For implicit TLS (port 993/1993), create a separate server instance.
	if tlsCfg != nil {
		tlsOpts := &imapserver.Options{
			NewSession:   newSession,
			Caps:         caps,
			InsecureAuth: true, // Already on TLS
			Logger:       opts.Logger,
		}
		s.tlsServer = imapserver.New(tlsOpts)
	}

	return s
}

// SetQuotaChecker installs the storage-quota checker that gates APPEND. Nil
// (the default) disables the check. Safe to call after Listen: it applies to
// sessions created afterwards.
func (s *Server) SetQuotaChecker(qc quotaChecker) {
	if qc == nil {
		s.quota.Store(nil)
		return
	}
	s.quota.Store(&qc)
}

// SetStorageGate installs the free-space gate that gates APPEND. Nil disables
// it. Like SetQuotaChecker it applies to sessions created afterwards, so call it
// before the first connection is accepted.
func (s *Server) SetStorageGate(g storageGate) {
	if g == nil {
		s.storage.Store(nil)
		return
	}
	s.storage.Store(&g)
}

// SetACLStore installs the grant store that shared folders are resolved
// against. Without it nothing under the other-users prefix resolves. Like
// SetQuotaChecker it applies to sessions created afterwards.
func (s *Server) SetACLStore(a *store.ACLStore) {
	s.acl.Store(a)
}

// SetSpamReporter installs the reporter that trains the Bayes filter from a
// client's spam reports (a move into or out of Junk, $Junk and $NotJunk). It
// should be the instance the web handlers use, so both share one budget. Nil
// disables training. Like SetQuotaChecker it applies to sessions created
// afterwards.
func (s *Server) SetSpamReporter(r spamReporter) {
	if r == nil {
		s.spam.Store(nil)
		return
	}
	s.spam.Store(&r)
}

// SetNamespacePrefixes sets the NAMESPACE prefixes for other users' and shared
// mailboxes, and with them the folder names CREATE and RENAME refuse. An empty
// value falls back to its default. Like SetQuotaChecker it applies to sessions
// created afterwards, so call it before the first connection is accepted.
func (s *Server) SetNamespacePrefixes(otherUsers, shared string) {
	ns := store.IMAPNamespaces{OtherUsers: otherUsers, Shared: shared}.OrDefaults()
	s.namespaces.Store(&ns)
}

// SetTLSHandshakeGate caps concurrent implicit-TLS handshakes on port 993.
// Call before Listen.
func (s *Server) SetTLSHandshakeGate(g *netx.HandshakeGate) { s.handshakes = g }

// SetConnectionLimits sets the per-listener concurrent connection cap and the
// per-IP cap. maxConn <= 0 falls back to the default; maxPerIP <= 0 disables
// the per-IP cap. Call before Listen.
func (s *Server) SetConnectionLimits(maxConn, maxPerIP int) {
	if maxConn <= 0 {
		maxConn = netx.DefaultMaxConnections
	}
	s.maxConn = maxConn
	s.connLimit.SetMax(maxPerIP)
}

// Listen binds the IMAP listeners. When proxyProtocol is set, the PROXY header
// is read before TLS so the real client IP is preserved behind a TCP proxy;
// it is honoured only from peers listed in trust.
func (s *Server) Listen(addr, addrTLS string, tlsCfg *tls.Config, proxyProtocol bool, trust *netx.TrustedProxies) error {
	if s.maxConn <= 0 {
		s.maxConn = netx.DefaultMaxConnections
	}
	conns := observability.ProtocolConns(observability.ProtocolIMAP)
	plain, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("imap listen %s: %w", addr, err)
	}
	s.plainListener = netx.LimitPerIP(netx.MaybeProxyProtocol(netutil.LimitListener(plain, s.maxConn), proxyProtocol, trust, netx.WithRejectLogger(s.logger)), s.connLimit, netx.WithConnMetrics(conns.Open, conns.Accepted))
	s.logger.Info("imap: listening", "addr", s.plainListener.Addr(), "max_conn", s.maxConn, "max_per_ip", s.connLimit.Max())

	if addrTLS != "" && tlsCfg != nil {
		rawTLS, err := net.Listen("tcp", addrTLS)
		if err != nil {
			if closeErr := s.plainListener.Close(); closeErr != nil {
				s.logger.Warn("imap: failed to close plain listener after TLS listen failure", "error", closeErr)
			}
			return fmt.Errorf("imaps listen %s: %w", addrTLS, err)
		}
		// PROXY header must be read before the TLS handshake, so wrap the raw
		// listener first and layer TLS on top.
		tlsInner := netx.LimitPerIP(netx.MaybeProxyProtocol(netutil.LimitListener(rawTLS, s.maxConn), proxyProtocol, trust, netx.WithRejectLogger(s.logger)), s.connLimit, netx.WithConnMetrics(conns.Open, conns.Accepted))
		s.tlsListener = netx.NewTLSListener(tlsInner, tlsCfg, s.handshakes, observability.ProtocolIMAP)
		s.logger.Info("imaps: listening", "addr", s.tlsListener.Addr(), "max_conn", s.maxConn, "max_per_ip", s.connLimit.Max())
	}

	return nil
}

// Serve starts accepting connections. Blocks until error.
func (s *Server) Serve() error {
	errCh := make(chan error, 2)

	go func() {
		errCh <- s.server.Serve(s.plainListener)
	}()

	if s.tlsServer != nil && s.tlsListener != nil {
		go func() {
			errCh <- s.tlsServer.Serve(s.tlsListener)
		}()
	}

	return <-errCh
}

// PlainAddr returns the plain IMAP listener address.
func (s *Server) PlainAddr() string {
	if s.plainListener != nil {
		return s.plainListener.Addr().String()
	}
	return ""
}

// Close stops the IMAP server.
func (s *Server) Close() error {
	var errs []error
	if s.server != nil {
		if err := s.server.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.tlsServer != nil {
		if err := s.tlsServer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("imap close: %v", errs)
	}
	return nil
}
