package ldapd

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/netutil"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/authlimit"
	"github.com/bongo-project/bongo/internal/netx"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// Bind brute-force defence, the same as POP3, IMAP and DAV: block a source
// address after this many failures within the window.
const (
	maxAuthFailures = 5
	authFailWindow  = 15 * time.Minute
)

// Authenticator is what the server needs of the account backend: credentials
// checked together with the profile they were checked against, and the live
// account state. *auth.LocalAuth satisfies it.
type Authenticator interface {
	AuthenticateProtocolUncached(feature, username, password string) (string, *bongov1.UserProfile, string, error)
	AccountState(userID, appPasswordID, feature string) (auth.AccountState, error)
}

// Settings are the operator's limits. A zero value is replaced by the default.
type Settings struct {
	// SizeLimit caps the entries of one search.
	SizeLimit int
	// MaxConnections is the concurrent connection cap per listener
	// (default 200).
	MaxConnections int
	// MaxConnectionsPerIP is the per-source-address cap; 0 means the netx
	// default.
	MaxConnectionsPerIP int
	// RequestsPerSecond is the per-connection request rate (burst twice it).
	RequestsPerSecond int
	// IdleTimeout is how long a bound connection may wait between requests.
	// An unbound one waits at most RequestTimeout.
	IdleTimeout time.Duration
	// RequestTimeout bounds reading the rest of a request, one operation's
	// writes and a TLS handshake.
	RequestTimeout time.Duration
}

// Defaults for Settings.
const (
	DefaultSizeLimit = 100
	// DefaultMaxConnections is lower than the other listeners' shared
	// default: directory lookups are short and few clients hold a session.
	DefaultMaxConnections    = 200
	DefaultRequestsPerSecond = 10
	DefaultIdleTimeout       = 5 * time.Minute
	DefaultRequestTimeout    = 10 * time.Second
)

func (s Settings) withDefaults() Settings {
	if s.SizeLimit <= 0 {
		s.SizeLimit = DefaultSizeLimit
	}
	if s.MaxConnections <= 0 {
		s.MaxConnections = DefaultMaxConnections
	}
	if s.MaxConnectionsPerIP <= 0 {
		s.MaxConnectionsPerIP = netx.DefaultMaxConnectionsPerIP
	}
	if s.RequestsPerSecond <= 0 {
		s.RequestsPerSecond = DefaultRequestsPerSecond
	}
	if s.IdleTimeout <= 0 {
		s.IdleTimeout = DefaultIdleTimeout
	}
	if s.RequestTimeout <= 0 {
		s.RequestTimeout = DefaultRequestTimeout
	}
	return s
}

// boundListener is a bound listener and whether its connections are TLS from
// the first byte (LDAPS) or upgrade with StartTLS.
type boundListener struct {
	ln       net.Listener
	implicit bool
}

// Server is the LDAP directory server.
type Server struct {
	auth    Authenticator
	dir     *cache
	tlsCfg  *tls.Config
	set     Settings
	limiter *authlimit.Limiter
	logger  *slog.Logger

	connLimit *netx.PerIPLimiter

	mu        sync.Mutex
	listeners []boundListener
	implicit  net.Addr
	starttls  net.Addr
	conns     map[net.Conn]struct{}
	closed    bool
	wg        sync.WaitGroup
}

// NewServer builds a server. tlsCfg is the shared mail certificate holder's
// config; without it nothing can be served, because no operation is allowed
// on a plain connection.
func NewServer(a Authenticator, dir Directory, tlsCfg *tls.Config, set Settings, logger *slog.Logger) *Server {
	set = set.withDefaults()
	return &Server{
		auth:      a,
		dir:       newCache(dir, set.RequestTimeout),
		tlsCfg:    tlsCfg,
		set:       set,
		limiter:   authlimit.New(maxAuthFailures, authFailWindow),
		logger:    logger,
		connLimit: netx.NewPerIPLimiter(set.MaxConnectionsPerIP),
		conns:     make(map[net.Conn]struct{}),
	}
}

// Listen binds the implicit-TLS (LDAPS) and StartTLS listeners; an empty
// address skips that listener.
func (s *Server) Listen(implicitAddr, startTLSAddr string) error {
	if s.tlsCfg == nil {
		return errors.New("ldap-directory: no TLS configuration")
	}
	if implicitAddr != "" {
		ln, err := s.listen(implicitAddr)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.implicit = ln.Addr()
		s.listeners = append(s.listeners, boundListener{ln: tls.NewListener(ln, s.tlsCfg), implicit: true})
		s.mu.Unlock()
		s.logger.Info("ldap-directory: listening", "addr", ln.Addr().String(), "tls", "implicit", "max_conn", s.set.MaxConnections, "max_per_ip", s.connLimit.Max())
	}
	if startTLSAddr != "" {
		ln, err := s.listen(startTLSAddr)
		if err != nil {
			_ = s.Close()
			return err
		}
		s.mu.Lock()
		s.starttls = ln.Addr()
		s.listeners = append(s.listeners, boundListener{ln: ln})
		s.mu.Unlock()
		s.logger.Info("ldap-directory: listening", "addr", ln.Addr().String(), "tls", "starttls", "max_conn", s.set.MaxConnections, "max_per_ip", s.connLimit.Max())
	}
	return nil
}

func (s *Server) listen(addr string) (net.Listener, error) {
	raw, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ldap-directory listen %s: %w", addr, err)
	}
	// The per-IP check sits inside the TLS listener, so a refused connection
	// is closed before any handshake.
	return netx.LimitPerIP(netutil.LimitListener(raw, s.set.MaxConnections), s.connLimit), nil
}

// ImplicitAddr and StartTLSAddr return the bound addresses ("" when off).
func (s *Server) ImplicitAddr() string { return addrString(s.implicit) }

// StartTLSAddr returns the StartTLS listener address, or "".
func (s *Server) StartTLSAddr() string { return addrString(s.starttls) }

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}

// Serve accepts connections on every listener and blocks until Close.
func (s *Server) Serve() error {
	s.mu.Lock()
	lns := slices.Clone(s.listeners)
	s.mu.Unlock()

	errCh := make(chan error, len(lns))
	for _, l := range lns {
		go func() { errCh <- s.acceptLoop(l.ln, l.implicit) }()
	}
	if len(lns) == 0 {
		return nil
	}
	var first error
	for range lns {
		if err := <-errCh; err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (s *Server) acceptLoop(ln net.Listener, implicit bool) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("ldap-directory accept: %w", err)
		}
		if !s.track(conn) {
			_ = conn.Close()
			return nil
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.untrack(conn)
			newSession(s, conn, implicit).run()
		}()
	}
}

func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

// Close stops the listeners, ends every connection and waits for the
// sessions to finish.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.wg.Wait()
		return nil
	}
	s.closed = true
	lns := s.listeners
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	var errs []error
	for _, l := range lns {
		if err := l.ln.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	return errors.Join(errs...)
}
