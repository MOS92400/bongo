package netx

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/bongo-project/bongo/internal/observability"
)

// HelloTimeout bounds the wait for the first TLS record (the ClientHello). It
// runs before any slot is taken, so a client that connects and sends nothing
// costs only its own goroutine and connection slot, never a handshake slot.
const HelloTimeout = 5 * time.Second

// HandshakeTimeout bounds one TLS handshake once the ClientHello has arrived,
// slot wait excluded. A client that stalls mid-handshake holds a slot for at
// most this long.
const HandshakeTimeout = 4 * time.Second

// maxHelloRecord bounds the first record read ahead of the handshake (the TLS
// record limit plus its overhead).
const maxHelloRecord = 16384 + 2048

// HandshakeGate is a counting semaphore for TLS handshakes, shared by every
// implicit-TLS listener of a node. A handshake is the CPU-bound part of a
// connection (key exchange and signature), so capping it keeps a reconnect
// wave from starving the logins already established. One source address may
// hold only a fraction of the slots, so a single host cannot starve the rest.
type HandshakeGate struct {
	slots chan struct{}
	wait  time.Duration
	perIP int

	mu  sync.Mutex
	ips map[string]*ipSlots
}

type ipSlots struct {
	ch   chan struct{}
	refs int
}

// NewHandshakeGate returns a gate of slots concurrent handshakes (at least 1)
// whose waiters give up after wait. One source IP may hold at most a quarter of
// the slots (at least 1).
func NewHandshakeGate(slots int, wait time.Duration) *HandshakeGate {
	if slots < 1 {
		slots = 1
	}
	perIP := slots / 4
	if perIP < 1 {
		perIP = 1
	}
	return &HandshakeGate{slots: make(chan struct{}, slots), wait: wait, perIP: perIP,
		ips: make(map[string]*ipSlots)}
}

func sem(ctx context.Context, ch chan struct{}, wait time.Duration) bool {
	select {
	case ch <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case ch <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// acquire takes a per-source slot and then a global slot, waiting at most
// g.wait for each or until ctx ends. The per-source slot is taken first so a
// source over its share never occupies a global slot while it waits.
func (g *HandshakeGate) acquire(ctx context.Context, ip string) bool {
	g.mu.Lock()
	e := g.ips[ip]
	if e == nil {
		e = &ipSlots{ch: make(chan struct{}, g.perIP)}
		g.ips[ip] = e
	}
	e.refs++
	g.mu.Unlock()
	if sem(ctx, e.ch, g.wait) {
		if sem(ctx, g.slots, g.wait) {
			return true
		}
		<-e.ch
	}
	g.dropIP(ip, e)
	return false
}

func (g *HandshakeGate) dropIP(ip string, e *ipSlots) {
	g.mu.Lock()
	e.refs--
	if e.refs == 0 {
		delete(g.ips, ip)
	}
	g.mu.Unlock()
}

func (g *HandshakeGate) release(ip string) {
	<-g.slots
	g.mu.Lock()
	e := g.ips[ip]
	g.mu.Unlock()
	if e != nil {
		<-e.ch
		g.dropIP(ip, e)
	}
}

// replayConn replays bytes already read from the connection before reading on.
type replayConn struct {
	net.Conn
	buf []byte
}

func (p *replayConn) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// readHello reads the first TLS record of c under HelloTimeout without
// consuming it: the bytes are replayed to the handshake. A first byte that is
// not a handshake record is passed on at once; the handshake rejects it.
func readHello(c net.Conn) (*replayConn, error) {
	if err := c.SetReadDeadline(time.Now().Add(HelloTimeout)); err != nil {
		return nil, err
	}
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr[:1]); err != nil {
		return nil, err
	}
	buf := hdr[:1]
	if hdr[0] == 0x16 {
		if _, err := io.ReadFull(c, hdr[1:]); err != nil {
			return nil, err
		}
		n := int(hdr[3])<<8 | int(hdr[4])
		if n > maxHelloRecord {
			n = maxHelloRecord
		}
		body := make([]byte, 5+n)
		copy(body, hdr)
		if _, err := io.ReadFull(c, body[5:]); err != nil {
			return nil, err
		}
		buf = body
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return &replayConn{Conn: c, buf: buf}, nil
}

// tlsListener accepts raw connections from inner and completes the TLS
// handshake of each in its own goroutine, behind the gate, before handing the
// connection to Accept. Accept therefore never serialises on a handshake, and
// the connection it returns is a real, already handshaken *tls.Conn: go-imap
// and go-smtp type-assert it to detect TLS, so it must not be wrapped.
//
// The refusal is a close with no bytes sent: nothing can be said before the
// handshake on an implicit-TLS port. It is counted in
// bongo_tls_handshake_refused_total.
type tlsListener struct {
	inner    net.Listener
	cfg      *tls.Config
	gate     *HandshakeGate
	protocol string

	ready  chan *tls.Conn
	errs   chan error
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	closeOnce sync.Once
	closeErr  error
}

// NewTLSListener wraps inner like tls.NewListener, with every handshake behind
// gate. protocol labels the refusal metric (observability.Protocol*). Close
// stops the accept loop and every handshake goroutine. A nil gate means no cap:
// it returns tls.NewListener(inner, cfg).
func NewTLSListener(inner net.Listener, cfg *tls.Config, gate *HandshakeGate, protocol string) net.Listener {
	if gate == nil {
		return tls.NewListener(inner, cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &tlsListener{inner: inner, cfg: cfg, gate: gate, protocol: protocol,
		ready: make(chan *tls.Conn), errs: make(chan error), ctx: ctx, cancel: cancel}
	l.wg.Add(1)
	go l.acceptLoop()
	return l
}

func (l *tlsListener) acceptLoop() {
	defer l.wg.Done()
	for {
		c, err := l.inner.Accept()
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				l.cancel()
				return
			}
			// Hand the error to Accept, as tls.NewListener would; the server
			// decides whether it is fatal. Pause so a persistent error (out of
			// file descriptors) does not spin.
			select {
			case l.errs <- err:
			case <-l.ctx.Done():
				return
			}
			select {
			case <-time.After(5 * time.Millisecond):
			case <-l.ctx.Done():
				return
			}
			continue
		}
		l.wg.Add(1)
		go l.handshake(c)
	}
}

func (l *tlsListener) handshake(c net.Conn) {
	defer l.wg.Done()
	// Close of the listener must interrupt a read that waits for the hello.
	stop := context.AfterFunc(l.ctx, func() { _ = c.Close() })
	defer stop()
	// Wait for the ClientHello before taking a slot: an idle connection must
	// not hold one.
	pc, err := readHello(c)
	if err != nil {
		_ = c.Close()
		return
	}
	ip := "unknown"
	if host, _, serr := net.SplitHostPort(c.RemoteAddr().String()); serr == nil {
		ip = host
	}
	if !l.gate.acquire(l.ctx, ip) {
		if l.ctx.Err() == nil {
			observability.TLSHandshakeRefused.WithLabelValues(l.protocol).Inc()
		}
		_ = c.Close()
		return
	}
	tc := tls.Server(pc, l.cfg)
	hctx, cancel := context.WithTimeout(l.ctx, HandshakeTimeout)
	err = tc.HandshakeContext(hctx)
	cancel()
	l.gate.release(ip)
	if err != nil {
		_ = c.Close()
		return
	}
	select {
	case l.ready <- tc:
	case <-l.ctx.Done():
		_ = tc.Close()
	}
}

// Accept returns the next handshaken connection.
func (l *tlsListener) Accept() (net.Conn, error) {
	select {
	case tc := <-l.ready:
		return tc, nil
	case err := <-l.errs:
		return nil, err
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

// Close stops accepting, aborts every handshake in flight and waits for the
// goroutines to finish.
func (l *tlsListener) Close() error {
	l.closeOnce.Do(func() {
		l.closeErr = l.inner.Close()
		l.cancel()
		l.wg.Wait()
	})
	if errors.Is(l.closeErr, net.ErrClosed) {
		return nil
	}
	return l.closeErr
}

func (l *tlsListener) Addr() net.Addr { return l.inner.Addr() }
