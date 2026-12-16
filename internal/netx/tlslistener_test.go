package netx

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"runtime"
	"testing"
	"time"
)

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func listenTLS(t *testing.T, gate *HandshakeGate) net.Listener {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewTLSListener(raw, testTLSConfig(t), gate, "imap")
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func dialTLS(addr string) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: 2 * time.Second}
	return tls.DialWithDialer(d, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test certificate
}

// Accept returns a real, already handshaken *tls.Conn: go-imap and go-smtp
// type-assert it, so a wrapper type would silently disable TLS detection.
func TestTLSListenerReturnsHandshakenTLSConn(t *testing.T) {
	l := listenTLS(t, NewHandshakeGate(2, time.Second))
	go func() {
		c, err := dialTLS(l.Addr().String())
		if err == nil {
			defer c.Close()
			_, _ = c.Write([]byte("hi"))
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc, ok := c.(*tls.Conn)
	if !ok {
		t.Fatalf("Accept returned %T, want *tls.Conn", c)
	}
	if !tc.ConnectionState().HandshakeComplete {
		t.Fatal("handshake not complete when Accept returned")
	}
}

// With the only slot held, a new connection waits the bounded time and is then
// closed with no bytes sent; once the slot frees, connections go through.
func TestTLSListenerRefusesOverTheCap(t *testing.T) {
	gate := NewHandshakeGate(1, 50*time.Millisecond)
	l := listenTLS(t, gate)
	if !gate.acquire(t.Context(), "other") {
		t.Fatal("could not take the slot")
	}

	// A real client: the ClientHello arrives, the slot is taken, so the server
	// closes the connection after the wait without answering.
	start := time.Now()
	if c, err := dialTLS(l.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("handshake succeeded with every slot held")
	}
	if d := time.Since(start); d < 40*time.Millisecond {
		t.Fatalf("closed after %v, before the wait", d)
	}

	gate.release("other")
	go func() {
		if c, err := dialTLS(l.Addr().String()); err == nil {
			defer c.Close()
			_, _ = c.Write([]byte("x"))
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// A stalled handshake does not stop Accept from returning other connections.
func TestTLSListenerAcceptDoesNotSerialise(t *testing.T) {
	l := listenTLS(t, NewHandshakeGate(4, time.Second))
	stalled, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	go func() {
		if c, err := dialTLS(l.Addr().String()); err == nil {
			defer c.Close()
			_, _ = c.Write([]byte("x"))
		}
	}()
	done := make(chan struct{})
	go func() {
		c, err := l.Accept()
		if err == nil {
			_ = c.Close()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Accept blocked behind a stalled handshake")
	}
}

// Close stops the accept loop and aborts handshakes in flight and waiters.
func TestTLSListenerCloseStopsGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	gate := NewHandshakeGate(1, time.Minute)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewTLSListener(raw, testTLSConfig(t), gate, "imap")
	var conns []net.Conn
	for range 3 { // idle connections waiting for a ClientHello
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	for range 3 { // handshakes in flight or waiting for the slot
		go func() {
			if c, err := dialTLS(l.Addr().String()); err == nil {
				_ = c.Close()
			}
		}()
	}
	time.Sleep(100 * time.Millisecond)
	closed := make(chan struct{})
	go func() { _ = l.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return")
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if _, err := l.Accept(); err == nil {
		t.Fatal("Accept after Close succeeded")
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+2 {
		t.Fatalf("%d goroutines after Close, %d before", n, before)
	}
}

// Connections that send nothing, or only part of a ClientHello, hold no slot:
// with as many of them as there are slots, an honest client still completes.
func TestTLSListenerIdleConnectionsHoldNoSlot(t *testing.T) {
	const slots = 4
	l := listenTLS(t, NewHandshakeGate(slots, time.Second))
	for range slots * 2 {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		// A TLS record header promising a body that never comes.
		_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x00, 0xc8})
	}
	for range slots {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	go func() {
		if c, err := dialTLS(l.Addr().String()); err == nil {
			defer c.Close()
			_, _ = c.Write([]byte("x"))
		}
	}()
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			_ = c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("honest client starved by stalled connections")
	}
}

// One source cannot hold more than its share of the slots.
func TestHandshakeGatePerSourceShare(t *testing.T) {
	g := NewHandshakeGate(8, 30*time.Millisecond) // two per source
	for range 2 {
		if !g.acquire(t.Context(), "a") {
			t.Fatal("source a refused within its share")
		}
	}
	if g.acquire(t.Context(), "a") {
		t.Fatal("source a took more than its share")
	}
	if !g.acquire(t.Context(), "b") {
		t.Fatal("source b starved by source a")
	}
}

// A nil gate means no cap: the listener is the standard library's, so
// handshakes run lazily on first read as before.
func TestNewTLSListenerNilGateIsStandard(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewTLSListener(raw, testTLSConfig(t), nil, "imap")
	defer l.Close()
	if _, ok := l.(*tlsListener); ok {
		t.Fatal("nil gate returned the gated listener")
	}
	go func() {
		if c, err := dialTLS(l.Addr().String()); err == nil {
			_, _ = c.Write([]byte("hi"))
			_ = c.Close()
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, ok := c.(*tls.Conn); !ok {
		t.Fatalf("Accept returned %T, want *tls.Conn", c)
	}
}
