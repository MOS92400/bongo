package imap

import (
	"bufio"
	"crypto/tls"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/netx"
)

// Behind the handshake gate the listener still hands go-imap a real
// *tls.Conn: the session is recognised as TLS (no LOGINDISABLED, no STARTTLS
// offered again) and plain authentication is advertised.
func TestIMAPSBehindHandshakeGateIsStillRecognisedAsTLS(t *testing.T) {
	tlsCfg := selfSignedConfig(t)
	s := NewServer(nil, nil, nil, nil, nil, nil, nil, nil, tlsCfg, false, slog.New(slog.DiscardHandler))
	s.SetTLSHandshakeGate(netx.NewHandshakeGate(2, time.Second))
	if err := s.Listen("127.0.0.1:0", "127.0.0.1:0", tlsCfg, false, nil); err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	t.Cleanup(func() { _ = s.Close() })

	raw, err := net.Dial("tcp", s.tlsListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test only
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	if _, err := r.ReadString('\n'); err != nil { // greeting
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("a1 CAPABILITY\r\n")); err != nil {
		t.Fatal(err)
	}
	var caps string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		caps += line
		if strings.HasPrefix(line, "a1 ") {
			break
		}
	}
	if strings.Contains(caps, "LOGINDISABLED") || strings.Contains(caps, "STARTTLS") {
		t.Fatalf("session not recognised as TLS: %s", caps)
	}
	if !strings.Contains(caps, "AUTH=PLAIN") {
		t.Fatalf("AUTH=PLAIN not offered: %s", caps)
	}
}
