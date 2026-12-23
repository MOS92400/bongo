package pop3

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

// lineClient is the client end of a session that runs over net.Pipe, so no
// socket is opened. A pipe has no buffer: every write is made from its own
// goroutine, because the server may stop reading a line part way and answer.
type lineClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
	// done is closed when session.handle has returned.
	done chan struct{}
}

// startLineSession runs a session and reads its greeting. With useTLS the
// client upgrades with STLS first, so the lines that follow are read by the
// reader the session builds for the TLS connection.
func startLineSession(t *testing.T, useTLS bool) *lineClient {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	// Nothing below may hang the test run, whatever the server does.
	_ = clientConn.SetDeadline(time.Now().Add(10 * time.Second))

	// The client verifies the server's test certificate, which names 127.0.0.1.
	var tlsCfg, clientCfg *tls.Config
	if useTLS {
		tlsCfg = testTLSConfig(t)
		leaf, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatalf("parse test certificate: %v", err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		clientCfg = &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	}
	s := newSession(serverConn, nil, nil, nil, nil, tlsCfg, false, false, nil, slog.New(slog.DiscardHandler))
	c := &lineClient{t: t, conn: clientConn, r: bufio.NewReader(clientConn), done: make(chan struct{})}
	go func() {
		s.handle()
		close(c.done)
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		c.wantSessionEnded()
	})

	c.wantLine("+OK bongo POP3 ready")
	if useTLS {
		c.send("STLS\r\n")
		c.wantLine("+OK begin TLS negotiation")
		tlsConn := tls.Client(clientConn, clientCfg)
		if err := tlsConn.Handshake(); err != nil {
			t.Fatalf("TLS handshake: %v", err)
		}
		c.conn = tlsConn
		c.r = bufio.NewReader(tlsConn)
	}
	return c
}

// send writes data without waiting for the server to take it. The channel
// yields the number of octets the write delivered once it has ended.
func (c *lineClient) send(data string) <-chan int {
	conn := c.conn
	sent := make(chan int, 1)
	go func() {
		n, _ := conn.Write([]byte(data))
		sent <- n
	}()
	return sent
}

func (c *lineClient) wantLine(want string) {
	c.t.Helper()
	line, err := c.r.ReadString('\n')
	if err != nil {
		c.t.Fatalf("read: %v, want %q", err, want)
	}
	if got := strings.TrimRight(line, "\r\n"); got != want {
		c.t.Fatalf("reply = %q, want %q", got, want)
	}
}

// wantClosed expects the server to have closed the connection.
func (c *lineClient) wantClosed() {
	c.t.Helper()
	if b, err := c.r.ReadByte(); err == nil {
		c.t.Fatalf("read %q, want the connection closed", b)
	}
	c.wantSessionEnded()
}

func (c *lineClient) wantSessionEnded() {
	c.t.Helper()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		c.t.Fatal("session did not end")
	}
}

func transportName(useTLS bool) string {
	if useTLS {
		return "after STLS"
	}
	return "plain"
}

// A line of exactly maxCommandLineLength octets, CRLF included, is still a
// command, and the session goes on after it.
func TestCommandLineAtLimitIsAccepted(t *testing.T) {
	line := "USER " + strings.Repeat("a", maxCommandLineLength-len("USER \r\n")) + "\r\n"
	if len(line) != maxCommandLineLength {
		t.Fatalf("test line is %d octets, want %d", len(line), maxCommandLineLength)
	}
	for _, useTLS := range []bool{false, true} {
		t.Run(transportName(useTLS), func(t *testing.T) {
			c := startLineSession(t, useTLS)
			c.send(line)
			c.wantLine("+OK")
			c.send("NOOP\r\n")
			c.wantLine("-ERR not authenticated")
		})
	}
}

// A line longer than maxCommandLineLength is refused and the connection is
// closed, before login, on a plain connection and on the reader built after
// STLS. On the plain connection the server must also stop reading: it takes no
// more of the line than its fixed buffer holds.
func TestCommandLineOverLimitClosesConnection(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{
			name: "one octet over the limit",
			data: "USER " + strings.Repeat("a", maxCommandLineLength+1-len("USER \r\n")) + "\r\n",
		},
		{
			name: "no line terminator",
			data: strings.Repeat("A", 1<<20),
		},
	}
	for _, tt := range tests {
		for _, useTLS := range []bool{false, true} {
			t.Run(tt.name+"/"+transportName(useTLS), func(t *testing.T) {
				c := startLineSession(t, useTLS)
				sent := c.send(tt.data)
				c.wantLine("-ERR command line too long")
				c.wantClosed()

				// A TLS client hands over whole records, so the count of
				// octets taken is only exact on the plain connection.
				if useTLS {
					return
				}
				select {
				case n := <-sent:
					if n > maxCommandLineLength {
						t.Fatalf("server read %d octets of an over-long line, want at most %d", n, maxCommandLineLength)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("write of the over-long line did not end")
				}
			})
		}
	}
}
