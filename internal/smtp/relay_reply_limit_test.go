package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/bongo-project/bongo/internal/config"
)

// testHELO is the EHLO name the tests present: an address literal, so no name
// is ever looked up.
const testHELO = "[127.0.0.1]"

// floodCeiling stops a flooding test remote. A relay that bounds a reply
// stops reading long before it; one that does not gets a closed connection
// instead of reading until the command timeout, so a regression fails the
// test quickly and without using much memory.
const floodCeiling = 4 * relayMaxReplySize

// endlessConn is a remote that never stops sending and takes every write.
type endlessConn struct {
	net.Conn
	read    int
	written int
}

func (c *endlessConn) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	c.read += len(p)
	return len(p), nil
}

func (c *endlessConn) Write(p []byte) (int, error) {
	c.written += len(p)
	return len(p), nil
}

// readUpTo reads from c until it fails or limit bytes have been read,
// returning the bytes read and the error.
func readUpTo(c net.Conn, limit int) (int, error) {
	buf := make([]byte, 1000)
	total := 0
	for total < limit {
		n, err := c.Read(buf)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func TestReplyLimitConn(t *testing.T) {
	remote := &endlessConn{}
	c := &replyLimitConn{Conn: remote}

	// A reply under the limit is read in full, and the next command starts a
	// new count: the limit is per reply, not per connection.
	const first = 60 * 1000
	if n, err := readUpTo(c, first); err != nil || n != first {
		t.Fatalf("read of %d bytes under the limit: got %d, err = %v", first, n, err)
	}
	if _, err := c.Write([]byte("EHLO x\r\n")); err != nil {
		t.Fatalf("write after a reply under the limit: %v", err)
	}

	before := remote.read
	n, err := readUpTo(c, floodCeiling)
	if !errors.Is(err, errReplyTooLarge) {
		t.Fatalf("read past the limit: err = %v, want errReplyTooLarge", err)
	}
	if n != relayMaxReplySize {
		t.Errorf("read %d bytes of one reply, want exactly the limit %d", n, relayMaxReplySize)
	}
	if got := remote.read - before; got != relayMaxReplySize {
		t.Errorf("took %d bytes from the remote for one reply, want %d", got, relayMaxReplySize)
	}

	// Once a reply has passed the limit the connection stays refused: nothing
	// more is taken from the remote and nothing more is sent to it.
	taken, sent := remote.read, remote.written
	if _, err := c.Read(make([]byte, 100)); !errors.Is(err, errReplyTooLarge) {
		t.Errorf("second read past the limit: err = %v, want errReplyTooLarge", err)
	}
	if _, err := c.Write([]byte("MAIL FROM:<>\r\n")); !errors.Is(err, errReplyTooLarge) {
		t.Errorf("write after an oversized reply: err = %v, want errReplyTooLarge", err)
	}
	if remote.read != taken || remote.written != sent {
		t.Errorf("remote saw %d more bytes read and %d more written after the limit, want none",
			remote.read-taken, remote.written-sent)
	}
}

// floodRemote plays the remote end of an in-memory relay connection. It sends
// each reply of script and waits for one command line after it (an empty
// reply only waits), then sends head followed by chunk over and over until
// the relay stops reading or floodCeiling is reached. The channel reports how
// many bytes of that last reply the relay took.
func floodRemote(remote net.Conn, script []string, head, chunk string) <-chan int {
	taken := make(chan int, 1)
	go func() {
		defer func() { _ = remote.Close() }()
		r := bufio.NewReader(remote)
		for _, reply := range script {
			if reply != "" {
				if _, err := remote.Write([]byte(reply)); err != nil {
					taken <- 0
					return
				}
			}
			if _, err := r.ReadString('\n'); err != nil {
				taken <- 0
				return
			}
		}
		n, err := remote.Write([]byte(head))
		total := n
		for err == nil && total < floodCeiling {
			n, err = remote.Write([]byte(chunk))
			total += n
		}
		taken <- total
	}()
	return taken
}

// A remote MX must not be able to make the relay buffer an unbounded reply
// before the go-smtp client takes over: the greeting, the EHLO reply and the
// HELO reply are each read up to relayMaxReplySize and no further.
func TestProbeSTARTTLSBoundsReply(t *testing.T) {
	greeting := "220 ESMTP ready\r\n"
	tests := []struct {
		name   string
		script []string
		head   string
		chunk  string
	}{
		{
			name:  "greeting line that never ends",
			head:  "220-",
			chunk: strings.Repeat("x", 1024),
		},
		{
			// The line is cut off at the limit and parses as a complete
			// greeting; the relay must still not go on with the session.
			name:  "final greeting line that never ends",
			head:  "220-ESMTP\r\n220 ",
			chunk: strings.Repeat("x", 1024),
		},
		{
			name:  "greeting continuation lines that never end",
			chunk: "220-x\r\n",
		},
		{
			name:   "EHLO continuation lines that never end",
			script: []string{greeting},
			chunk:  "250-x\r\n",
		},
		{
			name:   "HELO continuation lines that never end",
			script: []string{greeting, "502 5.5.1 EHLO not implemented\r\n"},
			chunk:  "250-x\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local, remote := net.Pipe()
			taken := floodRemote(remote, tt.script, tt.head, tt.chunk)

			offered, err := probeSTARTTLS(local, testHELO)
			_ = local.Close()

			if !errors.Is(err, errReplyTooLarge) {
				t.Fatalf("probeSTARTTLS: offered = %v, err = %v, want errReplyTooLarge", offered, err)
			}
			if n := <-taken; n > relayMaxReplySize {
				t.Errorf("relay took %d bytes of one reply, want at most %d", n, relayMaxReplySize)
			}
		})
	}
}

// The limit is per reply and well above real replies: a long greeting and a
// long EHLO reply, together larger than the limit, are both read, and the
// STARTTLS offer at the end of the EHLO reply is still seen.
func TestProbeSTARTTLSAcceptsLongReplies(t *testing.T) {
	long := func(code string) string {
		return strings.Repeat(code+"-"+strings.Repeat("x", 100)+"\r\n", 400)
	}
	greeting := long("220") + "220 ESMTP ready\r\n"
	ehlo := long("250") + "250 STARTTLS\r\n"
	if len(greeting) >= relayMaxReplySize || len(ehlo) >= relayMaxReplySize || len(greeting)+len(ehlo) <= relayMaxReplySize {
		t.Fatalf("test replies are %d and %d bytes: each must be under the limit %d and both together over it",
			len(greeting), len(ehlo), relayMaxReplySize)
	}

	local, remote := net.Pipe()
	defer func() { _ = local.Close() }()
	go func() {
		defer func() { _ = remote.Close() }()
		r := bufio.NewReader(remote)
		if _, err := remote.Write([]byte(greeting)); err != nil {
			return
		}
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		_, _ = remote.Write([]byte(ehlo))
	}()

	offered, err := probeSTARTTLS(local, testHELO)
	if err != nil {
		t.Fatalf("probeSTARTTLS refused replies under the limit: %v", err)
	}
	if !offered {
		t.Error("STARTTLS offer at the end of a long EHLO reply was not seen")
	}
}

// An oversized reply to STARTTLS fails the attempt. It must not look like a
// refusal, which the relay answers by going on in plaintext.
func TestStartTLSOnBoundsReply(t *testing.T) {
	local, remote := net.Pipe()
	taken := floodRemote(remote, []string{""}, "", "220-x\r\n")

	_, err := startTLSOn(local, &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	_ = local.Close()

	if !errors.Is(err, errReplyTooLarge) {
		t.Fatalf("startTLSOn: err = %v, want errReplyTooLarge", err)
	}
	if errors.Is(err, errSTARTTLSRefused) {
		t.Error("an oversized STARTTLS reply was reported as a refusal")
	}
	if n := <-taken; n > relayMaxReplySize {
		t.Errorf("relay took %d bytes of the STARTTLS reply, want at most %d", n, relayMaxReplySize)
	}
}

// startFloodingClientEHLO starts a loopback server that answers the greeting
// and the first EHLO like a working server without STARTTLS, and the second
// EHLO, the one the go-smtp client sends, with continuation lines that go on
// until the relay hangs up or floodCeiling is reached. Each line is far under
// go-smtp's own line limit, so only the reply limit can stop it.
func startFloodingClientEHLO(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	line := []byte("250-" + strings.Repeat("x", 100) + "\r\n")
	serve := func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		r := bufio.NewReader(conn)
		for _, reply := range []string{"220 ESMTP ready\r\n", "250-ready\r\n250 8BITMIME\r\n"} {
			if _, err := conn.Write([]byte(reply)); err != nil {
				return
			}
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
		}
		for sent := 0; sent < floodCeiling; sent += len(line) {
			if _, err := conn.Write(line); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return ln.Addr().String()
}

// The replies the go-smtp client reads after the probe come from the same
// remote and are bounded the same way, so the flood cannot simply move to the
// next reply.
func TestRelayBoundsRepliesAfterProbe(t *testing.T) {
	addr := startFloodingClientEHLO(t)
	relay := NewRelay(&config.SMTPRelay{Enabled: true, Host: addr}, testHELO, slog.Default())
	raw := []byte("From: alice@example.com\r\nTo: bob@external.com\r\nSubject: t\r\n\r\nhi")

	_, err := relay.sendToHost(context.Background(), addr, "alice@example.com",
		[]string{"bob@external.com"}, raw, deliveryTLSPolicy{})
	if !errors.Is(err, errReplyTooLarge) {
		t.Fatalf("sendToHost: err = %v, want errReplyTooLarge", err)
	}
}
