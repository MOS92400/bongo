package smtp

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"time"
)

// relayCommandTimeout bounds each pre-client command, matching the 5 minutes
// go-smtp applies to its own commands (RFC 5321 section 4.5.3.2).
const relayCommandTimeout = 5 * time.Minute

// errSTARTTLSRefused marks a STARTTLS command the remote answered with an
// error reply. The connection is still plaintext and usable; any other
// STARTTLS error (a failed handshake) leaves it unusable.
var errSTARTTLSRefused = errors.New("STARTTLS refused by remote")

// relayMaxReplySize bounds one reply from the remote, continuation lines
// included. net/textproto reads a line of any length and joins any number of
// continuation lines into one string, so without a bound a remote MX could
// grow a single reply until the process runs out of memory. A reply line is
// at most 512 bytes (RFC 5321 section 4.5.3.1.5) and real replies are a few
// lines, so the bound is far above anything a working server sends.
const relayMaxReplySize = 64 << 10

// errReplyTooLarge is the error for a reply larger than relayMaxReplySize. It
// fails the delivery attempt like any other connection error.
var errReplyTooLarge = errors.New("SMTP reply from remote exceeds the size limit")

// replyLimitConn stops reading once the remote has sent more than
// relayMaxReplySize bytes since the last write to it. The relay never
// pipelines: each command is written and its reply read before the next
// write, so the bytes read since the last write are one reply (or the
// greeting). After that the conversation is out of step, so every later read
// and write fails too.
//
// It wraps the connection the SMTP text is read from, above TLS, so that a
// handshake is not counted as a reply.
type replyLimitConn struct {
	net.Conn
	read int  // bytes read since the last write
	over bool // a reply passed the limit
}

func (c *replyLimitConn) Read(p []byte) (int, error) {
	room := relayMaxReplySize - c.read
	if room <= 0 {
		c.over = true
		return 0, errReplyTooLarge
	}
	if len(p) > room {
		p = p[:room]
	}
	n, err := c.Conn.Read(p)
	c.read += n
	return n, err
}

func (c *replyLimitConn) Write(p []byte) (int, error) {
	if c.over {
		return 0, errReplyTooLarge
	}
	c.read = 0
	return c.Conn.Write(p)
}

// probeSTARTTLS reads the greeting and sends the first EHLO, reporting whether
// the remote offers STARTTLS. A remote that does not know EHLO is greeted with
// HELO instead and offers nothing. It leaves conn at a command boundary.
func probeSTARTTLS(conn net.Conn, helo string) (bool, error) {
	if err := conn.SetDeadline(time.Now().Add(relayCommandTimeout)); err != nil {
		return false, err
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	tp := textproto.NewConn(&replyLimitConn{Conn: conn})
	if _, _, err := tp.ReadResponse(220); err != nil {
		return false, err
	}
	if err := tp.PrintfLine("EHLO %s", helo); err != nil {
		return false, err
	}
	_, msg, err := tp.ReadResponse(250)
	if err != nil {
		var pe *textproto.Error
		if errors.As(err, &pe) && (pe.Code == 500 || pe.Code == 502) {
			if err := tp.PrintfLine("HELO %s", helo); err != nil {
				return false, err
			}
			if _, _, err := tp.ReadResponse(250); err != nil {
				return false, err
			}
			return false, nil
		}
		return false, err
	}
	lines := strings.Split(msg, "\n")
	for _, l := range lines[min(1, len(lines)):] {
		if strings.EqualFold(strings.TrimSpace(strings.SplitN(l, " ", 2)[0]), "STARTTLS") {
			return true, nil
		}
	}
	return false, nil
}

// startTLSOn sends STARTTLS and completes the handshake. A refusal by the
// remote returns an error wrapping errSTARTTLSRefused with conn still usable;
// a handshake failure returns the handshake error.
func startTLSOn(conn net.Conn, cfg *tls.Config) (*tls.Conn, error) {
	if err := conn.SetDeadline(time.Now().Add(relayCommandTimeout)); err != nil {
		return nil, err
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	tp := textproto.NewConn(&replyLimitConn{Conn: conn})
	if err := tp.PrintfLine("STARTTLS"); err != nil {
		return nil, err
	}
	if _, _, err := tp.ReadResponse(220); err != nil {
		var pe *textproto.Error
		if errors.As(err, &pe) {
			return nil, fmt.Errorf("%w: %w", errSTARTTLSRefused, err)
		}
		return nil, err
	}
	tconn := tls.Client(conn, cfg)
	if err := tconn.Handshake(); err != nil {
		return nil, err
	}
	return tconn, nil
}

// greetedConn wraps the connection, so the go-smtp client's TLSConnectionState()
// reports no TLS even after STARTTLS. Do not use it for a REQUIRETLS or other
// TLS-state check; sendToHostOpts tracks that itself (tlsCompleted).
//
// greetedConn presents the 220 greeting go-smtp's client expects before its
// first command. The real greeting was consumed by probeSTARTTLS, and after
// STARTTLS the remote sends none.
type greetedConn struct {
	net.Conn
	pre []byte
}

func (c *greetedConn) Read(p []byte) (int, error) {
	if c.pre == nil {
		c.pre = []byte(syntheticGreeting)
	}
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

const syntheticGreeting = "220 ready\r\n"
