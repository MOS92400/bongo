package config

import (
	"fmt"
	"runtime"
	"time"
)

// LimitsConfig bounds the CPU a login reconnect wave can take. The block is
// optional and every key defaults to a value derived from GOMAXPROCS, so a
// node without it behaves as one with the block empty.
//
// An older binary stops at startup on an unknown "limits" block: upgrade
// every node before setting it (docs/design/auth.md, "Concurrency caps").
type LimitsConfig struct {
	// AuthConcurrency is the number of password checks (bcrypt comparisons)
	// that run at once on this node. 0 means GOMAXPROCS: bcrypt is pure CPU.
	AuthConcurrency int `hcl:"auth_concurrency,optional" mapstructure:"auth_concurrency"`
	// AuthWait is how long a login waits for a free slot before it is refused
	// with the protocol's temporary error. A Go duration; empty means 3s.
	AuthWait string `hcl:"auth_wait,optional" mapstructure:"auth_wait"`
	// TLSHandshakeConcurrency is the number of implicit-TLS handshakes (IMAPS,
	// POP3S, SMTP submissions) that run at once on this node. 0 means
	// 2 x GOMAXPROCS. STARTTLS handshakes are not capped.
	TLSHandshakeConcurrency int `hcl:"tls_handshake_concurrency,optional" mapstructure:"tls_handshake_concurrency"`
	// TLSHandshakeWait is how long an accepted connection waits for a
	// handshake slot before it is closed. A Go duration; empty means 3s.
	TLSHandshakeWait string `hcl:"tls_handshake_wait,optional" mapstructure:"tls_handshake_wait"`
}

const (
	// DefaultLimitWait is the default of auth_wait and tls_handshake_wait.
	DefaultLimitWait = 3 * time.Second
	maxLimitSlots    = 4096
	maxLimitWait     = 30 * time.Second
)

// AuthSlots returns the password-check slot count, 0 meaning "derive" is
// resolved here. A nil block gives the default.
func (c *Config) AuthSlots() int {
	if c == nil || c.Limits == nil || c.Limits.AuthConcurrency <= 0 {
		return runtime.GOMAXPROCS(0)
	}
	return c.Limits.AuthConcurrency
}

// AuthWait returns how long a login waits for a password-check slot.
func (c *Config) AuthWait() time.Duration {
	if c == nil || c.Limits == nil {
		return DefaultLimitWait
	}
	return parseDurationOr(c.Limits.AuthWait, DefaultLimitWait.String())
}

// TLSHandshakeSlots returns the implicit-TLS handshake slot count.
func (c *Config) TLSHandshakeSlots() int {
	if c == nil || c.Limits == nil || c.Limits.TLSHandshakeConcurrency <= 0 {
		return 2 * runtime.GOMAXPROCS(0)
	}
	return c.Limits.TLSHandshakeConcurrency
}

// TLSHandshakeWait returns how long a connection waits for a handshake slot.
func (c *Config) TLSHandshakeWait() time.Duration {
	if c == nil || c.Limits == nil {
		return DefaultLimitWait
	}
	return parseDurationOr(c.Limits.TLSHandshakeWait, DefaultLimitWait.String())
}

// validateLimits checks the limits block.
func (c *Config) validateLimits() error {
	l := c.Limits
	if l == nil {
		return nil
	}
	for _, n := range []struct {
		key string
		val int
	}{
		{"limits.auth_concurrency", l.AuthConcurrency},
		{"limits.tls_handshake_concurrency", l.TLSHandshakeConcurrency},
	} {
		if n.val < 0 || n.val > maxLimitSlots {
			return fmt.Errorf("%s: must be between 1 and %d (0 derives it from GOMAXPROCS), got %d", n.key, maxLimitSlots, n.val)
		}
	}
	for _, d := range []struct{ key, val string }{
		{"limits.auth_wait", l.AuthWait},
		{"limits.tls_handshake_wait", l.TLSHandshakeWait},
	} {
		if d.val == "" {
			continue
		}
		v, err := time.ParseDuration(d.val)
		if err != nil || v <= 0 || v > maxLimitWait {
			return fmt.Errorf("%s: must be a duration above 0 and at most %s, such as \"3s\"", d.key, maxLimitWait)
		}
	}
	return nil
}
