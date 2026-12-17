package config

import (
	"fmt"
	"time"
)

// The LDAP directory listener (ldap_directory block): a read-only LDAPv3
// search service so mail clients can look up the accounts of the bound user's
// domain. It is off unless the block says enabled. Every key is restart class.
const (
	defaultLDAPSPort = 636
	devLDAPSPort     = 10636

	// DefaultLDAPDirectorySizeLimit and the other defaults below mirror
	// ldapd.Settings; config cannot import that package.
	DefaultLDAPDirectorySizeLimit   = 100
	maxLDAPDirectorySizeLimit       = 1000
	DefaultLDAPDirectoryRequestRate = 10
	maxLDAPDirectoryRequestRate     = 1000
	DefaultLDAPDirectoryIdleTimeout = "5m"
	DefaultLDAPDirectoryReqTimeout  = "10s"
	maxLDAPDirectoryConnections     = 100000
)

// LDAPDirectoryConfig is the ldap_directory block. A nil block, or enabled
// false, means no LDAP listener.
type LDAPDirectoryConfig struct {
	// Enabled starts the LDAP directory listener. Only valid with role "server" or
	// "dev".
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Port is the implicit-TLS (LDAPS) port. 0, the default, means 636 (10636
	// on a dev node); -1 turns the LDAPS listener off. (0 cannot mean off: an
	// int cannot tell "unset" from "0", and the config tests need plain
	// scalars.)
	Port int `hcl:"port,optional" mapstructure:"port"`
	// StartTLSPort is the plain port that must upgrade with StartTLS before
	// any bind or search. 0, the default, means no such listener.
	StartTLSPort int `hcl:"starttls_port,optional" mapstructure:"starttls_port"`
	// SizeLimit caps the entries of one search (default 100, at most 1000).
	SizeLimit int `hcl:"size_limit,optional" mapstructure:"size_limit"`
	// MaxConnections is the concurrent connection cap per listener; 0 means
	// 200 (ldapd.DefaultMaxConnections, below the other listeners' 1024).
	MaxConnections int `hcl:"max_connections,optional" mapstructure:"max_connections"`
	// MaxConnectionsPerIP caps concurrent connections from one source IP; 0
	// means the shared default (50).
	MaxConnectionsPerIP int `hcl:"max_connections_per_ip,optional" mapstructure:"max_connections_per_ip"`
	// RequestsPerSecond is the per-connection request rate (default 10, burst
	// twice that).
	RequestsPerSecond int `hcl:"requests_per_second,optional" mapstructure:"requests_per_second"`
	// IdleTimeout and RequestTimeout are Go durations ("5m", "10s"). The idle
	// timeout applies to bound sessions; an unbound one waits at most the
	// request timeout, which also bounds listing a domain.
	IdleTimeout string `hcl:"idle_timeout,optional" mapstructure:"idle_timeout"`
	// RequestTimeout bounds one request of an unbound session and each listing, as
	// a Go duration. Empty means 10s.
	RequestTimeout string `hcl:"request_timeout,optional" mapstructure:"request_timeout"`
}

// LDAPDirectoryEnabled reports whether the LDAP directory listener is on.
func (c *Config) LDAPDirectoryEnabled() bool {
	return c != nil && c.LDAPDirectory != nil && c.LDAPDirectory.Enabled
}

// ListenPorts returns the LDAPS and StartTLS ports to bind; 0 means that
// listener is off. Dev substitutes its port for the production default only,
// like the IMAP and POP3 ports.
func (l *LDAPDirectoryConfig) ListenPorts(dev bool) (ldaps, startTLS int) {
	if l == nil {
		return 0, 0
	}
	switch {
	case l.Port < 0:
		ldaps = 0
	case l.Port == 0:
		ldaps = substituteDev(defaultLDAPSPort, defaultLDAPSPort, devLDAPSPort, dev)
	default:
		ldaps = l.Port
	}
	return ldaps, l.StartTLSPort
}

// SizeLimitOrDefault returns the effective size limit.
func (l *LDAPDirectoryConfig) SizeLimitOrDefault() int {
	if l == nil || l.SizeLimit == 0 {
		return DefaultLDAPDirectorySizeLimit
	}
	return l.SizeLimit
}

// RequestRateOrDefault returns the effective per-connection request rate.
func (l *LDAPDirectoryConfig) RequestRateOrDefault() int {
	if l == nil || l.RequestsPerSecond == 0 {
		return DefaultLDAPDirectoryRequestRate
	}
	return l.RequestsPerSecond
}

// IdleTimeoutDuration returns the effective idle timeout. Validate has
// already refused an unparsable value, so the error is not returned.
func (l *LDAPDirectoryConfig) IdleTimeoutDuration() time.Duration {
	return parseDurationOr(l.idle(), DefaultLDAPDirectoryIdleTimeout)
}

// RequestTimeoutDuration returns the effective request timeout.
func (l *LDAPDirectoryConfig) RequestTimeoutDuration() time.Duration {
	return parseDurationOr(l.request(), DefaultLDAPDirectoryReqTimeout)
}

func (l *LDAPDirectoryConfig) idle() string {
	if l == nil {
		return ""
	}
	return l.IdleTimeout
}

func (l *LDAPDirectoryConfig) request() string {
	if l == nil {
		return ""
	}
	return l.RequestTimeout
}

func parseDurationOr(s, def string) time.Duration {
	if s == "" {
		s = def
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		d, _ = time.ParseDuration(def)
	}
	return d
}

// validateLDAPDirectory checks the ldap_directory block. Port clashes are
// found by validateListenerPorts, which lists both ports.
func (c *Config) validateLDAPDirectory() error {
	l := c.LDAPDirectory
	if l == nil || !l.Enabled {
		return nil
	}
	if c.Server.Role != "server" && c.Server.Role != "dev" {
		return fmt.Errorf("ldap_directory.enabled: only valid when role is \"server\" or \"dev\" (role is %q)", c.Server.Role)
	}
	if l.Port < -1 || l.Port > 65535 {
		return fmt.Errorf("ldap_directory.port: must be between 1 and 65535, or -1 to turn LDAPS off, got %d", l.Port)
	}
	if l.StartTLSPort < 0 || l.StartTLSPort > 65535 {
		return fmt.Errorf("ldap_directory.starttls_port: must be between 0 and 65535, got %d", l.StartTLSPort)
	}
	ldaps, startTLS := l.ListenPorts(c.Server.Role == "dev")
	if ldaps == 0 && startTLS == 0 {
		return fmt.Errorf("ldap_directory.enabled: needs ldap_directory.port or ldap_directory.starttls_port")
	}
	if ldaps != 0 && ldaps == startTLS {
		return fmt.Errorf("ldap_directory.starttls_port: %d is also the LDAPS port; every listener needs its own port", startTLS)
	}
	if l.SizeLimit < 0 || l.SizeLimit > maxLDAPDirectorySizeLimit {
		return fmt.Errorf("ldap_directory.size_limit: must be between 1 and %d, got %d", maxLDAPDirectorySizeLimit, l.SizeLimit)
	}
	if l.MaxConnections < 0 || l.MaxConnections > maxLDAPDirectoryConnections {
		return fmt.Errorf("ldap_directory.max_connections: must be between 1 and %d, got %d", maxLDAPDirectoryConnections, l.MaxConnections)
	}
	if l.MaxConnectionsPerIP < 0 || l.MaxConnectionsPerIP > maxLDAPDirectoryConnections {
		return fmt.Errorf("ldap_directory.max_connections_per_ip: must be between 1 and %d, got %d", maxLDAPDirectoryConnections, l.MaxConnectionsPerIP)
	}
	if l.RequestsPerSecond < 0 || l.RequestsPerSecond > maxLDAPDirectoryRequestRate {
		return fmt.Errorf("ldap_directory.requests_per_second: must be between 1 and %d, got %d", maxLDAPDirectoryRequestRate, l.RequestsPerSecond)
	}
	for _, d := range []struct{ key, val string }{
		{"ldap_directory.idle_timeout", l.IdleTimeout},
		{"ldap_directory.request_timeout", l.RequestTimeout},
	} {
		if d.val == "" {
			continue
		}
		v, err := time.ParseDuration(d.val)
		if err != nil || v <= 0 {
			return fmt.Errorf("%s: must be a positive duration such as \"10s\"", d.key)
		}
	}
	return nil
}
