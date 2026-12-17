package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// AuthConfig groups the account authentication sources other than the local
// password. The block is optional: nil means every account is local.
type AuthConfig struct {
	LDAP *LDAPConfig `hcl:"ldap,block" mapstructure:"ldap"`
}

// LDAPConfig lets accounts authenticate against an LDAP or Active Directory
// server. A nil block means the directory is off. Every key is restart class.
// There is no option to skip certificate verification and no plain-text
// transport: the URL is ldaps:// or ldap:// with mandatory StartTLS.
type LDAPConfig struct {
	// URL is ldaps://host[:port] or ldap://host[:port] (StartTLS is required
	// before any bind).
	URL string `hcl:"url,optional" mapstructure:"url"`
	// CAFile is a PEM bundle that verifies the server certificate, for
	// directories behind a private CA. Empty uses the system roots.
	CAFile string `hcl:"ca_file,optional" mapstructure:"ca_file"`
	// BindDN and BindPassword are the service account that searches for users.
	// BONGO_AUTH_LDAP_BIND_PASSWORD overrides the password.
	BindDN string `hcl:"bind_dn,optional" mapstructure:"bind_dn"`
	// BindPassword is the password of bind_dn. A secret: never logged.
	// BONGO_AUTH_LDAP_BIND_PASSWORD overrides it.
	BindPassword string `hcl:"bind_password,optional" mapstructure:"bind_password"`
	// UserBase is the subtree searched for users.
	UserBase string `hcl:"user_base,optional" mapstructure:"user_base"`
	// UserFilter selects the entries that may log in. A user the filter
	// excludes is a disabled user.
	UserFilter string `hcl:"user_filter,optional" mapstructure:"user_filter"`
	// MailAttribute holds the login address; DisplayNameAttribute the name.
	MailAttribute string `hcl:"mail_attribute,optional" mapstructure:"mail_attribute"`
	// DisplayNameAttribute is the attribute read for a user's display name. Empty
	// means displayName.
	DisplayNameAttribute string `hcl:"display_name_attribute,optional" mapstructure:"display_name_attribute"`
	// AdminGroup is the DN of a group whose members are Bongo administrators.
	// Empty means the admin flag stays local.
	AdminGroup string `hcl:"admin_group,optional" mapstructure:"admin_group"`
	// GroupMemberAttribute is the group attribute that lists member DNs, read to
	// decide admin_group membership. Empty means member.
	GroupMemberAttribute string `hcl:"group_member_attribute,optional" mapstructure:"group_member_attribute"`
	// AutoProvision creates the account on the first successful login, on a
	// hosted domain only.
	AutoProvision bool `hcl:"auto_provision,optional" mapstructure:"auto_provision"`
	// ConnectTimeout and RequestTimeout are Go duration strings ("5s").
	ConnectTimeout string `hcl:"connect_timeout,optional" mapstructure:"connect_timeout"`
	// RequestTimeout bounds each bind or search, as a Go duration. Empty means
	// 10s.
	RequestTimeout string `hcl:"request_timeout,optional" mapstructure:"request_timeout"`
}

// LDAP defaults.
const (
	DefaultLDAPUserFilter           = "(objectClass=person)"
	DefaultLDAPMailAttribute        = "mail"
	DefaultLDAPDisplayNameAttribute = "displayName"
	DefaultLDAPGroupMemberAttribute = "member"
	DefaultLDAPConnectTimeout       = "5s"
	DefaultLDAPRequestTimeout       = "10s"
)

var ldapAttrPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)

// LDAPEnabled reports whether a directory is configured.
func (c *Config) LDAPEnabled() bool {
	return c != nil && c.Auth != nil && c.Auth.LDAP != nil
}

// WithDefaults returns a copy with every empty key set to its default.
func (l LDAPConfig) WithDefaults() LDAPConfig {
	if l.UserFilter == "" {
		l.UserFilter = DefaultLDAPUserFilter
	}
	if l.MailAttribute == "" {
		l.MailAttribute = DefaultLDAPMailAttribute
	}
	if l.DisplayNameAttribute == "" {
		l.DisplayNameAttribute = DefaultLDAPDisplayNameAttribute
	}
	if l.GroupMemberAttribute == "" {
		l.GroupMemberAttribute = DefaultLDAPGroupMemberAttribute
	}
	if l.ConnectTimeout == "" {
		l.ConnectTimeout = DefaultLDAPConnectTimeout
	}
	if l.RequestTimeout == "" {
		l.RequestTimeout = DefaultLDAPRequestTimeout
	}
	return l
}

// validateAuth checks the LDAP block. Every error names the key and never a
// value, so the bind password cannot reach a log through it.
func (c *Config) validateAuth() error {
	if !c.LDAPEnabled() {
		return nil
	}
	l := c.Auth.LDAP.WithDefaults()

	u, err := url.Parse(strings.TrimSpace(l.URL))
	switch {
	case err != nil || u.Host == "" || u.Hostname() == "":
		return errors.New("auth.ldap.url: must be ldaps://host[:port] or ldap://host[:port]")
	case u.Scheme != "ldaps" && u.Scheme != "ldap":
		return errors.New("auth.ldap.url: scheme must be ldaps or ldap")
	case (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		return errors.New("auth.ldap.url: must not carry a path, query or user information")
	}
	if l.BindDN == "" {
		return errors.New("auth.ldap.bind_dn: required (anonymous service binds are not supported)")
	}
	if _, err := ldap.ParseDN(l.BindDN); err != nil {
		return errors.New("auth.ldap.bind_dn: not a valid distinguished name")
	}
	if l.BindPassword == "" {
		return errors.New("auth.ldap.bind_password: required (set it or BONGO_AUTH_LDAP_BIND_PASSWORD)")
	}
	if l.UserBase == "" {
		return errors.New("auth.ldap.user_base: required")
	}
	if _, err := ldap.ParseDN(l.UserBase); err != nil {
		return errors.New("auth.ldap.user_base: not a valid distinguished name")
	}
	if _, err := ldap.CompileFilter(l.UserFilter); err != nil {
		return errors.New("auth.ldap.user_filter: not a valid LDAP filter")
	}
	for _, kv := range [][2]string{
		{"auth.ldap.mail_attribute", l.MailAttribute},
		{"auth.ldap.display_name_attribute", l.DisplayNameAttribute},
		{"auth.ldap.group_member_attribute", l.GroupMemberAttribute},
	} {
		if !ldapAttrPattern.MatchString(kv[1]) {
			return fmt.Errorf("%s: must be an attribute name", kv[0])
		}
	}
	if l.AdminGroup != "" {
		if _, err := ldap.ParseDN(l.AdminGroup); err != nil {
			return errors.New("auth.ldap.admin_group: not a valid distinguished name")
		}
	}
	for _, kv := range [][2]string{
		{"auth.ldap.connect_timeout", l.ConnectTimeout},
		{"auth.ldap.request_timeout", l.RequestTimeout},
	} {
		d, err := time.ParseDuration(kv[1])
		if err != nil || d < time.Second || d > time.Minute {
			return fmt.Errorf("%s: must be a duration between 1s and 60s", kv[0])
		}
	}
	if l.AutoProvision && c.Server.Role == "agent" {
		return errors.New("auth.ldap.auto_provision: not supported on the agent role")
	}
	return nil
}

// Timeouts parses the two timeouts. Call it on a validated config.
func (l LDAPConfig) Timeouts() (connect, request time.Duration) {
	l = l.WithDefaults()
	connect, _ = time.ParseDuration(l.ConnectTimeout)
	request, _ = time.ParseDuration(l.RequestTimeout)
	return connect, request
}
