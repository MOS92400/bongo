package config

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/hashicorp/hcl/v2/hclsimple"
	"github.com/spf13/viper"

	"github.com/bongo-project/bongo/internal/netx"
)

// Config is the top-level configuration for bongo.
type Config struct {
	Server  ServerConfig  `hcl:"server,block" mapstructure:"server"`
	Cluster ClusterConfig `hcl:"cluster,block" mapstructure:"cluster"`
	Storage StorageConfig `hcl:"storage,block" mapstructure:"storage"`
	SMTP    SMTPConfig    `hcl:"smtp,block" mapstructure:"smtp"`
	IMAP    IMAPConfig    `hcl:"imap,block" mapstructure:"imap"`
	POP3    POP3Config    `hcl:"pop3,block" mapstructure:"pop3"`
	Web     WebConfig     `hcl:"web,block" mapstructure:"web"`
	CalDAV  CalDAVConfig  `hcl:"caldav,block" mapstructure:"caldav"`
	// Calendar is a pointer block so a config file without it still decodes:
	// gohcl treats a non-pointer block field as mandatory.
	Calendar *CalendarConfig `hcl:"calendar,block" mapstructure:"calendar"`
	// Fetch is a pointer block for the same reason. A nil block means the
	// remote-account fetcher is off.
	Fetch *FetchConfig `hcl:"fetch,block" mapstructure:"fetch"`
	// Auth is a pointer block: nil means every account is local.
	Auth        *AuthConfig     `hcl:"auth,block" mapstructure:"auth"`
	Antispam    AntispamConfig  `hcl:"antispam,block" mapstructure:"antispam"`
	Antivirus   AntivirusConfig `hcl:"antivirus,block" mapstructure:"antivirus"`
	Pipeline    PipelineConfig  `hcl:"pipeline,block" mapstructure:"pipeline"`
	Queue       *QueueConfig    `hcl:"queue,block" mapstructure:"queue"`
	Telemetry   TelemetryConfig `hcl:"telemetry,block" mapstructure:"telemetry"`
	AgentServer *AgentConfig    `hcl:"agent_server,block" mapstructure:"agent_server"`
	// LDAPDirectory is a pointer block: nil means no LDAP directory listener.
	LDAPDirectory *LDAPDirectoryConfig `hcl:"ldap_directory,block" mapstructure:"ldap_directory"`
	// Limits is a pointer block: nil means every limit takes its derived
	// default. An older binary rejects the block.
	Limits *LimitsConfig `hcl:"limits,block" mapstructure:"limits"`
}

// ServerConfig defines the server identity and network binding.
// Roles: "server" (Raft voter, full stack), "edge" (stateless proxy), "dev" (all-in-one ephemeral),
// "agent" (remote processor, requires agents list).
type ServerConfig struct {
	// Role is the node's role: "dev" (all-in-one, ephemeral), "server" (Raft voter
	// with every protocol), "edge" or "agent". Edge and agent are incomplete and
	// experimental (docs/design/roles.md). Default "dev".
	Role string `hcl:"role,optional" mapstructure:"role"`
	// Name identifies this node in logs and, with role "agent", is the name the
	// agent registers under. Defaults to the host name.
	Name string `hcl:"name,optional" mapstructure:"name"`
	// Datacenter labels the node's location. Nothing reads it today.
	Datacenter string `hcl:"datacenter,optional" mapstructure:"datacenter"`
	// BindAddr is the address the protocol listeners bind to. Raft and gossip
	// do not follow it: they bind cluster.bind_addr, else the effective
	// advertise address (AdvertiseAddr, else BindAddr), with "localhost"
	// mapped to 127.0.0.1. See Config.ClusterBindHost.
	BindAddr string `hcl:"bind_addr,optional" mapstructure:"bind_addr"`
	// AdvertiseAddr is the address other nodes use to reach this one for Raft and
	// gossip. Empty uses bind_addr.
	AdvertiseAddr string `hcl:"advertise_addr,optional" mapstructure:"advertise_addr"`
	// Agents lists the agent types an agent-role node runs. Required when role is
	// "agent". Experimental.
	Agents []string `hcl:"agents,optional" mapstructure:"agents"`
	// ControlAddr is the loopback host:port of the control listener that
	// serves the /internal/* control-plane routes (queue, cluster snapshot,
	// user create and so on), authenticated by an HMAC over
	// web.session_secret. They are never served on the public web listener.
	// The host must be a loopback IP literal. Default 127.0.0.1:8081.
	ControlAddr string `hcl:"control_addr,optional" mapstructure:"control_addr"`
	// TrustedProxies lists the addresses (bare IPs or CIDRs) of reverse
	// proxies whose PROXY protocol headers (smtp/imap/pop3 proxy_protocol) and
	// X-Forwarded-For / X-Forwarded-Proto headers (web) are believed. Empty by
	// default: nobody is trusted, not even loopback or RFC 1918 peers, so a
	// co-tenant container cannot forge client IPs. Enabling proxy_protocol
	// with an empty list fails validation. See ParseTrustedProxies.
	TrustedProxies []string `hcl:"trusted_proxies,optional" mapstructure:"trusted_proxies"`
	// UpdateCheck turns the daily version check on (the default). Only the
	// leader of a "server" role cluster ever checks; dev, edge and agent never
	// do, whatever this says. See UpdateCheckEnabled. Needs a restart.
	UpdateCheck bool `hcl:"update_check,optional" mapstructure:"update_check"`
	// UpdateCheckURL is the endpoint the check posts to. Empty means
	// DefaultUpdateCheckURL. It must be an https URL on port 443 or 8443.
	UpdateCheckURL string `hcl:"update_check_url,optional" mapstructure:"update_check_url"`
}

// DefaultUpdateCheckURL is the project's version check endpoint.
const DefaultUpdateCheckURL = "https://update.bongo-project.org/v1/check"

// UpdateCheckEnabled reports whether this node may run the version check:
// server.update_check is true and the role is "server" (dev makes no outbound
// call, edge and agent run no Raft and so have no leader to check).
func (c *Config) UpdateCheckEnabled() bool {
	return c != nil && c.Server.UpdateCheck && c.Server.Role == "server"
}

// UpdateCheckURLOrDefault returns server.update_check_url, or the project
// endpoint when it is unset.
func (c *Config) UpdateCheckURLOrDefault() string {
	if c == nil || c.Server.UpdateCheckURL == "" {
		return DefaultUpdateCheckURL
	}
	return c.Server.UpdateCheckURL
}

// validateUpdateCheck refuses a check URL that is not a plain https URL on
// port 443 or 8443. Errors name the key, never the value.
func (c *Config) validateUpdateCheck() error {
	if c.Server.UpdateCheckURL == "" {
		return nil
	}
	u, err := url.Parse(c.Server.UpdateCheckURL)
	switch {
	case err != nil:
		return fmt.Errorf("server.update_check_url: not a valid URL")
	case u.Scheme != "https":
		return fmt.Errorf("server.update_check_url: must be an https URL")
	case u.User != nil:
		return fmt.Errorf("server.update_check_url: must not contain user information")
	case u.Hostname() == "":
		return fmt.Errorf("server.update_check_url: must include a host")
	case u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(c.Server.UpdateCheckURL, "?#"):
		return fmt.Errorf("server.update_check_url: must not contain a query or fragment")
	case u.Port() != "" && u.Port() != "443" && u.Port() != "8443":
		return fmt.Errorf("server.update_check_url: port must be 443 or 8443")
	}
	return nil
}

// validateControlAddr requires server.control_addr to be a loopback IP literal
// with a port. A hostname is refused because it can resolve to a routable
// address, and a wildcard or routable IP would expose the control plane.
func (c *Config) validateControlAddr() error {
	host, portStr, err := net.SplitHostPort(c.Server.ControlAddr)
	if err != nil {
		return fmt.Errorf("server.control_addr: %q must be a loopback IP address and port such as 127.0.0.1:8081: %w", c.Server.ControlAddr, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("server.control_addr: host %q must be a loopback IP literal (127.0.0.1 or [::1])", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("server.control_addr: port %q must be a number from 1 to 65535", portStr)
	}
	return nil
}

// ParseTrustedProxies parses server.trusted_proxies once at startup. A
// malformed entry fails with an error naming the value.
func (s *ServerConfig) ParseTrustedProxies() (*netx.TrustedProxies, error) {
	tp, err := netx.ParseTrustedProxies(s.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("server.trusted_proxies: %w", err)
	}
	return tp, nil
}

// DefaultAgentRegistrationPort is the port a server-role node accepts agent
// registrations on when agent_server.port is unset. It mirrors
// agentgrpc.DefaultGRPCPort, which config cannot import.
const DefaultAgentRegistrationPort = 8400

// AgentConfig holds the agent_server block. On an agent-role node it says how
// to reach the server (address, tls). On a server-role node, enabled and port
// switch on the registration-only listener, which uses the same tls files.
type AgentConfig struct {
	// ServerAddress is the registration address (host:port) of the server an
	// agent-role node registers with. Required when role is "agent". Experimental.
	ServerAddress string `hcl:"address,optional" mapstructure:"address"`
	// Enabled makes a server-role node accept agent registrations. Only valid with
	// role "server". Experimental.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Port is the registration listener port on a server-role node. 0 means 8400.
	// Experimental.
	Port int       `hcl:"port,optional" mapstructure:"port"`
	TLS  TLSConfig `hcl:"tls,block" mapstructure:"tls"`
}

// AgentRegistrationEnabled reports whether a server-role node accepts agent
// registrations. It is false when the agent_server block is absent.
func (c *Config) AgentRegistrationEnabled() bool {
	return c.AgentServer != nil && c.AgentServer.Enabled
}

// AgentRegistrationPort returns the registration listener port, applying the
// default for an unset (zero) value.
func (c *Config) AgentRegistrationPort() int {
	if c.AgentServer == nil || c.AgentServer.Port == 0 {
		return DefaultAgentRegistrationPort
	}
	return c.AgentServer.Port
}

type ClusterConfig struct {
	// BindAddr is the IP literal raft and gossip listen on. Unset, they bind
	// the advertise address (loopback for a single node), never
	// server.bind_addr. Set it when the advertise address is not on a local
	// interface (NAT, container networks). See Config.ClusterBindHost.
	BindAddr string `hcl:"bind_addr,optional" mapstructure:"bind_addr"`
	// PeerPort is the port of the node-to-node HTTPS listener that serves blob
	// sync and cluster join. It is a flat key, not a block, so existing config
	// files without it still load. Used only when the node has peers.
	PeerPort int `hcl:"peer_port,optional" mapstructure:"peer_port"`
	// Join lists the peers this node contacts to join a cluster. Empty means a
	// single node. Setting it requires gossip encryption and cluster TLS.
	Join   []string     `hcl:"join,optional" mapstructure:"join"`
	Raft   RaftConfig   `hcl:"raft,block" mapstructure:"raft"`
	Gossip GossipConfig `hcl:"gossip,block" mapstructure:"gossip"`
	TLS    TLSConfig    `hcl:"tls,block" mapstructure:"tls"`
}

type RaftConfig struct {
	// DataDir is where the Raft state was meant to live. The running server does
	// not read it today; only the backup lists it.
	DataDir string `hcl:"data_dir,optional" mapstructure:"data_dir"`
	// Port is the TCP port of the Raft transport.
	Port int `hcl:"port,optional" mapstructure:"port"`
	// SnapshotThreshold is how many committed Raft log entries trigger a snapshot.
	SnapshotThreshold int `hcl:"snapshot_threshold,optional" mapstructure:"snapshot_threshold"`
	// SnapshotInterval is how often Raft checks whether a snapshot is due, as a Go
	// duration. Empty means 120s.
	SnapshotInterval string `hcl:"snapshot_interval,optional" mapstructure:"snapshot_interval"`
	// TrailingLogs is how many raft log entries are kept after a snapshot, so a
	// lagging follower can still be caught up from the log instead of being
	// shipped the whole snapshot.
	//
	// Unset (0) leaves hashicorp/raft's own default of 10240, which is larger
	// than our default snapshot_threshold of 8192. The log is still bounded:
	// each snapshot removes the entries up to the last index less
	// TrailingLogs, so the log holds between TrailingLogs and TrailingLogs plus
	// snapshot_threshold entries (10240 to 18432 at the defaults), and the
	// space is reclaimed by Pebble's own compactions. Lowering it shrinks that
	// bound but leaves a lagging follower with less log to catch up from before
	// it is sent a whole snapshot (docs/storage.md, "Storage stays bounded").
	TrailingLogs int `hcl:"trailing_logs,optional" mapstructure:"trailing_logs"`
}

// defaultRaftSnapshotInterval matches the snapshot_interval shipped by
// Defaults(); both must move together.
const defaultRaftSnapshotInterval = 120 * time.Second

// RaftSnapshotInterval parses SnapshotInterval into a time.Duration. Returns
// 120s if the block is absent (nil receiver) or the value is empty or
// unparseable, mirroring QueuePollInterval/PipelinePollInterval.
func (c *RaftConfig) RaftSnapshotInterval() time.Duration {
	if c == nil || c.SnapshotInterval == "" {
		return defaultRaftSnapshotInterval
	}
	d, err := time.ParseDuration(c.SnapshotInterval)
	if err != nil {
		return defaultRaftSnapshotInterval
	}
	return d
}

// Validate rejects a trailing_logs at or above snapshot_threshold when both are
// set.
//
// The log is bounded either way (it holds between trailing_logs and
// trailing_logs plus snapshot_threshold entries), but with trailing_logs at or
// above the threshold a snapshot never removes the entries that triggered it,
// so the log is never shorter than a threshold's worth and restart replay
// stays long. A file that sets both is almost certainly a mistake, so it is
// refused at load time; leaving trailing_logs unset is the way to take raft's
// own default.
func (c *RaftConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.TrailingLogs > 0 && c.SnapshotThreshold > 0 && c.TrailingLogs >= c.SnapshotThreshold {
		return fmt.Errorf(
			"cluster.raft: trailing_logs (%d) must be less than snapshot_threshold (%d), otherwise a snapshot never removes the entries that triggered it",
			c.TrailingLogs, c.SnapshotThreshold)
	}
	return nil
}

type GossipConfig struct {
	// Port is the TCP and UDP port of the gossip transport.
	Port int `hcl:"port,optional" mapstructure:"port"`
	// EncryptionKey is the shared key that encrypts gossip traffic: base64 that
	// decodes to 16, 24 or 32 bytes. A secret, never logged. Required when
	// cluster.join is set.
	EncryptionKey string `hcl:"encryption_key,optional" mapstructure:"encryption_key"`
}

type StorageConfig struct {
	// DataDir is the directory that holds the Pebble database, the blob store and
	// the derived indexes.
	DataDir string       `hcl:"data_dir,optional" mapstructure:"data_dir"`
	Pebble  PebbleConfig `hcl:"pebble,block" mapstructure:"pebble"`
	// AttachmentDedupMinSize is the minimum encoded attachment size at or above
	// which an attachment is split into its own deduplicated blob.
	// Empty defaults to 32 KB; "0" disables splitting.
	AttachmentDedupMinSize string `hcl:"attachment_dedup_min_size,optional" mapstructure:"attachment_dedup_min_size"`
	// CompressBlobs stores new message blobs of at least 4 KiB as zstd when that
	// saves at least an eighth. Reads handle both formats whatever the setting.
	// A node that has written compressed blobs cannot be downgraded to a version
	// without the reader (docs/design/keyspace.md). Default false: the saving
	// is real but large-message fetch latency is worse by more than the 10%
	// budget (docs/storage.md, "Message bodies are stored compactly").
	CompressBlobs bool `hcl:"compress_blobs,optional" mapstructure:"compress_blobs"`
	// BlobGC controls the unreferenced-blob garbage collector:
	//   "off"    (default) — never runs; blobs are retained forever
	//   "dryrun"           — logs what it WOULD delete, deletes nothing
	//   "on"               — deletes blobs unreferenced for two consecutive passes
	// It is opt-in so a data-deleting sweep never starts without the operator
	// enabling it, and dryrun lets it be validated in production first.
	BlobGC string `hcl:"blob_gc,optional" mapstructure:"blob_gc"`
	// MinFreeMB is the free space, in MiB, below which the server refuses new
	// mail, uploads and DAV writes (default 1024; 0 disables the check).
	MinFreeMB int `hcl:"min_free_mb,optional" mapstructure:"min_free_mb"`
	// MinFreeInodes is the free-inode count below which the server refuses the
	// same new work as MinFreeMB does (default 100000; 0 disables the check).
	// A filesystem that reports no inode total (btrfs, for one) is skipped.
	MinFreeInodes int `hcl:"min_free_inodes,optional" mapstructure:"min_free_inodes"`
	// MaxOpenUserDBs caps the per-user SQLite databases held open at once
	// (default 256). Beyond it the least recently used database that is not
	// in use is closed and reopened on next use. Each open database holds
	// three file descriptors (db, -wal, -shm), and up to about seven while
	// several requests use it at once (measured; docs/performance.md).
	MaxOpenUserDBs int `hcl:"max_open_user_dbs,optional" mapstructure:"max_open_user_dbs"`
	// MaxOpenSearchIndexes caps the per-user search indexes held open at once
	// (default 128). Beyond it the least recently used is closed and reopened
	// on next use. A search index holds two descriptors when small and about 22
	// at 5,000 messages (docs/performance.md), so size RLIMIT_NOFILE for both
	// caches.
	MaxOpenSearchIndexes int `hcl:"max_open_search_indexes,optional" mapstructure:"max_open_search_indexes"`
}

// maxOpenUserDBsLimit bounds storage.max_open_user_dbs. Every open user
// database holds a db, -wal and -shm descriptor (three, up to about seven under
// concurrent use), so a larger value risks exhausting RLIMIT_NOFILE before the
// cache ever evicts.
const maxOpenUserDBsLimit = 16384

// maxOpenSearchIndexesLimit bounds storage.max_open_search_indexes. A search
// index holds two descriptors when small (docs/performance.md), but the scorch
// segment files it keeps open grow with its size, so the bound
// is a quarter of maxOpenUserDBsLimit rather than equal to it.
const maxOpenSearchIndexesLimit = 4096

// maxMinFreeMB bounds storage.min_free_mb at 1 TiB so the MiB-to-bytes
// conversion cannot overflow.
const maxMinFreeMB = 1 << 20

// maxMinFreeInodes bounds storage.min_free_inodes at 2^32, well above any
// filesystem's inode count, so a typo cannot disable all writes forever.
const maxMinFreeInodes = 1 << 32

// MinFreeInodeCount returns storage.min_free_inodes; 0 means disabled.
func (s *StorageConfig) MinFreeInodeCount() uint64 {
	if s.MinFreeInodes <= 0 {
		return 0
	}
	return uint64(s.MinFreeInodes)
}

// MinFreeBytes returns storage.min_free_mb in bytes; 0 means disabled.
func (s *StorageConfig) MinFreeBytes() uint64 {
	if s.MinFreeMB <= 0 {
		return 0
	}
	return uint64(s.MinFreeMB) << 20
}

// BlobGCMode returns the normalised blob-GC mode: "off" (default), "dryrun", or
// "on". Unrecognised values fall back to "off".
func (s *StorageConfig) BlobGCMode() string {
	switch strings.ToLower(strings.TrimSpace(s.BlobGC)) {
	case "dryrun", "dry-run", "dry_run":
		return "dryrun"
	case "on", "enabled", "true":
		return "on"
	default:
		return "off"
	}
}

const defaultAttachmentDedupMinSize = 32 * 1024 // 32 KB

// AttachmentDedupMinBytes returns the attachment split threshold in bytes. An
// empty or unparseable value defaults to 32 KB. A configured "0" (or negative)
// disables splitting — callers treat <= 0 as "never split".
func (s *StorageConfig) AttachmentDedupMinBytes() int64 {
	if s.AttachmentDedupMinSize == "" {
		return defaultAttachmentDedupMinSize
	}
	n, err := ParseSize(s.AttachmentDedupMinSize)
	if err != nil {
		return defaultAttachmentDedupMinSize
	}
	return n
}

type PebbleConfig struct {
	// CacheSize is the Pebble block cache size, such as "256MB" or "1GB". It must
	// be positive.
	CacheSize string `hcl:"cache_size,optional" mapstructure:"cache_size"`
	// WALDir is a separate directory for the Pebble write-ahead log. Nothing reads
	// it today, but the backup includes it.
	WALDir string `hcl:"wal_dir,optional" mapstructure:"wal_dir"`
}

type TLSConfig struct {
	// CertFile is the path to the PEM certificate chain.
	CertFile string `hcl:"cert_file,optional" mapstructure:"cert_file"`
	// KeyFile is the path to the PEM private key for the certificate.
	KeyFile string `hcl:"key_file,optional" mapstructure:"key_file"`
	// CAFile is the path to a PEM bundle of certificate authorities, used to
	// verify peers where the block uses mutual TLS.
	CAFile string `hcl:"ca_file,optional" mapstructure:"ca_file"`
}

type SMTPConfig struct {
	// Enabled turns the SMTP listeners (MX, submission and submissions) on.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Port is the MX listener port. In the dev role the production default of 25
	// becomes 2525.
	Port int `hcl:"port,optional" mapstructure:"port"`
	// SubmissionPort is the STARTTLS submission port. In the dev role the
	// production default of 587 becomes 2587.
	SubmissionPort int `hcl:"submission_port,optional" mapstructure:"submission_port"`
	// SubmissionsPort is the implicit-TLS submission port (RFC 8314, 465).
	// 0 disables the listener. It needs smtp.tls (or dev mode).
	SubmissionsPort int `hcl:"submissions_port,optional" mapstructure:"submissions_port"`
	// Hostname is the server's mail host name, used as the HELO name on outbound
	// connections and in Authentication-Results and trace headers. Empty falls
	// back to the machine's host name when that is fully qualified.
	Hostname string `hcl:"hostname,optional" mapstructure:"hostname"`
	// ProxyProtocol makes the SMTP listeners read a PROXY protocol header from the
	// proxy in server.trusted_proxies, so the client address is the real one.
	// Requires trusted_proxies.
	ProxyProtocol bool `hcl:"proxy_protocol,optional" mapstructure:"proxy_protocol"`
	// SRSMaxAgeDays is how many days a rewritten forward sender (SRS address)
	// stays reversible, so a bounce arriving later than this is refused.
	// Default 21; valid range 1-365, and 0 means the default.
	SRSMaxAgeDays int `hcl:"srs_max_age_days,optional" mapstructure:"srs_max_age_days"`
	// PostmasterAccount is the full address of a local account that receives
	// postmaster@ and abuse@ on any hosted domain with no live owner. Empty
	// means no fallback. The account may be created after startup.
	PostmasterAccount string `hcl:"postmaster_account,optional" mapstructure:"postmaster_account"`
	// SRSBouncesPerAddressPerHour caps bounces relayed through SRS to one
	// original sender address per hour, counted in memory per node. Over the
	// cap the bounce is dropped. Default 5; 0 disables.
	SRSBouncesPerAddressPerHour int `hcl:"srs_bounces_per_address_per_hour,optional" mapstructure:"srs_bounces_per_address_per_hour"`
	// SRSBouncesPerHour caps all bounces relayed through SRS per node per hour.
	// Default 200; 0 disables.
	SRSBouncesPerHour int `hcl:"srs_bounces_per_hour,optional" mapstructure:"srs_bounces_per_hour"`
	// TrustedNetworks lists CIDR blocks whose connecting source IP is treated
	// as an operator-trusted internal submitter (same as an authenticated
	// submission session) without requiring SMTP AUTH. Empty by default: no
	// address is trusted implicitly, not even loopback or RFC 1918 ranges.
	// See SMTPConfig.ParseTrustedNetworks and (*smtp.Session).inboundMeta.
	TrustedNetworks []string       `hcl:"trusted_networks,optional" mapstructure:"trusted_networks"`
	TLS             TLSConfig      `hcl:"tls,block" mapstructure:"tls"`
	Limits          SMTPLimits     `hcl:"limits,block" mapstructure:"limits"`
	Relay           SMTPRelay      `hcl:"relay,block" mapstructure:"relay"`
	DKIM            SMTPDKIMConfig `hcl:"dkim,block" mapstructure:"dkim"`
	// Greylisting defers the first delivery attempt of an unknown triplet on
	// the MX port. Off by default. A pointer block so a config file without it
	// still decodes (gohcl treats a non-pointer block as mandatory); read it
	// through GreylistSettings, which fills the defaults.
	Greylisting *SMTPGreylisting `hcl:"greylisting,block" mapstructure:"greylisting"`
}

// GreylistSettings returns the greylisting block with defaults for an absent
// block or a blank value.
func (c SMTPConfig) GreylistSettings() SMTPGreylisting {
	g := SMTPGreylisting{}
	if c.Greylisting != nil {
		g = *c.Greylisting
	}
	if g.Delay == "" {
		g.Delay = "5m"
	}
	if g.RetryWindow == "" {
		g.RetryWindow = "4h"
	}
	if g.PassLifetime == "" {
		g.PassLifetime = "864h"
	}
	return g
}

// SMTPGreylisting configures greylisting at RCPT on the MX port. The durations
// are Go duration strings ("5m", "4h"); there is no "d" unit, so 36 days is
// "864h".
type SMTPGreylisting struct {
	// Enabled turns greylisting on at RCPT on the MX port. The three timings below
	// are validated whether or not it is on.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Delay is how long a retry must wait after the first attempt.
	Delay string `hcl:"delay,optional" mapstructure:"delay"`
	// RetryWindow is how long after the first attempt a retry still passes.
	RetryWindow string `hcl:"retry_window,optional" mapstructure:"retry_window"`
	// PassLifetime is how long a client network stays known after a pass.
	PassLifetime string `hcl:"pass_lifetime,optional" mapstructure:"pass_lifetime"`
}

// Durations parses the three timings. Call it on a validated config.
func (g SMTPGreylisting) Durations() (delay, retryWindow, passLifetime time.Duration, err error) {
	if delay, err = time.ParseDuration(g.Delay); err != nil {
		return 0, 0, 0, fmt.Errorf("smtp.greylisting.delay: %w", err)
	}
	if retryWindow, err = time.ParseDuration(g.RetryWindow); err != nil {
		return 0, 0, 0, fmt.Errorf("smtp.greylisting.retry_window: %w", err)
	}
	if passLifetime, err = time.ParseDuration(g.PassLifetime); err != nil {
		return 0, 0, 0, fmt.Errorf("smtp.greylisting.pass_lifetime: %w", err)
	}
	return delay, retryWindow, passLifetime, nil
}

// validate checks the timings whether or not greylisting is enabled, so a
// typo is found before the switch is turned on.
func (g SMTPGreylisting) validate() error {
	delay, window, life, err := g.Durations()
	if err != nil {
		return err
	}
	switch GreylistTimingProblem(delay, window, life) {
	case "delay":
		return fmt.Errorf("smtp.greylisting.delay: %s is out of range (valid: above 0 up to 1h)", g.Delay)
	case "retry_window":
		return fmt.Errorf("smtp.greylisting.retry_window: %s is out of range (valid: above delay up to 168h)", g.RetryWindow)
	case "pass_lifetime":
		return fmt.Errorf("smtp.greylisting.pass_lifetime: %s is out of range (valid: at least retry_window up to 8760h)", g.PassLifetime)
	}
	return nil
}

// GreylistTimingProblem names the greylisting timing ("delay", "retry_window"
// or "pass_lifetime") that is out of range, or returns "" when all three are
// valid. It is the one rule shared by the config file and the web settings.
func GreylistTimingProblem(delay, window, life time.Duration) string {
	switch {
	case delay <= 0 || delay > time.Hour:
		return "delay"
	case window <= delay || window > 7*24*time.Hour:
		return "retry_window"
	case life < window || life > 365*24*time.Hour:
		return "pass_lifetime"
	}
	return ""
}

// ParseTrustedNetworks parses TrustedNetworks into net.IPNet values once, so
// callers can hold the parsed form for the lifetime of the process instead of
// re-parsing per connection. Returns (nil, nil) when no networks are
// configured. A malformed entry fails with an error naming the offending
// value, so a typo in the config file fails startup rather than silently
// disabling trust for that entry.
func (s *SMTPConfig) ParseTrustedNetworks() ([]*net.IPNet, error) {
	if len(s.TrustedNetworks) == 0 {
		return nil, nil
	}
	nets := make([]*net.IPNet, 0, len(s.TrustedNetworks))
	for _, entry := range s.TrustedNetworks {
		entry = strings.TrimSpace(entry)
		_, ipNet, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("smtp.trusted_networks: invalid CIDR %q: %w", entry, err)
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}

type SMTPLimits struct {
	// MaxMessageSize is the largest accepted message, such as "25MB".
	MaxMessageSize string `hcl:"max_message_size,optional" mapstructure:"max_message_size"`
	// MaxRecipients caps recipients per message on every path. 0 or below
	// means the default of 100, never unlimited. A per-user send limit can
	// raise it to 1000, so the submission listeners advertise
	// max(MaxRecipients, 1000) and enforce each user's cap themselves.
	MaxRecipients int `hcl:"max_recipients,optional" mapstructure:"max_recipients"`
	// MaxConnections caps concurrent connections per SMTP listener.
	MaxConnections int `hcl:"max_connections,optional" mapstructure:"max_connections"`
	// FloodThreshold is how many messages one sender may submit per hour before
	// the flood limiter refuses more. 0 or below disables it.
	FloodThreshold int `hcl:"flood_threshold,optional" mapstructure:"flood_threshold"`
	// MessagesPerMinute caps accepted inbound messages per source IP per minute.
	// 0 disables the limit.
	MessagesPerMinute int `hcl:"messages_per_minute,optional" mapstructure:"messages_per_minute"`
	// MaxConnectionsPerIP caps concurrent SMTP connections from a single source IP.
	// 0 disables the limit.
	MaxConnectionsPerIP int `hcl:"max_connections_per_ip,optional" mapstructure:"max_connections_per_ip"`
	// OutboundMessagesPerMinute caps accepted authenticated-submission messages
	// per user per minute, bounding damage from a single compromised account.
	// 0 disables the limit.
	OutboundMessagesPerMinute int `hcl:"outbound_messages_per_minute,optional" mapstructure:"outbound_messages_per_minute"`
	// OutboundRecipientsPerHour caps external recipients per user per hour,
	// counted per recipient across SMTP submission and web compose. 0 disables
	// the limit. The budget is in memory and per node: a restart resets it and
	// with N nodes the effective ceiling is N times this value. Values below
	// max_recipients would refuse legitimate full-size messages permanently.
	OutboundRecipientsPerHour int `hcl:"outbound_recipients_per_hour,optional" mapstructure:"outbound_recipients_per_hour"`
	// GroupFanoutPerHour caps the member copies one sender may cause by posting
	// to group addresses per hour, apart from outbound_recipients_per_hour (a
	// group member is a local recipient, not an external one). Authenticated
	// submission and web compose count per account, mail from the internet per
	// source IP (a trusted upstream relay puts every sender on one key). 0
	// disables the limit; negative values are refused. The count is in memory
	// and per node: a restart resets it and with N nodes the effective ceiling
	// is N times this value. Values below the 1000-member group maximum make a
	// full group impossible to post to.
	GroupFanoutPerHour int `hcl:"group_fanout_per_hour,optional" mapstructure:"group_fanout_per_hour"`
	// SendAsVerifyMaxPerHour caps send-as verification mails per user per hour
	// (in memory, per node). 0 disables the limit.
	SendAsVerifyMaxPerHour int `hcl:"send_as_verify_max_per_hour,optional" mapstructure:"send_as_verify_max_per_hour"`
}

type SMTPRelay struct {
	// Enabled sends outbound mail through the smarthost in host instead of
	// delivering to each recipient's MX. It has no effect while host is empty.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Host is the smarthost, as host:port.
	Host string `hcl:"host,optional" mapstructure:"host"`
	// Username is the SMTP AUTH user name for the smarthost. Treated as a secret:
	// never logged.
	Username string `hcl:"username,optional" mapstructure:"username"`
	// Password is the SMTP AUTH password for the smarthost. A secret: never
	// logged.
	Password string `hcl:"password,optional" mapstructure:"password"`
	// AllowInsecureAuth permits sending AUTH credentials over an unencrypted
	// connection. Use only when relaying over a trusted private network where
	// STARTTLS is unavailable. Defaults to false: credentials are never sent
	// unless STARTTLS completes successfully.
	AllowInsecureAuth bool `hcl:"allow_insecure_auth,optional" mapstructure:"allow_insecure_auth"`
	// MTASTSEnabled honours recipient-domain MTA-STS policies (RFC 8461) on
	// outbound MX delivery: enforce-mode domains require an authenticated TLS
	// connection to a policy-listed MX or delivery is deferred. Default off, so
	// delivery stays opportunistic-STARTTLS until enabled.
	MTASTSEnabled bool `hcl:"mta_sts_enabled,optional" mapstructure:"mta_sts_enabled"`
	// DANEEnabled honours DNSSEC-authenticated DANE TLSA records (RFC 7672) on
	// outbound MX delivery: when a securely-resolved MX host publishes a secure
	// TLSA record, TLS is mandatory and the server certificate must match the
	// record (DANE takes precedence over MTA-STS). Default off.
	DANEEnabled bool `hcl:"dane_enabled,optional" mapstructure:"dane_enabled"`
	// DNSSECResolver is the recursive resolver (host:port) used for DANE TLSA
	// lookups. Records are validated in-process, so the resolver is trusted only
	// to deliver data, not to validate. Defaults to 1.1.1.1:53 when empty.
	DNSSECResolver string `hcl:"dnssec_resolver,optional" mapstructure:"dnssec_resolver"`
}

type SMTPDKIMConfig struct {
	// Selector is the DKIM selector used when signing outbound mail.
	Selector string `hcl:"selector,optional" mapstructure:"selector"`
	// Domain is the server's mail domain. It is seeded as a managed domain at
	// startup and used for the HELO name when smtp.hostname gives none.
	Domain string `hcl:"domain,optional" mapstructure:"domain"`
	// PrivateKeyFile is the path to the PEM private key the signer uses. Empty
	// turns file-configured DKIM signing off.
	PrivateKeyFile string `hcl:"private_key_file,optional" mapstructure:"private_key_file"`
}

type IMAPConfig struct {
	// Enabled turns the IMAP listeners on.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Port is the STARTTLS IMAP port. In the dev role the production default of
	// 143 becomes 1143.
	Port int `hcl:"port,optional" mapstructure:"port"`
	// PortTLS is the implicit-TLS IMAPS port. In the dev role the production
	// default of 993 becomes 1993.
	PortTLS int `hcl:"port_tls,optional" mapstructure:"port_tls"`
	// ProxyProtocol makes the IMAP listeners read a PROXY protocol header from the
	// proxy in server.trusted_proxies. Requires trusted_proxies.
	ProxyProtocol bool `hcl:"proxy_protocol,optional" mapstructure:"proxy_protocol"`
	// MaxConnections caps concurrent connections per listener (plain and TLS
	// each get their own cap, as SMTP does). 0 or below means the default, 1024.
	MaxConnections int `hcl:"max_connections,optional" mapstructure:"max_connections"`
	// MaxConnectionsPerIP caps concurrent connections from one source IP across
	// both listeners. 0 disables it. Behind a TCP proxy without proxy_protocol
	// every client shares the proxy's IP, so set this to 0 or a high value.
	MaxConnectionsPerIP int `hcl:"max_connections_per_ip,optional" mapstructure:"max_connections_per_ip"`
	// OtherUsersPrefix and SharedPrefix are the NAMESPACE prefixes for other
	// users' and shared mailboxes. A personal folder may not take either name.
	OtherUsersPrefix string `hcl:"other_users_prefix,optional" mapstructure:"other_users_prefix"`
	// SharedPrefix is the NAMESPACE prefix for shared folders. It must differ from
	// other_users_prefix, ignoring case.
	SharedPrefix string `hcl:"shared_prefix,optional" mapstructure:"shared_prefix"`
}

// Default IMAP namespace prefixes. internal/store declares the same strings
// (config cannot import it); TestIMAPNamespaceDefaultsMatchStore pins them.
const (
	DefaultIMAPOtherUsersPrefix = "Other Users"
	DefaultIMAPSharedPrefix     = "Shared"
)

// validateNamespacePrefixes refuses prefixes that would break NAMESPACE or
// make the two namespaces impossible to tell apart.
func (c IMAPConfig) validateNamespacePrefixes() error {
	for _, p := range []struct{ key, val string }{
		{"imap.other_users_prefix", c.OtherUsersPrefix},
		{"imap.shared_prefix", c.SharedPrefix},
	} {
		switch {
		case p.val == "":
			return fmt.Errorf("%s: must not be empty", p.key)
		case strings.Contains(p.val, "/"):
			return fmt.Errorf("%s: %q must not contain %q", p.key, p.val, "/")
		case strings.EqualFold(p.val, "INBOX"):
			return fmt.Errorf("%s: %q is reserved (INBOX)", p.key, p.val)
		case strings.TrimSpace(p.val) != p.val:
			return fmt.Errorf("%s: %q must not start or end with white space", p.key, p.val)
		case strings.ContainsAny(p.val, `*%"\`):
			// LIST wildcards would make the prefix match other folders, and
			// quotes or backslashes need escaping in every NAMESPACE reply.
			return fmt.Errorf("%s: %q must not contain *, %%, \" or \\", p.key, p.val)
		case strings.ContainsFunc(p.val, unicode.IsControl):
			return fmt.Errorf("%s: %q must not contain control characters", p.key, p.val)
		}
	}
	if strings.EqualFold(c.OtherUsersPrefix, c.SharedPrefix) {
		return fmt.Errorf("imap.other_users_prefix and imap.shared_prefix must differ (case-insensitive), both are %q", c.OtherUsersPrefix)
	}
	return nil
}

type POP3Config struct {
	// Enabled turns the POP3 listeners on.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Port is the STARTTLS POP3 port. In the dev role the production default of
	// 110 becomes 1110.
	Port int `hcl:"port,optional" mapstructure:"port"`
	// PortTLS is the implicit-TLS POP3S port. In the dev role the production
	// default of 995 becomes 1995.
	PortTLS int `hcl:"port_tls,optional" mapstructure:"port_tls"`
	// ProxyProtocol makes the POP3 listeners read a PROXY protocol header from the
	// proxy in server.trusted_proxies. Requires trusted_proxies.
	ProxyProtocol bool `hcl:"proxy_protocol,optional" mapstructure:"proxy_protocol"`
	// MaxConnections caps concurrent connections per listener (plain and TLS
	// each get their own cap, as SMTP does). 0 or below means the default, 1024.
	MaxConnections int `hcl:"max_connections,optional" mapstructure:"max_connections"`
	// MaxConnectionsPerIP caps concurrent connections from one source IP across
	// both listeners. 0 disables it. Behind a TCP proxy without proxy_protocol
	// every client shares the proxy's IP, so set this to 0 or a high value.
	MaxConnectionsPerIP int `hcl:"max_connections_per_ip,optional" mapstructure:"max_connections_per_ip"`
}

type WebConfig struct {
	// Enabled is meant to switch the web server off. Nothing reads it today.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Port is the HTTPS port of the web UI. In the dev role the production default
	// of 443 becomes 8080.
	Port int `hcl:"port,optional" mapstructure:"port"`
	// SessionSecret keys the HMAC on the session cookies. A secret: never logged.
	// Required outside the dev role, where it must be at least 32 bytes. Empty is
	// accepted in dev.
	SessionSecret string       `hcl:"session_secret,optional" mapstructure:"session_secret"`
	TLS           WebTLSConfig `hcl:"tls,block" mapstructure:"tls"`
	// HTTPSRedirect starts a plain HTTP listener on http_redirect_port that
	// redirects to HTTPS. Not used in the dev role.
	HTTPSRedirect bool `hcl:"https_redirect,optional" mapstructure:"https_redirect"`
	// HTTPRedirectPort is the port of the HTTP to HTTPS redirect listener. 0 means
	// 80.
	HTTPRedirectPort int `hcl:"http_redirect_port,optional" mapstructure:"http_redirect_port"`
	// PlainHTTP disables TLS for the web server. Use when running behind a
	// TLS-terminating reverse proxy on a trusted network.
	PlainHTTP bool `hcl:"plain_http,optional" mapstructure:"plain_http"`
	// BehindTLSProxy indicates the web server is fronted by a trusted
	// TLS-terminating proxy (e.g. Traefik). When set, auth cookies are marked
	// Secure even though the local connection is plain HTTP.
	BehindTLSProxy bool `hcl:"behind_tls_proxy,optional" mapstructure:"behind_tls_proxy"`
	// ClientCA is a PEM file of CA certificates. When set, the web listener
	// asks browsers for a client certificate (never requires one) and a user
	// may register a certificate issued by one of these CAs to sign in with.
	// Empty (the default) switches the feature off. Restart class.
	ClientCA string `hcl:"client_ca,optional" mapstructure:"client_ca"`
	// SourceURL is where the web UI's "Source code" link points. Bongo is
	// AGPL-3.0, so a deployment running modified code must offer that code to
	// its users (section 13); a modified deployment points this at its own
	// source. Must be an http or https URL.
	SourceURL string `hcl:"source_url,optional" mapstructure:"source_url"`
}

// LoadClientCAPool reads the web.client_ca bundle. It returns a nil pool and no
// error when the key is unset. Errors name the key and path, never file
// contents. Every certificate in the file must parse and be a CA.
func (c *Config) LoadClientCAPool() (*x509.CertPool, error) {
	if c.Web.ClientCA == "" {
		return nil, nil
	}
	data, err := os.ReadFile(c.Web.ClientCA)
	if err != nil {
		return nil, fmt.Errorf("web.client_ca: reading %s: %w", c.Web.ClientCA, err)
	}
	pool := x509.NewCertPool()
	n := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("web.client_ca: %s holds a certificate that does not parse", c.Web.ClientCA)
		}
		if !cert.IsCA || !cert.BasicConstraintsValid {
			return nil, fmt.Errorf("web.client_ca: %s holds a certificate that is not a CA", c.Web.ClientCA)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, fmt.Errorf("web.client_ca: %s holds no CA certificate", c.Web.ClientCA)
	}
	return pool, nil
}

// validateClientCA checks web.client_ca: it needs this process to terminate TLS.
func (c *Config) validateClientCA() error {
	if c.Web.ClientCA == "" {
		return nil
	}
	if c.Web.BehindTLSProxy {
		return errors.New("web.client_ca: cannot be combined with web.behind_tls_proxy (client certificates from a proxy are never trusted)")
	}
	if c.Web.PlainHTTP {
		return errors.New("web.client_ca: cannot be combined with web.plain_http (needs this process to terminate TLS)")
	}
	_, err := c.LoadClientCAPool()
	return err
}

// DefaultSourceURL is the upstream repository, used when web.source_url is
// unset.
const DefaultSourceURL = "https://github.com/bongo-project/bongo"

// validateSourceURL checks web.source_url. Empty is allowed and means the
// default.
func (c *Config) validateSourceURL() error {
	if c.Web.SourceURL == "" {
		return nil
	}
	u, err := url.Parse(c.Web.SourceURL)
	if err != nil {
		return fmt.Errorf("web.source_url: invalid URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("web.source_url: %q must be an absolute http or https URL", c.Web.SourceURL)
	}
	return nil
}

// CalendarConfig holds calendar settings.
type CalendarConfig struct {
	Subscriptions *CalendarSubscriptionsConfig `hcl:"subscriptions,block" mapstructure:"subscriptions"`
}

// CalendarSubscriptionsConfig configures subscriptions to external ICS feeds.
type CalendarSubscriptionsConfig struct {
	// AllowPrivateNetworks lets a subscription fetch from loopback, private and
	// link-local addresses. Off by default: the URL is typed by a user, so on
	// an internet-facing server it is a way to reach the internal network. It
	// lifts only the address rule; the port, scheme and user-information rules
	// stay. Restart to change.
	AllowPrivateNetworks bool `hcl:"allow_private_networks,optional" mapstructure:"allow_private_networks"`
}

// SubscriptionsAllowPrivateNetworks reports calendar.subscriptions.allow_private_networks;
// an absent block means false.
func (c *Config) SubscriptionsAllowPrivateNetworks() bool {
	return c != nil && c.Calendar != nil && c.Calendar.Subscriptions != nil && c.Calendar.Subscriptions.AllowPrivateNetworks
}

type CalDAVConfig struct {
	// Enabled is meant to switch CalDAV and CardDAV on. Nothing reads it today.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
}

type AntispamConfig struct {
	Builtin AntispamBuiltin `hcl:"builtin,block" mapstructure:"builtin"`
	Rspamd  RspamdConfig    `hcl:"rspamd,block" mapstructure:"rspamd"`
	// SpamAssassin is a pointer block (unlike Rspamd) because hclsimple/gohcl
	// treats a non-pointer block field as mandatory: a plain struct here would
	// make every existing config file without a spamassassin block (including
	// the deployed bongo.prod.hcl) fail to decode with "Missing spamassassin
	// block". See the AgentServer (*AgentConfig) field on Config for the
	// existing precedent of a pointer HCL block with nil-safe accessors.
	SpamAssassin *SpamAssassinConfig `hcl:"spamassassin,block" mapstructure:"spamassassin"`

	// DNSBL is a pointer block for the same reason as SpamAssassin above:
	// hclsimple/gohcl treats a non-pointer block field as mandatory, so a
	// plain struct here would make every existing config file without a
	// dnsbl block (including the deployed bongo.prod.hcl and every test
	// fixture) fail to decode with "Missing dnsbl block".
	DNSBL *DNSBLConfig `hcl:"dnsbl,block" mapstructure:"dnsbl"`

	// Inbound DMARC policy evaluation checks SPF/DKIM identifier alignment
	// against the RFC5322.From domain and honours the domain's published policy
	// — the primary defence against same-domain sender spoofing reaching the
	// inbox. It is ON and enforcing by default (the zero value); the options
	// below are inverted so omitting them keeps the protection enabled.
	//
	// DMARCDisabled turns off DMARC evaluation entirely.
	DMARCDisabled bool `hcl:"dmarc_disabled,optional" mapstructure:"dmarc_disabled"`
	// DMARCMonitorOnly evaluates DMARC and logs the result but does not apply
	// the policy (monitoring mode), so nothing is quarantined or rejected.
	DMARCMonitorOnly bool `hcl:"dmarc_monitor_only,optional" mapstructure:"dmarc_monitor_only"`
}

// DMARCEnabled reports whether inbound DMARC evaluation is active (default true).
func (a AntispamConfig) DMARCEnabled() bool { return !a.DMARCDisabled }

// DMARCEnforce reports whether a failing DMARC policy is applied to delivery
// (default true). False means monitoring mode (evaluate and log only).
func (a AntispamConfig) DMARCEnforce() bool { return !a.DMARCMonitorOnly }

// DNSBLConfig configures DNS blocklist (DNSBL/RBL) checks: a global
// enable/timeout/cache TTL plus a repeated set of zones to query, each with
// its own scoring weight. Fields feed internal/dnsbl.NewChecker; this package
// has no knowledge of dnsbl.Checker and never constructs one.
type DNSBLConfig struct {
	// Enabled queries the listed blocklist zones for each connecting address and
	// adds their weights to the spam score.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Timeout is a duration string (e.g. "5s"), parsed by DNSBLTimeout().
	Timeout string `hcl:"timeout,optional" mapstructure:"timeout"`
	// CacheTTL is a duration string (e.g. "10m"), parsed by DNSBLCacheTTL().
	CacheTTL string `hcl:"cache_ttl,optional" mapstructure:"cache_ttl"`
	// Zones is a repeated `zone "name" { weight = N }` block. gohcl replaces
	// this slice wholesale on decode (it is not merged with any default), so
	// all defaulting of an individual zone's weight happens in
	// resolvedZones/DNSBLZones, not here.
	Zones []DNSBLZone `hcl:"zone,block" mapstructure:"zone"`
}

// DNSBLZone is one blocklist zone to query, with its scoring weight. Name is
// an HCL block label (`zone "zen.spamhaus.org" { ... }`), not an attribute,
// so it must be declared before any hcl attribute tags for gohcl to parse it
// as the block's label.
type DNSBLZone struct {
	// Name is the blocklist zone, the label of the zone block, for example
	// "zen.spamhaus.org". Required, and unique after normalisation.
	Name string `hcl:"name,label"`
	// Weight is what a listing in this zone adds to the spam score, from 0 to 1. 0
	// or omitted means 0.25.
	Weight float64 `hcl:"weight,optional" mapstructure:"weight"`
}

// DNSBL backend defaults.
//
//   - dnsblDefaultWeight is the score contribution of a zone with no explicit
//     weight. 0.25 is meaningful but well below antispamDefaultThreshold
//     (0.5), so a single blocklist listing alone can never tag a message as
//     spam — it must be corroborated by another signal (a second listing, a
//     failed DMARC check, the builtin heuristic scorer, etc).
//   - dnsblDefaultTimeout and dnsblDefaultCacheTTL deliberately mirror the
//     unexported defaultTimeout/defaultCacheTTL in internal/dnsbl/dnsbl.go
//     (5s / 10m). This package cannot import those unexported constants, so
//     the two must be kept in step by hand if either changes.
const (
	dnsblDefaultWeight   = 0.25
	dnsblDefaultTimeout  = 5 * time.Second
	dnsblDefaultCacheTTL = 10 * time.Minute
)

// DNSBLEnabled reports whether the dnsbl block is present and explicitly
// enabled. False when the block is absent (nil receiver) or enabled = false
// — an absent block must never silently behave as enabled.
func (a AntispamConfig) DNSBLEnabled() bool {
	return a.DNSBL != nil && a.DNSBL.Enabled
}

// DNSBLZones returns the configured zones with weights resolved (an explicit
// or omitted zero weight becomes dnsblDefaultWeight; see resolvedZones).
// Names are trimmed and lower-cased to match internal/dnsbl's own zone
// normalisation. Returns nil when the block is absent or has no zones.
func (a AntispamConfig) DNSBLZones() []DNSBLZone {
	return a.DNSBL.resolvedZones()
}

// DNSBLZoneNames returns just the (normalised) zone names, for callers that
// only need internal/dnsbl.NewChecker's zones argument.
func (a AntispamConfig) DNSBLZoneNames() []string {
	zones := a.DNSBLZones()
	names := make([]string, 0, len(zones))
	for _, z := range zones {
		names = append(names, z.Name)
	}
	return names
}

// DNSBLTimeout parses Timeout into a time.Duration, defaulting to 5s
// (dnsblDefaultTimeout) when the block is absent, unset, or unparseable.
// The unparseable fallback is safe because DNSBLConfig.Validate is expected
// to have already rejected an unparseable value at startup (see
// internal/agent.Run); this accessor stays lenient so it never panics if
// called before or without validation having run.
func (a AntispamConfig) DNSBLTimeout() time.Duration {
	if a.DNSBL == nil || a.DNSBL.Timeout == "" {
		return dnsblDefaultTimeout
	}
	d, err := time.ParseDuration(a.DNSBL.Timeout)
	if err != nil {
		return dnsblDefaultTimeout
	}
	return d
}

// DNSBLCacheTTL parses CacheTTL into a time.Duration, defaulting to 10m
// (dnsblDefaultCacheTTL) when the block is absent, unset, or unparseable.
// See DNSBLTimeout for why the fallback is deliberately lenient.
func (a AntispamConfig) DNSBLCacheTTL() time.Duration {
	if a.DNSBL == nil || a.DNSBL.CacheTTL == "" {
		return dnsblDefaultCacheTTL
	}
	d, err := time.ParseDuration(a.DNSBL.CacheTTL)
	if err != nil {
		return dnsblDefaultCacheTTL
	}
	return d
}

// normalizeDNSBLZone must match internal/dnsbl's normalizeZone exactly: trim,
// lower-case, and strip a trailing dot. Both Validate and resolvedZones use
// it, so the duplicate check and the names handed to the checker can never
// disagree. Getting this wrong is not cosmetic: if config treats
// "zen.spamhaus.org" and "zen.spamhaus.org." as distinct while dnsbl collapses
// them, Validate passes, the same blocklist is queried twice, and its weight
// is counted twice against the sender.
//
// internal/dnsbl's version is unexported and this package deliberately holds
// no dnsbl import, so the two must be kept in step by hand.
func normalizeDNSBLZone(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// resolvedZones normalises zone names (see normalizeDNSBLZone) and applies
// dnsblDefaultWeight to any zone
// whose Weight is exactly 0. HCL cannot distinguish "weight = 0" from "weight
// omitted" on a float64 field, so the two are treated identically: a
// zero-weight zone would never contribute to the spam score, which is
// pointless, so "0 means use the default" is the more useful reading. This
// also means an operator cannot configure an explicit zero weight to
// deliberately disable one zone while keeping it listed — removing the zone
// block is how you do that.
func (c *DNSBLConfig) resolvedZones() []DNSBLZone {
	if c == nil {
		return nil
	}
	out := make([]DNSBLZone, 0, len(c.Zones))
	for _, z := range c.Zones {
		weight := z.Weight
		if weight == 0 {
			weight = dnsblDefaultWeight
		}
		out = append(out, DNSBLZone{
			Name:   normalizeDNSBLZone(z.Name),
			Weight: weight,
		})
	}
	return out
}

// Validate checks the dnsbl block for invalid values, naming the offending
// value in the returned error so a config typo fails startup with a clear
// message (see internal/agent.Run, and SMTPConfig.ParseTrustedNetworks for
// the pattern this follows). A nil receiver (no dnsbl block) is valid and
// returns nil.
//
// Validation runs against the RAW zone list, before any weight defaulting:
// resolvedZones maps an explicit 0 to dnsblDefaultWeight, and running
// validation after that mapping would let an out-of-range weight of exactly
// 0 slip through disguised as "omitted". A negative weight is the most
// important case to catch here: it would SUBTRACT from the spam score,
// making a blocklisted IP look cleaner than an unlisted one, turning an
// operator typo into a spam-delivery mechanism.
func (c *DNSBLConfig) Validate() error {
	if c == nil {
		return nil
	}

	seen := make(map[string]bool, len(c.Zones))
	for _, z := range c.Zones {
		name := normalizeDNSBLZone(z.Name)
		if name == "" {
			return fmt.Errorf("antispam.dnsbl.zone: empty zone name")
		}
		if seen[name] {
			return fmt.Errorf("antispam.dnsbl.zone %q: duplicate zone", name)
		}
		seen[name] = true
		if z.Weight < 0 || z.Weight > 1 {
			return fmt.Errorf("antispam.dnsbl.zone %q: weight %v outside [0.0, 1.0]", name, z.Weight)
		}
	}

	if c.Timeout != "" {
		if _, err := time.ParseDuration(c.Timeout); err != nil {
			return fmt.Errorf("antispam.dnsbl.timeout: invalid duration %q: %w", c.Timeout, err)
		}
	}
	if c.CacheTTL != "" {
		if _, err := time.ParseDuration(c.CacheTTL); err != nil {
			return fmt.Errorf("antispam.dnsbl.cache_ttl: invalid duration %q: %w", c.CacheTTL, err)
		}
	}

	return nil
}

type AntispamBuiltin struct {
	// Enabled turns the built-in Bayesian classifier on when the antispam stage
	// uses the builtin backend.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Threshold is the spam score at or above which mail is tagged as spam and
	// routed to Junk. Valid range (0.0, 1.0]. Defaults to 0.5 when unset.
	Threshold float64 `hcl:"threshold,optional" mapstructure:"threshold"`
	// HighThreshold is the spam score at or above which mail is quarantined
	// instead of delivered. Valid range (0.0, 1.0]. Defaults to 0.9 when unset
	// and is never lower than Threshold.
	HighThreshold float64 `hcl:"high_threshold,optional" mapstructure:"high_threshold"`
}

// Built-in heuristic spam-scorer defaults, used when the configured thresholds
// are unset or fall outside the (0.0, 1.0] range.
const (
	antispamDefaultThreshold     float32 = 0.5
	antispamDefaultHighThreshold float32 = 0.9
)

// SpamThreshold returns the tag-as-spam threshold, falling back to the default
// (0.5) when the configured value is unset or outside the (0.0, 1.0] range.
func (b AntispamBuiltin) SpamThreshold() float32 {
	if b.Threshold > 0 && b.Threshold <= 1 {
		return float32(b.Threshold)
	}
	return antispamDefaultThreshold
}

// SpamHighThreshold returns the quarantine threshold, falling back to the
// default (0.9) when unset or out of range. It is never lower than the
// tag threshold so the tag/quarantine ordering is always well-defined.
func (b AntispamBuiltin) SpamHighThreshold() float32 {
	high := antispamDefaultHighThreshold
	if b.HighThreshold > 0 && b.HighThreshold <= 1 {
		high = float32(b.HighThreshold)
	}
	if t := b.SpamThreshold(); high < t {
		high = t
	}
	return high
}

type RspamdConfig struct {
	// Enabled uses rspamd as the antispam backend when the antispam stage names
	// it.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// URL is rspamd's scan endpoint (the normal worker). Empty means
	// http://localhost:11333.
	URL string `hcl:"url,optional" mapstructure:"url"`
	// Timeout is a duration string (e.g. "30s"), parsed by RspamdTimeout().
	Timeout string `hcl:"timeout,optional" mapstructure:"timeout"`
	// Password is sent as rspamd's Password header. A secret: never written to a log.
	Password string `hcl:"password,optional" mapstructure:"password"`

	// LearnEnabled sends spam reports from mail clients and the web UI to
	// rspamd's controller (/learnspam, /learnham) as well as training the
	// local Bayes filter. Off by default. The controller is a different
	// rspamd worker from the one URL names (default port 11334, not 11333).
	// File only: the web settings do not edit it.
	LearnEnabled bool `hcl:"learn_enabled,optional" mapstructure:"learn_enabled"`
	// LearnURL is the rspamd controller worker. Defaults to
	// http://localhost:11334.
	LearnURL string `hcl:"learn_url,optional" mapstructure:"learn_url"`
	// LearnPassword is the controller password, sent as the Password header.
	// A secret: never written to a log.
	LearnPassword string `hcl:"learn_password,optional" mapstructure:"learn_password"`
}

// defaultRspamdLearnURL is rspamd's stock controller worker endpoint.
const defaultRspamdLearnURL = "http://localhost:11334"

// RspamdLearnURL returns the configured controller endpoint, or the default.
func (r RspamdConfig) RspamdLearnURL() string {
	if r.LearnURL == "" {
		return defaultRspamdLearnURL
	}
	return strings.TrimRight(r.LearnURL, "/")
}

// defaultRspamdTimeout mirrors the unexported default in
// internal/pipeline/antispam/rspamd.go (30s); keep the two in step by hand.
const defaultRspamdTimeout = 30 * time.Second

// RspamdTimeout parses Timeout, defaulting to 30s when unset or unparseable.
func (r RspamdConfig) RspamdTimeout() time.Duration {
	if r.Timeout == "" {
		return defaultRspamdTimeout
	}
	d, err := time.ParseDuration(r.Timeout)
	if err != nil || d <= 0 {
		return defaultRspamdTimeout
	}
	return d
}

// validate checks the rspamd block. It never echoes the password.
func (r RspamdConfig) validate() error {
	if r.Timeout != "" {
		d, err := time.ParseDuration(r.Timeout)
		if err != nil || d < 100*time.Millisecond || d > 5*time.Minute {
			return fmt.Errorf("antispam.rspamd.timeout: %q is not a duration between 100ms and 5m", r.Timeout)
		}
	}
	if len(r.Password) > 256 || strings.ContainsFunc(r.Password, func(c rune) bool { return c < ' ' || c == 0x7f }) {
		return fmt.Errorf("antispam.rspamd.password: must be at most 256 characters with no control characters")
	}
	if len(r.LearnPassword) > 256 || strings.ContainsFunc(r.LearnPassword, func(c rune) bool { return c < ' ' || c == 0x7f }) {
		return fmt.Errorf("antispam.rspamd.learn_password: must be at most 256 characters with no control characters")
	}
	if r.LearnURL != "" {
		u, err := url.Parse(r.LearnURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return fmt.Errorf("antispam.rspamd.learn_url: must be an http or https URL with a host and no user info")
		}
	}
	return nil
}

// defaultRspamdURL is rspamd's stock normal-worker HTTP endpoint.
const defaultRspamdURL = "http://localhost:11333"

// RspamdURL returns the configured rspamd endpoint, or the default when unset.
// Kept here alongside the SpamAssassin accessors so every external-backend
// default lives in the config package rather than at the construction site.
func (r RspamdConfig) RspamdURL() string {
	if r.URL == "" {
		return defaultRspamdURL
	}
	return r.URL
}

// SpamAssassinConfig configures the SpamAssassin (spamd) external antispam
// backend. Fields are derived strictly from the options NewSpamAssassinProcessor
// accepts (internal/pipeline/antispam/spamassassin.go) — there is no processor
// option for anything beyond host/port/timeout/threshold, so none is added here.
type SpamAssassinConfig struct {
	// Enabled uses spamd as the antispam backend when the antispam stage names it.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Host is the spamd host name. Empty means localhost.
	Host string `hcl:"host,optional" mapstructure:"host"`
	// Port is the spamd TCP port. 0 means 783.
	Port int `hcl:"port,optional" mapstructure:"port"`
	// Timeout is a duration string (e.g. "30s"), parsed by SATimeout().
	Timeout string `hcl:"timeout,optional" mapstructure:"timeout"`
	// Threshold is the spamd raw-score threshold used to normalise its score
	// into the pipeline's [0,1] range (WithSAThreshold). Should match the
	// "required_score" configured in spamd's local.cf.
	Threshold float64 `hcl:"threshold,optional" mapstructure:"threshold"`
}

// SpamAssassin backend defaults, mirroring the zero-value defaults baked into
// NewSpamAssassinProcessor so agent.go never has to special-case an absent
// (nil) spamassassin block.
const (
	saDefaultHost      = "localhost"
	saDefaultPort      = 783
	saDefaultTimeout   = 30 * time.Second
	saDefaultThreshold = 5.0
)

// SAEnabled reports whether the spamassassin block explicitly enables the
// backend. This is informational only — stage.Backend, not this flag, is what
// selects the antispam backend (see buildAntispamProcessor in internal/agent).
// A false Enabled with backend = "spamassassin" (or vice versa) is a
// configuration mismatch that agent.go logs a warning for at startup.
func (c *SpamAssassinConfig) SAEnabled() bool {
	return c != nil && c.Enabled
}

// SAHost returns the configured spamd hostname, defaulting to "localhost"
// when the block is absent (nil receiver) or the field is unset.
func (c *SpamAssassinConfig) SAHost() string {
	if c == nil || c.Host == "" {
		return saDefaultHost
	}
	return c.Host
}

// SAPort returns the configured spamd TCP port, defaulting to 783.
func (c *SpamAssassinConfig) SAPort() int {
	if c == nil || c.Port == 0 {
		return saDefaultPort
	}
	return c.Port
}

// SATimeout parses Timeout into a time.Duration, defaulting to 30s (matching
// QueuePollInterval/PipelinePollInterval's fallback-on-parse-error pattern).
func (c *SpamAssassinConfig) SATimeout() time.Duration {
	if c == nil || c.Timeout == "" {
		return saDefaultTimeout
	}
	d, err := time.ParseDuration(c.Timeout)
	if err != nil {
		return saDefaultTimeout
	}
	return d
}

// SAThreshold returns the configured spamd score threshold, defaulting to 5.0
// when the block is absent or the value is unset/non-positive.
func (c *SpamAssassinConfig) SAThreshold() float64 {
	if c == nil || c.Threshold <= 0 {
		return saDefaultThreshold
	}
	return c.Threshold
}

type AntivirusConfig struct {
	ClamAV ClamAVConfig `hcl:"clamav,block" mapstructure:"clamav"`
}

type ClamAVConfig struct {
	// Enabled uses ClamAV when the antivirus stage is on.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Socket is the path of clamd's Unix socket.
	Socket string `hcl:"socket,optional" mapstructure:"socket"`
	// OnFailure controls what happens to a message when clamd is unreachable
	// or returns an error response. Valid values: "quarantine" (default —
	// the message is not delivered unscanned; drainable later via the admin
	// bulk rescan action) and "accept" (deliver unscanned, logged at ERROR).
	// See FailurePolicy for the normalisation applied to this raw value.
	OnFailure string `hcl:"on_failure,optional" mapstructure:"on_failure"`
}

// clamAVKnownFailurePolicies is the set of valid ClamAVConfig.OnFailure
// values, used by both FailurePolicy (defensive normalisation) and Validate
// (early operator feedback).
var clamAVKnownFailurePolicies = map[string]bool{
	"":           true, // unset means the default, "quarantine"
	"quarantine": true,
	"accept":     true,
}

// FailurePolicy returns the normalised on_failure value: "quarantine"
// (default) or "accept". Any other value — including empty/unset — is
// treated as "quarantine", the safer default. config.Validate() runs on
// the serve startup path, but this still normalises defensively at the point
// of use rather than assuming validation has run; callers that detect a
// value outside clamAVKnownFailurePolicies should log the coercion.
func (c ClamAVConfig) FailurePolicy() string {
	if c.OnFailure == "accept" {
		return "accept"
	}
	return "quarantine"
}

// validAgentNames is the set of valid agent type names for the "agent" role.
var validAgentNames = map[string]bool{
	"smtp":      true,
	"imap":      true,
	"pop3":      true,
	"antispam":  true,
	"antivirus": true,
	"caldav":    true,
}

// ValidAgentNames returns a sorted list of valid agent type names.
func ValidAgentNames() []string {
	return []string{"antispam", "antivirus", "caldav", "imap", "pop3", "smtp"}
}

// validRoles is the set of valid server roles.
var validRoles = map[string]bool{
	"dev":    true,
	"server": true,
	"edge":   true,
	"agent":  true,
}

// Validate checks the top-level config for invalid values.
func (c *Config) Validate() error {
	if !validRoles[c.Server.Role] {
		return fmt.Errorf("server.role: unknown role %q (valid: dev, server, edge, agent)", c.Server.Role)
	}

	if err := c.validateControlAddr(); err != nil {
		return err
	}

	if err := c.IMAP.validateNamespacePrefixes(); err != nil {
		return err
	}

	if err := c.Telemetry.Log.validateComponents(); err != nil {
		return err
	}

	if err := c.validateClientCA(); err != nil {
		return err
	}
	if err := c.validateSourceURL(); err != nil {
		return err
	}

	if err := c.validateAuth(); err != nil {
		return err
	}
	if err := c.validateFetch(); err != nil {
		return err
	}

	if err := c.validateACME(); err != nil {
		return err
	}
	if err := c.validateUpdateCheck(); err != nil {
		return err
	}
	if err := c.validateLimits(); err != nil {
		return err
	}

	if c.SMTP.Limits.GroupFanoutPerHour < 0 {
		return fmt.Errorf("smtp.limits.group_fanout_per_hour: must not be negative, got %d (0 disables the limit)", c.SMTP.Limits.GroupFanoutPerHour)
	}

	if c.Storage.MinFreeMB < 0 || c.Storage.MinFreeMB > maxMinFreeMB {
		return fmt.Errorf("storage.min_free_mb: must be between 0 and %d, got %d", maxMinFreeMB, c.Storage.MinFreeMB)
	}

	if c.Storage.MinFreeInodes < 0 || int64(c.Storage.MinFreeInodes) > maxMinFreeInodes {
		return fmt.Errorf("storage.min_free_inodes: must be between 0 and %d, got %d", int64(maxMinFreeInodes), c.Storage.MinFreeInodes)
	}

	if c.Storage.MaxOpenUserDBs < 1 || c.Storage.MaxOpenUserDBs > maxOpenUserDBsLimit {
		return fmt.Errorf("storage.max_open_user_dbs: must be between 1 and %d, got %d", maxOpenUserDBsLimit, c.Storage.MaxOpenUserDBs)
	}

	if c.Storage.MaxOpenSearchIndexes < 1 || c.Storage.MaxOpenSearchIndexes > maxOpenSearchIndexesLimit {
		return fmt.Errorf("storage.max_open_search_indexes: must be between 1 and %d, got %d", maxOpenSearchIndexesLimit, c.Storage.MaxOpenSearchIndexes)
	}

	if c.Server.Role == "agent" {
		if len(c.Server.Agents) == 0 {
			return fmt.Errorf("server.agents: role \"agent\" requires a non-empty agents list")
		}
		for _, name := range c.Server.Agents {
			if !validAgentNames[name] {
				return fmt.Errorf("server.agents: unknown agent type %q (valid: %s)",
					name, strings.Join(ValidAgentNames(), ", "))
			}
		}
		if !validAgentServerName(c.Server.Name) {
			return fmt.Errorf("server.name: must be 1 to %d characters of letters, digits, '.', '_' or '-' when role is \"agent\" (it names the agent when it registers)", maxAgentServerNameLen)
		}
		if c.AgentServer == nil || c.AgentServer.ServerAddress == "" {
			return fmt.Errorf("agent_server.address: required when role is \"agent\"")
		}
		for _, k := range []struct{ key, val string }{
			{"agent_server.tls.cert_file", c.AgentServer.TLS.CertFile},
			{"agent_server.tls.key_file", c.AgentServer.TLS.KeyFile},
			{"agent_server.tls.ca_file", c.AgentServer.TLS.CAFile},
		} {
			if k.val == "" {
				return fmt.Errorf("%s: required when role is \"agent\" (agent gRPC uses mutual TLS)", k.key)
			}
		}
	}

	if err := c.validateAgentRegistration(); err != nil {
		return err
	}

	if err := c.validateLDAPDirectory(); err != nil {
		return err
	}

	// Multi-node cluster transport gate. A server that joins peers carries the
	// replicated mail store over the raft and gossip transports; the security
	// review (docs/security-review-2026-07-06.md H3/H4/M8) deferred the
	// transport-hardening fixes because they are unreachable on a single node.
	// This gate makes that deferral safe: refuse to form a multi-node cluster
	// unless gossip is encrypted and raft has an mTLS trust anchor, so the
	// plaintext/insecure paths can never go live by accident. Single-node
	// servers (no join peers, as in the shipped prod config) are unaffected.
	if c.Server.Role == "server" && len(c.Cluster.Join) > 0 {
		var missing []string
		if strings.TrimSpace(c.Cluster.Gossip.EncryptionKey) == "" {
			missing = append(missing, "cluster.gossip.encryption_key")
		}
		if c.Cluster.TLS.CertFile == "" || c.Cluster.TLS.KeyFile == "" || c.Cluster.TLS.CAFile == "" {
			missing = append(missing, "cluster.tls.{cert_file,key_file,ca_file}")
		}
		if len(missing) > 0 {
			return fmt.Errorf("cluster: joining peers requires transport security before a multi-node cluster can form; set %s (see docs/multi-node-cluster-checklist.md)", strings.Join(missing, " and "))
		}
		// Peers are handed the advertised address; a loopback one can never be
		// reached from another node, and raft/gossip bind to it exclusively.
		adv := c.Server.AdvertiseAddr
		if adv == "" {
			adv = c.Server.BindAddr
		}
		if IsLoopbackHost(adv) {
			return fmt.Errorf("cluster: cluster.join is set but raft/gossip advertise the loopback address %q; set server.advertise_addr to this node's routable IP", adv)
		}
	}

	// Reject a cluster bind address that could never work before anything
	// listens. For the server role a bare wildcard server.bind_addr with no
	// advertise_addr and no cluster.bind_addr fails here, as NewRaftNode and
	// NewGossipNode would at startup. Dev maps the wildcard to loopback.
	if c.Server.Role == "server" || c.Server.Role == "dev" {
		if _, err := c.ClusterBindHost(); err != nil {
			return err
		}
	}

	if err := c.validateListenerPorts(); err != nil {
		return err
	}

	if err := c.Cluster.Raft.Validate(); err != nil {
		return err
	}

	if _, err := c.SMTP.ParseTrustedNetworks(); err != nil {
		return err
	}

	if c.SMTP.SRSMaxAgeDays < 0 || c.SMTP.SRSMaxAgeDays > 365 {
		return fmt.Errorf("smtp.srs_max_age_days: %d is out of range (valid: 1-365; 0 means the default, 21)", c.SMTP.SRSMaxAgeDays)
	}
	if err := c.SMTP.GreylistSettings().validate(); err != nil {
		return err
	}
	if err := validatePostmasterAccount(c.SMTP.PostmasterAccount); err != nil {
		return err
	}
	if c.SMTP.SRSBouncesPerAddressPerHour < 0 {
		return fmt.Errorf("smtp.srs_bounces_per_address_per_hour: %d must not be negative (0 disables)", c.SMTP.SRSBouncesPerAddressPerHour)
	}
	if c.SMTP.SRSBouncesPerHour < 0 {
		return fmt.Errorf("smtp.srs_bounces_per_hour: %d must not be negative (0 disables)", c.SMTP.SRSBouncesPerHour)
	}

	proxies, err := c.Server.ParseTrustedProxies()
	if err != nil {
		return err
	}
	if proxies.Empty() {
		for _, l := range []struct {
			key string
			on  bool
		}{
			{"smtp.proxy_protocol", c.SMTP.ProxyProtocol},
			{"imap.proxy_protocol", c.IMAP.ProxyProtocol},
			{"pop3.proxy_protocol", c.POP3.ProxyProtocol},
		} {
			if l.on {
				return fmt.Errorf("%s: requires server.trusted_proxies to list the proxy's address; without it every client would appear to connect from the proxy (set it to the proxy's IP or network)", l.key)
			}
		}
	}

	if err := c.Antispam.Rspamd.validate(); err != nil {
		return err
	}

	if !clamAVKnownFailurePolicies[c.Antivirus.ClamAV.OnFailure] {
		return fmt.Errorf("antivirus.clamav.on_failure: unknown value %q (valid: quarantine, accept)", c.Antivirus.ClamAV.OnFailure)
	}

	if v := c.Pipeline.ErrorRetention; v != "" {
		if _, err := parseRetention(v); err != nil {
			return fmt.Errorf("pipeline.error_retention: invalid value %q (use whole days like \"30d\" or a duration like \"720h\", must be positive): %w", v, err)
		}
	}

	if v := c.Pipeline.MessageTimeout; v != "" {
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			return fmt.Errorf("pipeline.message_timeout: invalid value %q (use a positive duration like \"2m\")", v)
		}
	}

	if err := c.Pipeline.Validate(); err != nil {
		return err
	}

	if v := c.Pipeline.QuarantineRetention; v != "" {
		if _, err := parseRetention(v); err != nil {
			return fmt.Errorf("pipeline.quarantine_retention: invalid value %q (use whole days like \"30d\" or a duration like \"720h\", must be positive): %w", v, err)
		}
	}

	if q := c.Queue; q != nil {
		for _, k := range []struct{ key, v string }{
			{"queue.max_lifetime", q.MaxLifetime},
			{"queue.max_retry_interval", q.MaxRetryInterval},
			{"queue.delay_warning_after", q.DelayWarningAfter},
		} {
			if k.v == "" {
				continue
			}
			if _, err := parseRetention(k.v); err != nil {
				return fmt.Errorf("%s: invalid value %q (use whole days like \"5d\" or a duration like \"1h\", must be positive): %w", k.key, k.v, err)
			}
		}
		// A delay report is sent on a failed attempt after delay_warning_after
		// and before the message expires, so a value at or above the lifetime
		// could never send one. Refuse it rather than accept a dead setting.
		if q.DelayWarningAfter != "" && q.QueueDelayWarningAfter() >= q.QueueMaxLifetime() {
			return fmt.Errorf("queue.delay_warning_after: %q is not before queue.max_lifetime (%s), so no delay report could ever be sent", q.DelayWarningAfter, q.QueueMaxLifetime())
		}
		// Zero is "unset" (default 5): a queue block replaces the defaults.
		if q.Concurrency < 0 || q.Concurrency > maxQueueConcurrency {
			return fmt.Errorf("queue.concurrency: invalid value %d (use 1 to %d, or omit for the default of %d)", q.Concurrency, maxQueueConcurrency, defaultQueueConcurrency)
		}
	}

	if _, err := c.Storage.Pebble.CacheBytes(); err != nil {
		return fmt.Errorf("storage.pebble.cache_size: invalid value %q (use a positive size like \"256MB\" or \"1GB\"): %w", c.Storage.Pebble.CacheSize, err)
	}

	return nil
}

// knownStageNames is the set of valid inbound pipeline stage names.
var knownStageNames = map[string]bool{
	"antispam":  true,
	"antivirus": true,
	"rules":     true,

	// attachment_policy enforces the per-domain attachment policy. It takes no
	// backend.
	"attachment_policy": true,
}

// knownBackends is the set of valid backend identifiers for pipeline stages.
var knownBackends = map[string]bool{
	"builtin":      true,
	"rspamd":       true,
	"spamassassin": true,
	"clamav":       true,
}

// PipelineConfig controls the inbound mail processing pipeline.
type PipelineConfig struct {
	// Workers is how many inbound messages the pipeline processes at once.
	Workers int `hcl:"workers,optional" mapstructure:"workers"`
	// PollInterval is how often the pipeline polls the spool for new messages, as
	// a Go duration.
	PollInterval string `hcl:"poll_interval,optional" mapstructure:"poll_interval"`
	// ErrorRetention is how long a message that failed the pipeline stays in the
	// error spool: whole days ("30d") or a Go duration. Must be positive. Empty
	// means 30d.
	ErrorRetention string `hcl:"error_retention,optional" mapstructure:"error_retention"`
	// QuarantineRetention is how long quarantined mail is kept: whole days ("30d")
	// or a Go duration. Must be positive. Empty means 30d.
	QuarantineRetention string `hcl:"quarantine_retention,optional" mapstructure:"quarantine_retention"`
	// MessageTimeout bounds the processing of one message, as a positive Go
	// duration. Empty means 2m.
	MessageTimeout string `hcl:"message_timeout,optional" mapstructure:"message_timeout"`
	// MaxIncoming is how many accepted messages may wait for local delivery
	// before SMTP answers MAIL with 451 4.3.2 until the backlog falls. Zero
	// means no limit.
	MaxIncoming int `hcl:"max_incoming,optional" mapstructure:"max_incoming"`
	// ForwardMaxPerHour caps messages forwarded off-server per user per hour;
	// ForwardVerifyMaxPerHour caps forward-verification mails per user per
	// hour. Zero disables the limit. Both limits are hourly only (there is no
	// daily cap) and are counted in memory on each node: a restart resets them
	// and, with several nodes, each node enforces its own budget, so the
	// effective cluster-wide ceiling is the limit multiplied by the number of
	// nodes that process mail. There is deliberately no cluster-wide counter.
	ForwardMaxPerHour int `hcl:"forward_max_per_hour,optional" mapstructure:"forward_max_per_hour"`
	// ForwardVerifyMaxPerHour caps forward-verification mails per user per hour. 0
	// disables the limit.
	ForwardVerifyMaxPerHour int           `hcl:"forward_verify_max_per_hour,optional" mapstructure:"forward_verify_max_per_hour"`
	Stages                  []StageConfig `hcl:"stage,block" mapstructure:"stage"`
	// Retry bounds the retry of temporary stage failures (pipeline_retry.go).
	// Optional; every key defaults. An older binary stops at startup on an
	// unknown "retry" block inside pipeline: upgrade every node before setting it.
	Retry *PipelineRetryConfig `hcl:"retry,block" mapstructure:"retry"`
}

// QueueConfig controls the outbound-delivery queue worker.
type QueueConfig struct {
	// PollInterval is how often the outbound queue worker looks for messages due
	// for delivery, as a Go duration.
	PollInterval string `hcl:"poll_interval,optional" mapstructure:"poll_interval"`
	// BounceCopyPostmaster delivers a headers-only copy of each generated
	// bounce to postmaster@ the sender's hosted domain, else to
	// smtp.postmaster_account. Default false.
	BounceCopyPostmaster bool `hcl:"bounce_copy_postmaster,optional" mapstructure:"bounce_copy_postmaster"`
	// MaxLifetime is how long a message may stay queued, measured from its
	// created_at, before it is bounced. Whole days ("5d") or any Go duration.
	// Empty means 5d.
	MaxLifetime string `hcl:"max_lifetime,optional" mapstructure:"max_lifetime"`
	// MaxRetryInterval caps the doubling retry delay. Empty means 1h.
	MaxRetryInterval string `hcl:"max_retry_interval,optional" mapstructure:"max_retry_interval"`
	// DelayWarningAfter is how long a message may stay queued, from created_at,
	// before a recipient that asked for NOTIFY=DELAY gets one delay report.
	// Whole days or any Go duration. Empty means 4h. It must be shorter than
	// MaxLifetime.
	DelayWarningAfter string `hcl:"delay_warning_after,optional" mapstructure:"delay_warning_after"`
	// Concurrency is the number of simultaneous outbound deliveries, 1 to 64.
	// Zero means unset (5): a queue block replaces the defaults wholesale.
	Concurrency int `hcl:"concurrency,optional" mapstructure:"concurrency"`
}

const (
	defaultQueueMaxLifetime      = 5 * 24 * time.Hour
	defaultQueueMaxRetryInterval = time.Hour
	defaultQueueDelayWarning     = 4 * time.Hour
	defaultQueueConcurrency      = 5
	maxQueueConcurrency          = 64
)

// QueueMaxLifetime returns the maximum time a message stays queued. Nil-safe;
// returns 5d when unset or unparseable.
func (c *QueueConfig) QueueMaxLifetime() time.Duration {
	if c == nil || c.MaxLifetime == "" {
		return defaultQueueMaxLifetime
	}
	d, err := parseRetention(c.MaxLifetime)
	if err != nil {
		return defaultQueueMaxLifetime
	}
	return d
}

// QueueMaxRetryInterval returns the retry delay cap. Nil-safe; returns 1h when
// unset or unparseable.
func (c *QueueConfig) QueueMaxRetryInterval() time.Duration {
	if c == nil || c.MaxRetryInterval == "" {
		return defaultQueueMaxRetryInterval
	}
	d, err := parseRetention(c.MaxRetryInterval)
	if err != nil {
		return defaultQueueMaxRetryInterval
	}
	return d
}

// DelayWarningUnreachable reports whether no delay report can ever be sent
// because a message is bounced before it is due. Validate refuses this when
// delay_warning_after is set explicitly; with the 4h default and a short
// max_lifetime it is accepted, and the agent warns at startup instead.
func (c *QueueConfig) DelayWarningUnreachable() bool {
	return c.QueueDelayWarningAfter() >= c.QueueMaxLifetime()
}

// QueueDelayWarningAfter returns the age at which a delay report is due.
// Nil-safe; returns 4h when unset or unparseable.
func (c *QueueConfig) QueueDelayWarningAfter() time.Duration {
	if c == nil || c.DelayWarningAfter == "" {
		return defaultQueueDelayWarning
	}
	d, err := parseRetention(c.DelayWarningAfter)
	if err != nil {
		return defaultQueueDelayWarning
	}
	return d
}

// QueueConcurrency returns the outbound delivery concurrency. Nil-safe;
// returns 5 when unset or outside 1 to 64.
func (c *QueueConfig) QueueConcurrency() int {
	if c == nil || c.Concurrency < 1 || c.Concurrency > maxQueueConcurrency {
		return defaultQueueConcurrency
	}
	return c.Concurrency
}

// BounceCopyToPostmaster reports whether bounces are copied to the postmaster.
// Nil-safe: the queue block is optional.
func (c *QueueConfig) BounceCopyToPostmaster() bool {
	return c != nil && c.BounceCopyPostmaster
}

// QueuePollInterval parses PollInterval into a time.Duration. Returns 5s if the
// block is absent (nil receiver) or the value is empty or unparseable.
func (c *QueueConfig) QueuePollInterval() time.Duration {
	if c == nil || c.PollInterval == "" {
		return 5 * time.Second
	}
	d, err := time.ParseDuration(c.PollInterval)
	if err != nil {
		return 5 * time.Second
	}
	return d
}

// StageConfig defines a single processing stage in the inbound pipeline.
// In HCL: stage "antispam" { enabled = true; backend = "builtin" }
type StageConfig struct {
	// Name is the stage, the label of the stage block: antispam, antivirus,
	// attachment_policy or rules. The list replaces the default stages wholesale.
	Name string `hcl:"name,label" mapstructure:"name"`
	// Enabled runs the stage.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Backend names the engine for the antispam stage (builtin, rspamd or
	// spamassassin) or the antivirus stage (clamav). The other stages take none.
	Backend string `hcl:"backend,optional" mapstructure:"backend"`
}

// PipelinePollInterval parses PollInterval string into a time.Duration.
// Returns 1s if the value is empty or unparseable.
func (c *PipelineConfig) PipelinePollInterval() time.Duration {
	if c.PollInterval == "" {
		return time.Second
	}
	d, err := time.ParseDuration(c.PollInterval)
	if err != nil {
		return time.Second
	}
	return d
}

// defaultQuarantineRetention is used when pipeline.quarantine_retention is unset.
const defaultQuarantineRetention = 30 * 24 * time.Hour

// parseRetention parses a retention period: whole days with a "d" suffix
// ("30d") or any time.ParseDuration string ("720h"). The result is always
// positive. Errors do not name the config key; the caller adds it.
func parseRetention(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil {
			return 0, fmt.Errorf("invalid day count %q", days)
		}
		if n <= 0 {
			return 0, fmt.Errorf("must be positive")
		}
		if int64(n) > math.MaxInt64/int64(24*time.Hour) {
			return 0, fmt.Errorf("too large")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("must be positive")
	}
	return d, nil
}

// QuarantineRetentionDuration returns how long quarantined mail is kept.
// Empty, unparseable or non-positive values fall back to 30 days; Validate
// rejects bad values at startup.
func (c *PipelineConfig) QuarantineRetentionDuration() time.Duration {
	if c.QuarantineRetention == "" {
		return defaultQuarantineRetention
	}
	d, err := parseRetention(c.QuarantineRetention)
	if err != nil {
		return defaultQuarantineRetention
	}
	return d
}

// defaultErrorRetention is used when pipeline.error_retention is unset.
const defaultErrorRetention = 30 * 24 * time.Hour

// ErrorRetentionDuration returns how long failed envelopes are kept in the
// spool error/ directory. Empty, unparseable or non-positive values fall back
// to 30 days; Validate rejects bad values at startup.
func (c *PipelineConfig) ErrorRetentionDuration() time.Duration {
	if c.ErrorRetention == "" {
		return defaultErrorRetention
	}
	d, err := parseRetention(c.ErrorRetention)
	if err != nil {
		return defaultErrorRetention
	}
	return d
}

// defaultMessageTimeout is used when pipeline.message_timeout is unset. It is
// generous because clamd and rspamd scans of large attachments are slow; a
// message that exceeds it is moved to the spool error/ directory, not delivered.
const defaultMessageTimeout = 2 * time.Minute

// MessageTimeoutDuration returns the per-message processing budget. Empty,
// unparseable or non-positive values fall back to 2 minutes; Validate rejects
// bad values at startup.
func (c *PipelineConfig) MessageTimeoutDuration() time.Duration {
	if c.MessageTimeout == "" {
		return defaultMessageTimeout
	}
	d, err := time.ParseDuration(c.MessageTimeout)
	if err != nil || d <= 0 {
		return defaultMessageTimeout
	}
	return d
}

// Validate checks PipelineConfig for invalid values.
func (c *PipelineConfig) Validate() error {
	if c.Workers < 1 {
		return fmt.Errorf("pipeline.workers: must be >= 1, got %d", c.Workers)
	}
	if c.MaxIncoming < 0 {
		return fmt.Errorf("pipeline.max_incoming: must be >= 0, got %d", c.MaxIncoming)
	}
	if err := c.Retry.validate(); err != nil {
		return err
	}
	for _, stage := range c.Stages {
		if !knownStageNames[stage.Name] {
			return fmt.Errorf("pipeline.stage %q: unknown stage (valid: antispam, antivirus, attachment_policy, rules)", stage.Name)
		}
		if stage.Name == "attachment_policy" && stage.Backend != "" {
			return fmt.Errorf("pipeline.stage %q.backend: this stage takes no backend, got %q", stage.Name, stage.Backend)
		}
		if stage.Backend != "" && !knownBackends[stage.Backend] {
			return fmt.Errorf("pipeline.stage %q.backend: unknown backend %q (valid: builtin, rspamd, spamassassin, clamav)", stage.Name, stage.Backend)
		}
	}
	return nil
}

// defaultPipelineStages returns the standard ordered stage list.
func defaultPipelineStages() []StageConfig {
	return []StageConfig{
		{Name: "antispam", Enabled: true, Backend: "builtin"},
		{Name: "antivirus", Enabled: false, Backend: ""},
		// Harmless with no policy: a domain without one is not filtered.
		// Antivirus runs first so a virus verdict wins; rules run after, so a
		// quarantine here returns before any rule side effect.
		{Name: "attachment_policy", Enabled: true, Backend: ""},
		{Name: "rules", Enabled: true, Backend: ""},
	}
}

type TelemetryConfig struct {
	Prometheus PrometheusConfig `hcl:"prometheus,block" mapstructure:"prometheus"`
	Log        LogConfig        `hcl:"log,block" mapstructure:"log"`

	// Pprof serves the Go pprof handlers (heap, goroutine, CPU profile and
	// the other runtime profiles) on the loopback control listener
	// (server.control_addr) only, never on the web port. Off by default.
	// Profiling changes timing, so published load-test runs have it off. A CPU
	// profile must be shorter than the control server's 60s WriteTimeout
	// (pprof answers 400 for seconds >= WriteTimeout). Restart required.
	Pprof bool `hcl:"pprof,optional" mapstructure:"pprof"`
}

type PrometheusConfig struct {
	// Enabled is meant to serve Prometheus metrics. Nothing reads it today.
	Enabled bool `hcl:"enabled,optional" mapstructure:"enabled"`
	// Port is meant to be the metrics port. Nothing reads it today.
	Port int `hcl:"port,optional" mapstructure:"port"`
}

type LogConfig struct {
	// Level is the log level: debug, info, warn or error. Reloads without a
	// restart.
	Level string `hcl:"level,optional" mapstructure:"level"`
	// Format is the log format, "json" or "text".
	Format string `hcl:"format,optional" mapstructure:"format"`
	// Components sets a level per component, overriding Level for messages
	// from that component (see LogComponents). Hot on reload. A component
	// can be quieter than Level but never quieter than "error".
	Components map[string]string `hcl:"components,optional" mapstructure:"components"`
	// File, when set, writes logs to this path in addition to stdout. Useful
	// for shipping logs off a server for later analysis.
	File string `hcl:"file,optional" mapstructure:"file"`
	// Rotation settings for File (ignored when File is empty). The file is
	// rotated in place, so external log shippers can keep tailing it.
	MaxSizeMB  int  `hcl:"max_size_mb,optional" mapstructure:"max_size_mb"`   // rotate once the file reaches this size
	MaxBackups int  `hcl:"max_backups,optional" mapstructure:"max_backups"`   // number of rotated files to retain
	MaxAgeDays int  `hcl:"max_age_days,optional" mapstructure:"max_age_days"` // delete rotated files older than this
	Compress   bool `hcl:"compress,optional" mapstructure:"compress"`         // gzip rotated files
}

// Log-file rotation defaults, used when the corresponding config value is unset.
const (
	defaultLogMaxSizeMB  = 50
	defaultLogMaxBackups = 5
	defaultLogMaxAgeDays = 30
)

// LogMaxSizeMB returns the configured rotation size or the default.
func (c LogConfig) LogMaxSizeMB() int {
	if c.MaxSizeMB > 0 {
		return c.MaxSizeMB
	}
	return defaultLogMaxSizeMB
}

// LogMaxBackups returns the configured backup count or the default.
func (c LogConfig) LogMaxBackups() int {
	if c.MaxBackups > 0 {
		return c.MaxBackups
	}
	return defaultLogMaxBackups
}

// LogMaxAgeDays returns the configured retention age or the default.
func (c LogConfig) LogMaxAgeDays() int {
	if c.MaxAgeDays > 0 {
		return c.MaxAgeDays
	}
	return defaultLogMaxAgeDays
}

// Defaults returns a Config with sensible defaults for dev mode.
func Defaults() *Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "bongo-01"
	}

	return &Config{
		Server: ServerConfig{
			Role:        "dev",
			Name:        hostname,
			Datacenter:  "dc1",
			BindAddr:    "0.0.0.0",
			ControlAddr: "127.0.0.1:8081",
			UpdateCheck: true,
		},
		Cluster: ClusterConfig{
			PeerPort: 8302,
			Raft: RaftConfig{
				DataDir:           "/var/lib/bongo/raft",
				Port:              8300,
				SnapshotThreshold: 8192,
				SnapshotInterval:  "120s",
			},
			Gossip: GossipConfig{
				Port: 8301,
			},
		},
		Storage: StorageConfig{
			DataDir: "/var/lib/bongo/data",
			Pebble: PebbleConfig{
				CacheSize: "256MB",
			},
			AttachmentDedupMinSize: "32KB",
			MinFreeMB:              1024,
			MinFreeInodes:          100000,
			MaxOpenUserDBs:         256,
			MaxOpenSearchIndexes:   128,
		},
		SMTP: SMTPConfig{
			Enabled:                     true,
			Port:                        25,
			SubmissionPort:              587,
			SubmissionsPort:             465,
			SRSMaxAgeDays:               21,
			SRSBouncesPerAddressPerHour: 5,
			SRSBouncesPerHour:           200,
			Limits: SMTPLimits{
				MaxMessageSize:            "25MB",
				MaxRecipients:             100,
				MaxConnections:            1024,
				FloodThreshold:            50,
				MessagesPerMinute:         60,
				MaxConnectionsPerIP:       50,
				OutboundMessagesPerMinute: 30,
				OutboundRecipientsPerHour: 500,
				GroupFanoutPerHour:        5000,
				SendAsVerifyMaxPerHour:    5,
			},
			DKIM: SMTPDKIMConfig{
				Selector: "mail",
			},
		},
		IMAP: IMAPConfig{
			Enabled: true,
			Port:    143,
			PortTLS: 993,

			MaxConnections:      1024,
			MaxConnectionsPerIP: 50,

			OtherUsersPrefix: DefaultIMAPOtherUsersPrefix,
			SharedPrefix:     DefaultIMAPSharedPrefix,
		},
		POP3: POP3Config{
			Enabled: true,
			Port:    110,
			PortTLS: 995,

			MaxConnections:      1024,
			MaxConnectionsPerIP: 50,
		},
		Web: WebConfig{
			Enabled:   true,
			Port:      443,
			SourceURL: DefaultSourceURL,
		},
		CalDAV: CalDAVConfig{
			Enabled: true,
		},
		Antispam: AntispamConfig{
			Builtin: AntispamBuiltin{
				Enabled:       true,
				Threshold:     0.5,
				HighThreshold: 0.9,
			},
			Rspamd: RspamdConfig{
				URL: "http://localhost:11333",
			},
		},
		Antivirus: AntivirusConfig{
			ClamAV: ClamAVConfig{
				Socket: "/var/run/clamav/clamd.ctl",
			},
		},
		Pipeline: PipelineConfig{
			Workers:                 5,
			MaxIncoming:             50000,
			PollInterval:            "1s",
			ErrorRetention:          "30d",
			QuarantineRetention:     "30d",
			MessageTimeout:          "2m",
			ForwardMaxPerHour:       100,
			ForwardVerifyMaxPerHour: 5,
			Stages:                  defaultPipelineStages(),
		},
		Queue: &QueueConfig{
			PollInterval: "5s",
		},
		Telemetry: TelemetryConfig{
			Prometheus: PrometheusConfig{
				Enabled: true,
				Port:    9090,
			},
			Log: LogConfig{
				Level:    "info",
				Format:   "json",
				Compress: true,
			},
		},
	}
}

// FileStamp identifies the config file content that was actually read.
type FileStamp struct {
	ModTime time.Time
	Size    int64
}

// LogAttrs returns slog attributes for the stamp: file_mtime (RFC 3339, UTC)
// and file_size in bytes.
func (s FileStamp) LogAttrs() []any {
	return []any{"file_mtime", s.ModTime.UTC().Format(time.RFC3339), "file_size", s.Size}
}

// LoadFromFile parses an HCL config file and merges it onto defaults.
func LoadFromFile(path string) (*Config, error) {
	cfg, _, err := LoadFile(path)
	return cfg, err
}

// LoadFile is LoadFromFile that also returns the mtime and size of the file
// as read. The stamp comes from the open handle, so it describes the bytes
// parsed even if the path is replaced a moment later.
func LoadFile(path string) (*Config, FileStamp, error) {
	cfg, stamp, _, err := LoadFileWithKeys(path)
	return cfg, stamp, err
}

// MaxConfigFileBytes bounds the configuration file read. A real file is a few
// kilobytes; the bound keeps a wrong path (a device, a huge log) from being
// read into memory whole.
const MaxConfigFileBytes = 1 << 20

// LoadFileWithKeys is LoadFile that also returns the keys the file set
// explicitly (see FileKeys), taken from the same read as the config.
func LoadFileWithKeys(path string) (*Config, FileStamp, FileKeys, error) {
	cfg := Defaults()
	f, err := os.Open(path) // #nosec G304 -- operator-supplied config path
	if err != nil {
		return nil, FileStamp{}, nil, fmt.Errorf("parsing config file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, FileStamp{}, nil, fmt.Errorf("parsing config file: %w", err)
	}
	src, err := io.ReadAll(io.LimitReader(f, MaxConfigFileBytes+1))
	if err != nil {
		return nil, FileStamp{}, nil, fmt.Errorf("parsing config file: %w", err)
	}
	if len(src) > MaxConfigFileBytes {
		// The contents are never echoed: the file can hold secrets.
		return nil, FileStamp{}, nil, fmt.Errorf("parsing config file: %s is larger than %d bytes", path, MaxConfigFileBytes)
	}
	if err := hclsimple.Decode(path, src, nil, cfg); err != nil {
		return nil, FileStamp{}, nil, fmt.Errorf("parsing config file: %w", err)
	}
	keys, err := ParseFileKeys(path, src)
	if err != nil {
		return nil, FileStamp{}, nil, err
	}
	return cfg, FileStamp{ModTime: info.ModTime(), Size: info.Size()}, keys, nil
}

// Load returns a fully-merged config using the precedence: CLI flags > env vars > file > defaults.
// The viper instance should have CLI flags and file path already bound before calling this.
// Deprecated: prefer LoadWithDiscovery which also returns the resolved config file path.
func Load(v *viper.Viper) (*Config, error) {
	cfg, _, _, err := LoadWithDiscovery(v)
	return cfg, err
}

// ApplyOverrides applies the flag and environment overrides held by v onto
// cfg, in place: BONGO_* env vars bind through viper, then role, bind, join,
// log-level and web.session_secret replace the file values when set. Startup
// and the config reloader both call it so the precedence (CLI flags > env >
// file > defaults) cannot drift between them. v is not goroutine-safe.
func ApplyOverrides(v *viper.Viper, cfg *Config) {
	// Override from env vars (BONGO_SERVER_ROLE, etc.)
	v.SetEnvPrefix("BONGO")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	// Override specific fields from viper (CLI flags and env vars)
	if v.IsSet("role") {
		cfg.Server.Role = v.GetString("role")
	}
	if v.IsSet("bind") {
		cfg.Server.BindAddr = v.GetString("bind")
	}
	if v.IsSet("join") {
		cfg.Cluster.Join = strings.Split(v.GetString("join"), ",")
	}
	// bootstrap-expect is reserved for future multi-node bootstrap logic; no action needed here.
	if v.IsSet("log-level") {
		cfg.Telemetry.Log.Level = v.GetString("log-level")
	}
	// Allow the session secret to be injected via BONGO_WEB_SESSION_SECRET so it
	// can be kept out of the config file (e.g. Docker/12-factor deployments).
	if s := v.GetString("web.session_secret"); s != "" {
		cfg.Web.SessionSecret = s
	}
	// The remote-account credentials key is injected the same way, so it can
	// stay out of the config file. Setting it switches fetch on.
	if s := v.GetString("fetch.credentials_key"); s != "" {
		if cfg.Fetch == nil {
			cfg.Fetch = &FetchConfig{}
		}
		cfg.Fetch.CredentialsKey = s
	}
	// The directory bind password is injected the same way. It only has an
	// effect when the file has an auth { ldap { } } block.
	if s := v.GetString("auth.ldap.bind_password"); s != "" && cfg.LDAPEnabled() {
		cfg.Auth.LDAP.BindPassword = s
	}
}

// LoadWithDiscovery runs config file discovery, loads the file if found, applies viper overrides,
// and returns the config together with the resolved config file path (empty string means defaults only).
func LoadWithDiscovery(v *viper.Viper) (*Config, string, FileStamp, error) {
	cfg, file, stamp, _, err := LoadWithDiscoveryKeys(v)
	return cfg, file, stamp, err
}

// LoadWithDiscoveryKeys is LoadWithDiscovery that also returns the keys the
// config file set explicitly (empty when no file is in use).
func LoadWithDiscoveryKeys(v *viper.Viper) (*Config, string, FileStamp, FileKeys, error) {
	cfg := Defaults()

	// Run discovery: explicit flag > BONGO_CONFIG env > ./bongo.hcl > /etc/bongo/bongo.hcl
	// When skip-discovery is set (dev mode), only honour an explicit --config flag.
	var configFile string
	flagPath := v.GetString("config")
	if v.GetString("skip-discovery") == "" || flagPath != "" {
		var err error
		configFile, err = DiscoverConfigFile(flagPath)
		if err != nil {
			return nil, "", FileStamp{}, nil, fmt.Errorf("discovering config file: %w", err)
		}
	}

	var stamp FileStamp
	keys := FileKeys{}
	if configFile != "" {
		fileCfg, st, fk, err := LoadFileWithKeys(configFile)
		if err != nil {
			return nil, "", FileStamp{}, nil, err
		}
		cfg, stamp, keys = fileCfg, st, fk
	}

	ApplyOverrides(v, cfg)

	return cfg, configFile, stamp, keys, nil
}

// effectiveAdvertise returns the address raft and gossip tell peers to use:
// server.advertise_addr, else server.bind_addr.
func (c *Config) effectiveAdvertise() string {
	if c.Server.AdvertiseAddr != "" {
		return c.Server.AdvertiseAddr
	}
	return c.Server.BindAddr
}

// ClusterBindHost returns the IP literal the raft and gossip transports listen
// on, in this order:
//
//  1. cluster.bind_addr, which must be a specific IP literal.
//  2. In the dev role, a wildcard (or empty) bind_addr with no advertise
//     address and no cluster.join binds 127.0.0.1: a single ephemeral node has
//     no peers.
//  3. The effective advertise address (server.advertise_addr, else
//     server.bind_addr), with "localhost" mapped to 127.0.0.1.
//
// server.bind_addr is shared with every protocol listener and is normally
// 0.0.0.0, so it never widens the cluster transports. An unspecified or
// non-IP result is an error for the server role, because memberlist binds
// every interface when it cannot parse its bind address. The dev role keeps
// its historical wildcard result, since dev raft is in-memory.
func (c *Config) ClusterBindHost() (string, error) {
	if c.Cluster.BindAddr != "" {
		ip := net.ParseIP(c.Cluster.BindAddr)
		if ip == nil || ip.IsUnspecified() {
			return "", fmt.Errorf("cluster.bind_addr %q must be a specific IP address, not a hostname or wildcard", c.Cluster.BindAddr)
		}
		return c.Cluster.BindAddr, nil
	}
	if c.Server.Role == "dev" && c.Server.AdvertiseAddr == "" && len(c.Cluster.Join) == 0 && isUnspecifiedHost(c.Server.BindAddr) {
		return "127.0.0.1", nil
	}
	host := c.effectiveAdvertise()
	if strings.EqualFold(host, "localhost") {
		return "127.0.0.1", nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("cluster: cannot derive a raft/gossip bind address from %q (not an IP address); set cluster.bind_addr to this node's local interface IP or use an IP literal for server.advertise_addr", host)
	}
	if ip.IsUnspecified() && c.Server.Role != "dev" {
		return "", fmt.Errorf("cluster: server.bind_addr %q is a wildcard and neither server.advertise_addr nor cluster.bind_addr is set; raft/gossip would bind every interface. Set server.advertise_addr (127.0.0.1 for a single node) or cluster.bind_addr to this node's local interface IP", host)
	}
	return host, nil
}

// ClusterHasPeers reports whether this node is, or may become, part of a
// multi-node cluster: a server with a join list or a non-loopback advertise
// address, or one whose raft/gossip listeners are explicitly bound to a
// non-loopback interface (reachable by other hosts whatever it advertises).
// Such a node must run raft over mutually authenticated TLS.
func (c *Config) ClusterHasPeers() bool {
	if c.Server.Role != "server" {
		return false
	}
	if c.Cluster.BindAddr != "" && !IsLoopbackHost(c.Cluster.BindAddr) {
		return true
	}
	return len(c.Cluster.Join) > 0 || !IsLoopbackHost(c.effectiveAdvertise())
}

// ClusterPeerAddr returns the host:port other nodes use to reach this node's
// peer listener (blob sync and cluster join), built from the advertise address
// rather than the bind host so NAT setups work. It is empty when the node has
// no peers, because no peer listener runs then.
func (c *Config) ClusterPeerAddr() string {
	if !c.ClusterHasPeers() {
		return ""
	}
	return net.JoinHostPort(c.effectiveAdvertise(), strconv.Itoa(c.Cluster.PeerPort))
}

// isUnspecifiedHost reports whether addr is empty or a wildcard address.
func isUnspecifiedHost(addr string) bool {
	if addr == "" {
		return true
	}
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsUnspecified()
}

// IsLoopbackHost reports whether host is a loopback IP literal or "localhost".
// Other hostnames are not resolved and count as non-loopback.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validatePostmasterAccount accepts "" or a plain addr-spec: no display name,
// no control characters, exactly one "@" and a non-empty domain.
func validatePostmasterAccount(v string) error {
	if v == "" {
		return nil
	}
	bad := func(why string) error {
		return fmt.Errorf("smtp.postmaster_account: %q is not a valid address (%s)", v, why)
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return bad("control character")
		}
	}
	if v != strings.TrimSpace(v) {
		return bad("surrounding whitespace")
	}
	if strings.Count(v, "@") != 1 {
		return bad("needs exactly one @")
	}
	parsed, err := mail.ParseAddress(v)
	if err != nil {
		return bad(err.Error())
	}
	if parsed.Name != "" || parsed.Address != v {
		return bad("use the bare address")
	}
	if _, domain, _ := strings.Cut(v, "@"); domain == "" {
		return bad("empty domain")
	}
	return nil
}

// maxAgentServerNameLen keeps the agent ids built from server.name (the name,
// or the name plus "-" and the longest processor role) within the 128
// characters the registration service accepts.
const maxAgentServerNameLen = 128 - len("-antivirus")

// validAgentServerName reports whether name can be sent as an agent id.
func validAgentServerName(name string) bool {
	if name == "" || len(name) > maxAgentServerNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validateAgentRegistration checks agent_server.enabled and agent_server.port.
// The registration listener exists on the server role only and, like every
// agent gRPC listener, needs mutual TLS and a specific bind host.
func (c *Config) validateAgentRegistration() error {
	if c.AgentServer == nil {
		return nil
	}
	if c.AgentServer.Port < 0 || c.AgentServer.Port > 65535 {
		return fmt.Errorf("agent_server.port: must be between 1 and 65535, got %d", c.AgentServer.Port)
	}
	if !c.AgentServer.Enabled {
		return nil
	}
	if c.Server.Role != "server" {
		return fmt.Errorf("agent_server.enabled: only valid when role is \"server\" (role is %q)", c.Server.Role)
	}
	for _, k := range []struct{ key, val string }{
		{"agent_server.tls.cert_file", c.AgentServer.TLS.CertFile},
		{"agent_server.tls.key_file", c.AgentServer.TLS.KeyFile},
		{"agent_server.tls.ca_file", c.AgentServer.TLS.CAFile},
	} {
		if k.val == "" {
			return fmt.Errorf("%s: required when agent_server.enabled is set (agent gRPC uses mutual TLS)", k.key)
		}
	}
	if _, err := c.ClusterBindHost(); err != nil {
		return fmt.Errorf("agent_server.enabled: %w", err)
	}
	return nil
}
