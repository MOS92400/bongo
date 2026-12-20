package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/hashicorp/raft"

	"github.com/emersion/go-webdav/caldav"
	"github.com/emersion/go-webdav/carddav"

	"golang.org/x/net/publicsuffix"
	"google.golang.org/protobuf/proto"

	agentgrpc "github.com/bongo-project/bongo/internal/agent/grpc"
	"github.com/bongo-project/bongo/internal/antispam"
	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/authlimit"
	"github.com/bongo-project/bongo/internal/backup"
	bongocaldav "github.com/bongo-project/bongo/internal/caldav"
	bongocarddav "github.com/bongo-project/bongo/internal/carddav"
	"github.com/bongo-project/bongo/internal/cluster"
	"github.com/bongo-project/bongo/internal/config"
	"github.com/bongo-project/bongo/internal/diskspace"
	"github.com/bongo-project/bongo/internal/diskusage"
	"github.com/bongo-project/bongo/internal/export"
	"github.com/bongo-project/bongo/internal/fetch"
	"github.com/bongo-project/bongo/internal/fetch/credcrypt"
	"github.com/bongo-project/bongo/internal/greylist"
	"github.com/bongo-project/bongo/internal/i18n"
	bongoimap "github.com/bongo-project/bongo/internal/imap"
	"github.com/bongo-project/bongo/internal/journal"
	"github.com/bongo-project/bongo/internal/ldapauth"
	"github.com/bongo-project/bongo/internal/ldapd"
	"github.com/bongo-project/bongo/internal/logfilter"
	"github.com/bongo-project/bongo/internal/mail"
	"github.com/bongo-project/bongo/internal/netx"
	"github.com/bongo-project/bongo/internal/observability"
	"github.com/bongo-project/bongo/internal/pipeline"
	pipelineantispam "github.com/bongo-project/bongo/internal/pipeline/antispam"
	pipelineantivirus "github.com/bongo-project/bongo/internal/pipeline/antivirus"
	pipelinedeliver "github.com/bongo-project/bongo/internal/pipeline/deliver"
	pipelinerules "github.com/bongo-project/bongo/internal/pipeline/rules"
	bongopop3 "github.com/bongo-project/bongo/internal/pop3"
	"github.com/bongo-project/bongo/internal/queue"
	"github.com/bongo-project/bongo/internal/rules"
	"github.com/bongo-project/bongo/internal/security"
	"github.com/bongo-project/bongo/internal/settings"
	bongosmtp "github.com/bongo-project/bongo/internal/smtp"
	"github.com/bongo-project/bongo/internal/srs"
	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/unsubscribe"
	"github.com/bongo-project/bongo/internal/version"
	"github.com/bongo-project/bongo/internal/web/handlers"
	"github.com/bongo-project/bongo/internal/web/middleware"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// init registers the WebDAV / CalDAV / CardDAV HTTP methods with chi. Chi only
// routes the standard HTTP methods by default, so without this the DAV handlers
// (mounted with r.Handle) never see PROPFIND/REPORT/etc — the router returns 405
// before the request reaches them, breaking CalDAV/CardDAV for real clients
// (Thunderbird, Apple Mail, etc.). Must run before any route is registered; an
// init function guarantees that.
func init() {
	for _, m := range []string{
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE",
		"LOCK", "UNLOCK", "REPORT", "MKCALENDAR", "ACL",
	} {
		chi.RegisterMethod(m)
	}
}

// Agent manages the bongo server lifecycle.
type Agent struct {
	// unhookRaftIndexes detaches the commit lag gauge from this agent's Raft
	// node at shutdown. Nil when no Raft node was started.
	unhookRaftIndexes func()

	// blobSweepBeforeDelete, when set, runs between the sweep plan and the
	// delete. Tests use it to land a dedup write in that window; it is nil in
	// production.
	blobSweepBeforeDelete func()

	// blobGCWalkVisit, when set, is called for each blob the GC pass walks,
	// from inside the walk. Tests use it to check that the pass holds no more
	// hashes than the walk's own batches and the orphan candidates; it is nil
	// in production.
	blobGCWalkVisit func(store.BlobInfo)

	// certs reloads the file-backed listener certificates (see certreload.go).
	certs certReloader
	// mailCert is the one holder IMAP and POP3 share (cluster.tls files).
	mailCert *security.CertHolder

	// proxyTrust is the shared PROXY/X-Forwarded-* trust set (see installProxyTrust).
	proxyTrust *netx.TrustedProxies
	// tlsHandshakes caps concurrent implicit-TLS handshakes on the IMAP, POP3
	// and SMTP submissions listeners (limits.tls_handshake_concurrency).
	tlsHandshakes *netx.HandshakeGate

	Config *config.Config

	// spamThresholds is the one tag/quarantine holder shared by every antispam
	// stage and the deliver stage; see spamThresholdHolder.
	spamThresholds *pipeline.SpamThresholdHolder

	// reloadMu guards the consumer lists below. Run registers consumers on
	// its own goroutine while a reload may already be running, so both sides
	// take it.
	reloadMu     sync.Mutex
	smtpBackends []*bongosmtp.Backend
	clamavProcs  []*pipelineantivirus.ClamAVProcessor
	// reloader is set by EnableReload; nil means reload is not configured.
	reloader *Reloader

	// fileKeys are the keys the configuration file set explicitly (see
	// SetFileKeys); the web-editable settings never override them.
	fileKeys     config.FileKeys
	settingsOnce sync.Once
	settingsApp  *settingsApplier
	// SettingsStore holds the web-editable settings; nil on roles with no
	// local store. Settings is the read and save API the admin pages use.
	SettingsStore *store.SettingsStore
	Settings      *settings.Service

	Store    *store.PebbleStore
	Blobs    *store.BlobStore
	Metadata *store.MetadataManager
	Search   *store.SearchManager
	Auth     *auth.LocalAuth
	// ldapDir is the LDAP directory when auth.ldap is configured; nil
	// otherwise. Autocomplete and the CardDAV Directory book search it.
	ldapDir      *ldapauth.Directory
	AppPasswords *auth.AppPasswords
	DeviceLinks  *store.DeviceLinkStore // one-time links behind the Add a device QR code
	Raft         *cluster.RaftNode
	Gossip       *cluster.GossipNode
	// Greylist is the in-memory greylisting table; nil when
	// smtp.greylisting.enabled is false or the role takes no MX mail.
	Greylist      *greylist.Table
	SMTP          *bongosmtp.Server
	IMAP          *bongoimap.Server
	POP3          *bongopop3.Server
	LDAPDirectory *ldapd.Server
	Notifier      *bongoimap.Notifier
	Mailboxes     *store.MailboxStore
	Preferences   *store.PreferenceStore
	Threads       *store.ThreadStore
	Rules         *rules.RuleStore
	Contacts      *store.ContactStore
	AddressBooks  *store.AddressBookStore
	Events        *store.EventStore
	Tasks         *store.TaskStore
	// ScheduleInbox holds the iTIP messages CalDAV clients find in their
	// scheduling inbox (RFC 6638).
	ScheduleInbox *store.ScheduleInboxStore
	Calendars     *store.CalendarStore
	ACL           *store.ACLStore
	BlobSync      *cluster.BlobSyncer
	AddressStore  *store.AddressStore
	DomainQuota   *store.DomainQuotaStore
	// AttachmentPolicy holds the per-domain attachment policies.
	AttachmentPolicy *store.AttachmentPolicyStore
	// JournalStore holds the per-domain journal settings; Journaler writes the
	// reports. Journaler is nil on nodes that accept no mail.
	JournalStore *store.JournalStore
	Journaler    *journal.Journaler
	// Disclaimers holds the per-domain outbound disclaimers.
	Disclaimers *store.DisclaimerStore
	// Storage samples free disk space on the data directory. Nil when
	// storage.min_free_mb is 0 or the role has no local storage.
	Storage *diskspace.Monitor
	logger  *slog.Logger

	// Inbound pipeline subsystem.
	Spool          *pipeline.SpoolStore
	PipelineRunner *pipeline.Runner

	// Queue subsystem.
	QueueStore   *queue.QueueStore
	QueueWorker  *queue.Worker
	DKIMSigner   *mail.DKIMSigner   // primary domain signer (seeded from config)
	DKIMRegistry *mail.DKIMRegistry // per-domain signer registry passed to the worker
	Relay        *bongosmtp.Relay
	RateLimiter  *mail.RateLimiter
	// RecipientLimiter is the per-user external-recipient budget shared by
	// SMTP submission and web compose. Use recipientLimiter() to obtain it.
	RecipientLimiter *mail.RateLimiter
	// MessageLimiter is the per-user messages-per-minute limiter shared by
	// SMTP submission and web compose.
	MessageLimiter *mail.RateLimiter

	// Groups reads distribution groups and expands them for SMTP RCPT and web
	// compose. GroupFanoutLimiter is the per-sender cap on the member copies
	// that causes, shared by SMTP and compose; use groupFanoutLimiter().
	Groups             *store.GroupStore
	GroupFanoutLimiter *mail.FanoutLimiter

	// composeHandler and addrVerifyHandler are the handlers Run mounted, kept
	// so tests can confirm the limiters were wired in the real startup path.
	composeHandler    *handlers.ComposeHandler
	mailHandler       *handlers.MailHandler
	addrVerifyHandler *handlers.AddressVerifyHandler
	// shareInviter sends calendar share invitation emails; Run starts its worker.
	shareInviter *handlers.ShareInviter
	// reminderMailer delivers email reminders; Run starts its leader-only worker.
	reminderMailer  reminderSender
	calendarHandler *handlers.CalendarHandler
	// caldavBackend is the CalDAV backend Run built, kept for wiring tests.
	caldavBackend *bongocaldav.Backend
	// deliverProc is the delivery stage Run built, kept for wiring tests.
	deliverProc *pipelinedeliver.DeliverProcessor
	// ForwardTargets holds verified external forwarding targets per user; the
	// deliver stage forwards only to targets recorded here (or hosted ones).
	ForwardTargets *store.ForwardTargetStore
	SPFChecker     *mail.SPFChecker
	// SRS rewrites forward senders and reverses their bounces. It is keyed from
	// the effective session secret (the generated one in dev mode, never the
	// possibly empty configured value), so it is nil until Run has resolved it.
	SRS       *srs.Codec
	BounceGen *mail.BounceGenerator

	// internalSecret is the effective session secret chosen at startup (the
	// generated one in dev mode when web.session_secret is empty). Everything
	// that signs or verifies an internal request uses it; nothing reads
	// Config.Web.SessionSecret for that, which is empty in dev.
	internalSecret []byte

	// peerTLS and peerClient are set only when the node has peers: the strict
	// cluster mTLS config and an HTTP client built on it, used for cluster
	// join and shared with blob sync. peerServer is the listener that serves
	// those routes to peers. All three are nil for a single node and dev.
	peerTLS    *tls.Config
	peerClient *http.Client
	peerServer *http.Server

	// controlServer serves the /internal control-plane routes on
	// server.control_addr. controlAddr is the address it actually bound.
	controlServer *http.Server
	controlAddr   string

	// redirectServer serves the plain-HTTP to HTTPS redirect when
	// https_redirect is set. It is bound before ready and drained by Shutdown.
	redirectServer *http.Server

	// webListenHook, when set by a test, receives the bound web listener
	// before Serve starts so the test can close it under the server. Nil in
	// production.
	webListenHook func(net.Listener)

	// indexesCompleteHook, when set by a test, replaces the FSM's answer to
	// whether the derived indexes are complete at shutdown. Nil in production.
	indexesCompleteHook func() bool

	// dmarcEvaluator overrides the DMARC evaluator of the agent antispam
	// processor. Nil in production (a live-DNS evaluator is built); tests set
	// it to stay offline.
	dmarcEvaluator *mail.DMARCEvaluator

	// spfChecker overrides the inbound SPF checker of the SMTP backend. Nil in
	// production (a live-DNS checker is built); tests set it before Run to
	// stay offline.
	spfChecker *mail.SPFChecker

	// Log streaming for admin UI.
	LogSink *handlers.LogSink

	// LogLevel is the live process log level. Set changes it for the logger,
	// the admin log sink and all With children. It is assigned before Run, so
	// it is read without a lock; a reloader must call Set on this LevelVar and
	// never replace the pointer.
	LogLevel *slog.LevelVar

	// LogComponents holds the per-component log levels. Like LogLevel it is
	// assigned before Run; a reloader calls SetComponents on it.
	LogComponents *logfilter.Filter

	// AgentGRPC is the gRPC client used to register with and heartbeat the server.
	// In agent mode this is the primary registration client. For processor roles
	// (antispam, antivirus) each role gets its own client; AgentGRPC holds the
	// first one (or the only non-processor client).
	AgentGRPC *agentgrpc.AgentClient

	// agentClients holds all gRPC clients for this agent node (one per role that
	// requires a separate registration, e.g. antispam and antivirus each get their
	// own client so they can advertise distinct listen addresses to the server).
	agentClients []*agentgrpc.AgentClient

	// agentProcessors holds the local gRPC processor servers started for antispam
	// and antivirus agent roles. Each server receives ProcessMessage RPCs from the
	// bongo server and delegates to a pipeline.Processor.
	agentProcessors []*agentgrpc.AgentProcessorServer

	// agentRegistration is the registration-only listener of a server-role
	// node with agent_server.enabled. Read through RegisteredAgents at request
	// time, never captured at router build.
	agentRegistration atomic.Pointer[agentgrpc.AgentServer]

	httpServer            *http.Server
	ready                 atomic.Bool
	blobSyncCancel        context.CancelFunc
	fsmIndexerCancel      context.CancelFunc
	queueWorkerCancel     context.CancelFunc
	reminderCancel        context.CancelFunc
	pipelineCancel        context.CancelFunc
	quarantinePurgeCancel context.CancelFunc
	orphanGCCancel        context.CancelFunc
	storageLayoutCancel   context.CancelFunc
	diskUsageCancel       context.CancelFunc
	diskUsage             *diskusage.Sampler
	usageCancel           context.CancelFunc
	certsCancel           context.CancelFunc
	// acme state: see acme.go. acmeTest is nil outside tests.
	acmeCancel          context.CancelFunc
	acmeOnce            sync.Once
	acmeSt              *acmeState
	acmeErr             error
	acmeTest            *acmeTestHooks
	subscriptionsCancel context.CancelFunc
	updateCheckCancel   context.CancelFunc
	// subscriptionClient is the SSRF-safe feed fetcher; tests read its options.
	subscriptionClient *netx.Client
	// oneClickClient is the one-click unsubscribe poster; tests read its options.
	oneClickClient *netx.Client

	// spamRep is the one reporter behind web and IMAP spam reports, built on
	// first use by spamReporter. spamLearner is its optional rspamd learner.
	spamRep     *antispam.Reporter
	spamLearner *antispam.Learner
	// fetchCancel stops the remote-account fetch worker; fetchClient is its
	// SSRF-safe protocol client (tests read its dialer).
	fetchCancel context.CancelFunc
	fetchClient *fetch.Client
	// FetchKeyring holds the credentials key for remote accounts; nil means
	// fetch is off. Fetch is the account store.
	FetchKeyring *credcrypt.Keyring
	Fetch        *store.FetchStore
	// Exports builds and serves whole-account exports (node-local files under
	// the data directory); nil on a role with no stores. exportCancel stops
	// its sweep.
	Exports              *export.Manager
	exportCancel         context.CancelFunc
	rulesMigrationCancel context.CancelFunc
	tasksMigrationCancel context.CancelFunc
	// migrationApplier, if set, carries the tasks job's marker writes in
	// place of Raft; tests only.
	migrationApplier       store.RaftApplier
	grantsMigrationCancel  context.CancelFunc
	sharedSubCleanupCancel context.CancelFunc
	previewCancel          context.CancelFunc
	headerBackfillCancel   context.CancelFunc
	greylistCancel         context.CancelFunc
	settingsCancel         context.CancelFunc
	addrVerifyCancel       context.CancelFunc
	shareInviteCancel      context.CancelFunc

	// pipelineDone is closed by startPipelineRunner once Runner.Run has
	// returned. Nil when no runner was started.
	pipelineDone chan struct{}
	// bgWG tracks background workers that read or write the stores, so
	// Shutdown can wait for them before tearing the stores down.
	bgWG sync.WaitGroup
	// bgStarted counts goWorker launches; tests use it to prove the real
	// workers are tracked.
	bgStarted atomic.Int32
	// bgMu guards bgLive, the names of workers started through goWorker that
	// have not returned yet. Shutdown reports them when the grace expires.
	bgMu   sync.Mutex
	bgLive map[string]int
	// shutdownGrace bounds how long Shutdown waits for the pipeline runner
	// and bgWG workers. Unexported so tests can shrink it.
	shutdownGrace time.Duration

	// shutdownMu serialises Shutdown. listenersClosed records that the servers
	// were closed and the workers cancelled; shutdownDone that teardown finished.
	shutdownMu      sync.Mutex
	listenersClosed bool
	shutdownDone    bool

	// dataDir is the resolved data directory (tmp dir in dev mode).
	dataDir string
	// tmpDir is set in dev mode so we can clean up on shutdown.
	tmpDir string
}

// IsLeader returns whether this node is the Raft leader.
// Implements queue.LeaderChecker.
func (a *Agent) IsLeader() bool {
	if a.Raft == nil {
		return false
	}
	return a.Raft.Raft.State() == raft.Leader
}

// userSessionState returns the live account state (disabled flag, admin flag,
// and credential epoch) consulted by RequireAuth on every request, so that
// disabling a user, demoting an admin, or changing a password/2FA takes effect
// immediately despite the self-contained session cookie. Deleting the account
// revokes it too.
//
// A profile that is not found revokes the session (Missing). Any other read or
// parse problem returns the zero value, which RequireAuth treats as "state
// unavailable": the session keeps working for ordinary routes so a transient
// store problem cannot log everyone out, but admin rights are dropped and admin
// routes answer 503 rather than trusting the cookie's snapshot. A nil Store
// gives the same result; every admin handler needs the store anyway. Profiles are read from local Pebble, so
// a follower that has not yet applied a freshly created profile would revoke
// rather than fail open; the window is narrow because accounts exist before
// they log in.
func (a *Agent) userSessionState(userID string) middleware.LiveSessionState {
	if a.Store == nil || userID == "" {
		return middleware.LiveSessionState{}
	}
	var dir directoryStater
	if a.Auth != nil {
		dir = a.Auth
	}
	return sessionStateWithDirectory(a.Store.Get, a.logger, userID, dir)
}

// directoryStater reads the cached directory state of a directory account.
// *auth.LocalAuth satisfies it.
type directoryStater interface {
	DirectoryState(profile *bongov1.UserProfile) (auth.DirectoryState, error)
}

// sessionStateFromProfile maps a profile read to a LiveSessionState.
func sessionStateFromProfile(get func([]byte) ([]byte, error), logger *slog.Logger, userID string) middleware.LiveSessionState {
	return sessionStateWithDirectory(get, logger, userID, nil)
}

// sessionStateWithDirectory is sessionStateFromProfile that also consults the
// directory for a directory account: removed or filtered out there ends the
// session (Missing, as for a deleted profile), an unknown directory state
// keeps it without admin rights (the existing state-unavailable path), and
// with an admin group the live admin right is the stored flag AND the cached
// group membership, so removal from the group bites without any write.
func sessionStateWithDirectory(get func([]byte) ([]byte, error), logger *slog.Logger, userID string, dir directoryStater) middleware.LiveSessionState {
	if logger == nil {
		logger = slog.Default()
	}
	data, err := get([]byte("/user/" + userID + "/profile"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			logger.Debug("session: profile not found, revoking", "user_id", userID)
			return middleware.LiveSessionState{Missing: true}
		}
		logger.Warn("session: profile read failed, keeping session without admin", "user_id", userID, "error", err)
		return middleware.LiveSessionState{}
	}
	if len(data) == 0 {
		logger.Warn("session: profile empty, keeping session without admin", "user_id", userID)
		return middleware.LiveSessionState{}
	}
	var profile bongov1.UserProfile
	if err := proto.Unmarshal(data, &profile); err != nil {
		logger.Warn("session: profile unreadable, keeping session without admin", "user_id", userID, "error", err)
		return middleware.LiveSessionState{}
	}
	isAdmin := profile.IsAdmin
	if profile.AuthSource == auth.AuthSourceLDAP {
		if dir == nil {
			logger.Warn("session: directory account without a directory, keeping session without admin", "user_id", userID)
			return middleware.LiveSessionState{}
		}
		st, err := dir.DirectoryState(&profile)
		if err != nil {
			logger.Warn("session: directory state unavailable, keeping session without admin", "user_id", userID)
			return middleware.LiveSessionState{}
		}
		if !st.Found {
			logger.Debug("session: directory entry gone, revoking", "user_id", userID)
			return middleware.LiveSessionState{Missing: true}
		}
		isAdmin = isAdmin && st.Admin
	}
	return middleware.LiveSessionState{
		Found: true,
		// Web switched off ends the session like a disabled account.
		Disabled:         profile.Disabled || store.FeatureDisabled(&profile, store.FeatureWeb),
		IsAdmin:          isAdmin,
		Epoch:            security.SessionEpoch(profile.PasswordHash, profile.TotpSecret, profile.TotpEnabled, profile.SessionGeneration),
		DisabledFeatures: profile.DisabledFeatures,
	}
}

// Ready implements handlers.ReadinessChecker.
func (a *Agent) Ready() bool {
	return a.ready.Load()
}

// ApplyCommand applies a protobuf command through Raft consensus.
// Implements handlers.RaftApplier.
func (a *Agent) ApplyCommand(cmd *bongov1.RaftCommand, timeout time.Duration) error {
	if a.Raft == nil {
		return fmt.Errorf("raft not available")
	}
	return cluster.ApplyCommand(a.Raft.Raft, cmd, timeout)
}

// lazyMemberLister wraps Agent to provide Members() that works even before Gossip is initialized.
type lazyMemberLister struct {
	agent *Agent
}

func (l *lazyMemberLister) Members() []cluster.MemberInfo {
	if l.agent.Gossip == nil {
		return nil
	}
	return l.agent.Gossip.Members()
}

// GetKey reads a key directly from local Pebble (no Raft).
// Implements handlers.RaftApplier.
func (a *Agent) GetKey(key []byte) ([]byte, error) {
	return a.Store.Get(key)
}

// pebbleStoreOptions returns the options the agent opens its Pebble store with.
// Pebble's own log output goes through the process logger, not stdlib log.
// A cacheBytes of zero leaves Pebble's built-in default block cache.
func pebbleStoreOptions(logger *slog.Logger, cacheBytes int64) []store.Option {
	opts := []store.Option{store.WithLogger(logger.With("component", "pebble")), store.WithMetrics()}
	if cacheBytes > 0 {
		opts = append(opts, store.WithCacheSize(cacheBytes))
	}
	return opts
}

// NewAgent creates and initializes an Agent with the given config.
// In dev mode, storage is opened in a temporary directory.
// In agent mode, no local storage is initialized.
func NewAgent(cfg *config.Config, logger *slog.Logger) (*Agent, error) {
	// Initialise global i18n message catalogues.
	i18n.Init("en")

	a := &Agent{
		Config:        cfg,
		logger:        logger,
		shutdownGrace: defaultShutdownGrace,
	}

	// Create the shared threshold holder now, before any goroutine can reach
	// it, so a reload never races a lazy first use in Run.
	holder, err := newSpamThresholdHolder(cfg)
	if err != nil {
		return nil, err
	}
	a.spamThresholds = holder

	// Agent role does not use local storage -- return early.
	if cfg.Server.Role == "agent" {
		logger.Info("agent mode: skipping local storage initialization",
			"agents", cfg.Server.Agents,
		)
		return a, nil
	}

	dataDir := cfg.Storage.DataDir
	if cfg.Server.Role == "dev" {
		tmp, err := os.MkdirTemp("", "bongo-dev-*")
		if err != nil {
			return nil, fmt.Errorf("creating temp dir: %w", err)
		}
		a.tmpDir = tmp
		dataDir = tmp
		cfg.Web.PlainHTTP = true
		logger.Info("dev mode: using temporary storage, TLS disabled", "dir", tmp)
	}

	a.dataDir = dataDir

	// Free-space monitor. It samples a.dataDir, not cfg.Storage.DataDir: in the
	// dev role the real files are in the temp dir. That directory holds Pebble
	// (which also stores the Raft log), the blobs, the spool and the Raft
	// snapshots; the snapshot directory is added in case it is a separate mount.
	// cluster.raft.data_dir is a no-op key and is deliberately not sampled.
	// The monitor guards inodes as well as bytes: either threshold above zero
	// builds it, and a node that runs out of either refuses the same work.
	minFree, minInodes := cfg.Storage.MinFreeBytes(), cfg.Storage.MinFreeInodeCount()
	if minFree > 0 || minInodes > 0 {
		dirs := []string{dataDir}
		if cfg.Server.Role == "server" {
			dirs = append(dirs, filepath.Join(dataDir, "raft-snapshots"))
		}
		a.Storage = diskspace.New(dirs, minFree, logger)
		a.Storage.SetMinFreeInodes(minInodes)
	}

	// Open Pebble store.
	pebbleDir := filepath.Join(dataDir, "pebble")
	if err := os.MkdirAll(pebbleDir, 0o750); err != nil {
		return nil, fmt.Errorf("creating pebble dir: %w", err)
	}

	cacheBytes, err := cfg.Storage.Pebble.CacheBytes()
	if err != nil {
		return nil, fmt.Errorf("storage.pebble.cache_size: %w", err)
	}
	pebbleStore, err := store.NewPebbleStore(pebbleDir, pebbleStoreOptions(logger, cacheBytes)...)
	if err != nil {
		return nil, fmt.Errorf("opening pebble store: %w", err)
	}
	a.Store = pebbleStore
	logger.Info("pebble store opened", "dir", pebbleDir)

	// Open blob store (shared content-addressable files).
	blobStore, err := store.NewBlobStore(dataDir)
	if err != nil {
		closeErr := pebbleStore.Close()
		return nil, fmt.Errorf("opening blob store: %w", errors.Join(err, closeErr))
	}
	blobStore.SetCompress(cfg.Storage.CompressBlobs)
	a.Blobs = blobStore
	logger.Info("blob store opened", "dir", filepath.Join(dataDir, "blobs"), "compress", cfg.Storage.CompressBlobs)

	// Which index directories exist is read before the managers below create
	// them; the derived-index check needs to know a restore left them out.
	missingIndexDirs, err := cluster.MissingIndexDirs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("checking index directories: %w", errors.Join(err, pebbleStore.Close()))
	}

	// Open metadata manager (per-user SQLite + system.db).
	metaMgr, err := store.NewMetadataManager(dataDir, store.WithMaxOpen(cfg.Storage.MaxOpenUserDBs))
	if err != nil {
		closeErr := pebbleStore.Close()
		return nil, fmt.Errorf("opening metadata manager: %w", errors.Join(err, closeErr))
	}
	a.Metadata = metaMgr
	logger.Info("metadata manager opened", "dir", filepath.Join(dataDir, "metadata"))

	// Open search manager (per-user Bleve + GAL).
	searchMgr, err := store.NewSearchManager(dataDir, store.WithMaxOpenIndexes(cfg.Storage.MaxOpenSearchIndexes))
	if err != nil {
		closeErr := errors.Join(metaMgr.Close(), pebbleStore.Close())
		return nil, fmt.Errorf("opening search manager: %w", errors.Join(err, closeErr))
	}
	a.Search = searchMgr
	logger.Info("search manager opened")

	// Create local authenticator.
	a.Auth = auth.NewLocalAuth(pebbleStore, metaMgr)
	// Concurrent password checks and implicit-TLS handshakes are capped per
	// node (limits block, docs/design/auth.md "Concurrency caps").
	auth.SetAuthLimit(cfg.AuthSlots(), cfg.AuthWait())
	a.tlsHandshakes = netx.NewHandshakeGate(cfg.TLSHandshakeSlots(), cfg.TLSHandshakeWait())
	logger.Info("login limits", "auth_concurrency", cfg.AuthSlots(), "auth_wait", cfg.AuthWait(),
		"tls_handshake_concurrency", cfg.TLSHandshakeSlots(), "tls_handshake_wait", cfg.TLSHandshakeWait())

	// Start Raft for server and dev roles (edge nodes don't participate in consensus).
	if cfg.Server.Role == "server" || cfg.Server.Role == "dev" {
		// Reconcile users.enabled from the Pebble profiles before Raft starts:
		// replay skips entries up to the persisted applied index, so a stale
		// row would otherwise survive. Doing it before NewRaftNode means no
		// FSM apply can race it. The index is derived, so a failure is non-fatal.
		if n, recErr := cluster.ReconcileUserEnabled(pebbleStore, metaMgr, logger); recErr != nil {
			logger.Warn("users.enabled reconcile failed", "error", recErr)
		} else if n > 0 {
			logger.Info("users.enabled reconciled from profiles", "changed", n)
		}

		if n, recErr := cluster.ReconcileOrphanUsers(pebbleStore, metaMgr, searchMgr, logger); recErr != nil {
			logger.Warn("orphan users reconcile failed", "error", recErr)
		} else if n > 0 {
			logger.Info("orphan users rows removed at startup", "removed", n)
		}

		// The derived-index check runs inside NewRaftNode, after the stores
		// are open and before raft applies anything: it rebuilds SQLite and
		// Bleve from Pebble unless the last run shut down cleanly (see
		// cluster.DerivedIndexMarkerName), and it knows whether a snapshot
		// restore will do that rebuild anyway.
		raftNode, err := cluster.NewRaftNode(cfg, pebbleStore, blobStore, metaMgr, logger,
			cluster.WithDerivedIndexCheck(dataDir, searchMgr, missingIndexDirs))
		if err != nil {
			closeErr := errors.Join(searchMgr.Close(), metaMgr.Close(), pebbleStore.Close())
			return nil, fmt.Errorf("creating raft node: %w", errors.Join(err, closeErr))
		}
		a.Raft = raftNode
		a.unhookRaftIndexes = observability.SetRaftIndexSource(func() (uint64, uint64) {
			return raftNode.Raft.LastIndex(), raftNode.Raft.AppliedIndex()
		})
		logger.Info("raft node initialized", "role", cfg.Server.Role)

		// Create MailboxStore, Notifier, PreferenceStore, and ThreadStore.
		a.Mailboxes = store.NewMailboxStore(pebbleStore, a)
		a.Notifier = bongoimap.NewNotifier()
		// The notifier is wired to the Raft FSM rather than to the MailboxStore
		// (see the SetNotifier call in Run). Every write here goes through Raft,
		// and only the FSM's apply runs on every node, so emitting from the FSM
		// is what lets a client idling on one node learn about a change made
		// through another.
		a.Preferences = store.NewPreferenceStore(pebbleStore, a)
		// App passwords need the Raft applier, which is why they are wired
		// here and not next to NewLocalAuth.
		a.AppPasswords = auth.NewAppPasswords(store.NewAppPasswordStore(pebbleStore, a), logger)
		a.AppPasswords.SetBenignTouchError(func(err error) bool { return errors.Is(err, cluster.ErrNotLeader) })
		a.Auth.SetAppPasswords(a.AppPasswords)
		if err := a.wireDirectory(logger); err != nil {
			return nil, fmt.Errorf("wiring ldap directory: %w", err)
		}
		a.DeviceLinks = store.NewDeviceLinkStore(pebbleStore, a)
		a.AppPasswords.SetDeviceLinks(a.DeviceLinks)
		a.Rules = rules.NewRuleStore(pebbleStore, a)
		a.Threads = store.NewThreadStore(pebbleStore, a.Mailboxes)
		a.Contacts = store.NewContactStore(pebbleStore, a)
		a.AddressBooks = store.NewAddressBookStore(pebbleStore, a)
		if a.Search != nil {
			a.Contacts.SetSearch(a.Search)
		}
		a.Calendars = store.NewCalendarStore(pebbleStore, a)
		a.ACL = store.NewACLStore(pebbleStore, a)
		a.Events = store.NewEventStore(pebbleStore, a)
		a.Tasks = store.NewTaskStore(pebbleStore, a)
		a.ScheduleInbox = store.NewScheduleInboxStore(pebbleStore, a)
		if a.Search != nil {
			a.Events.SetSearch(a.Search)
			a.Events.SetLogger(a.logger)
		}

		// Construct the global address index store.
		// The Agent itself is the RaftApplier. sys may be nil on edge nodes
		// (guarded inside AddressStore.Put).
		var sys *store.SystemIndex
		if a.Metadata != nil {
			sys = a.Metadata.System
		}
		a.AddressStore = store.NewAddressStore(pebbleStore, a, sys)

		// Groups. The address check keeps a group from taking an address an
		// account, alias or identity already holds.
		a.Groups = store.NewGroupStore(pebbleStore, a)
		a.Groups.SetAddressCheck(func(address string) error {
			return auth.CheckAddressFree(a, a.Metadata, address)
		})

		// Domain quota store: per-domain max_users and
		// max_storage_bytes limits + recomputed usage. The Agent itself is the
		// RaftApplier so all writes go through Raft consensus.
		a.DomainQuota = store.NewDomainQuotaStore(pebbleStore, a)
		a.AttachmentPolicy = store.NewAttachmentPolicyStore(pebbleStore, a)
		a.JournalStore = store.NewJournalStore(pebbleStore, a)
		a.SettingsStore = store.NewSettingsStore(pebbleStore, a)
		a.Disclaimers = store.NewDisclaimerStore(pebbleStore, a)

		// Remote-account fetch records (accounts, worker state, seen set).
		a.Fetch = store.NewFetchStore(pebbleStore, a)
	}

	return a, nil
}

// buildPipelineStages constructs the inbound pipeline stages from
// Pipeline.Stages, with the deliver processor as the final stage. It is a
// named method so a test can prove the deliver and antispam stages share the
// agent's one SpamThresholdHolder.
func (a *Agent) buildPipelineStages(resolver *store.RecipientResolver) ([]pipeline.Processor, *pipelinedeliver.DeliverProcessor) {
	var stages []pipeline.Processor

	applier := a.settingsApplierOnce()
	for _, stageCfg := range a.Config.Pipeline.Stages {
		// With the stage list left at its defaults the antivirus stage is
		// always present, passing mail through while scanning is off, so the
		// web settings can switch ClamAV on without a restart. A file that
		// configures stages keeps exactly the stages it lists.
		avAlways := stageCfg.Name == "antivirus" && !applier.fileSetsStages()
		if !stageCfg.Enabled && !avAlways {
			continue
		}
		switch stageCfg.Name {
		case "antispam":
			scorer := antispam.NewScorer()
			bayesFilter := antispam.NewBayesFilter(a.Store, a)
			// Authenticated submissions only keep the DMARC bypass for a header
			// From the submitter may send as. Without the stores the processor
			// logs a warning and keeps the unconditional bypass.
			var extra []pipelineantispam.Option
			if a.AddressStore != nil && a.Store != nil {
				extra = append(extra, pipelineantispam.WithSenderAuthorizer(&store.SendAsPolicy{Addresses: a.AddressStore, Pebble: a.Store}))
			} else {
				a.logger.Warn("antispam: no address store; DMARC bypass for authenticated submissions is unconditional")
			}
			backend := stageCfg.Backend
			holder := a.spamThresholdHolder()
			build := func(eff *config.Config, choice antispamChoice) pipeline.Processor {
				return buildAntispamProcessorWith(eff, backend, choice, scorer, bayesFilter, resolver, a.logger, holder, extra...)
			}
			stages = append(stages, a.settingsApplierOnce().registerAntispam(build))
		case "rules":
			if a.Rules != nil {
				rulesProc := pipelinerules.NewRulesProcessor(a.Rules, a.logger)
				rulesProc.SetResolver(resolver)
				if a.Store != nil {
					rulesProc.SetFeatures(store.NewProfileFeatures(a.Store.Get))
				}
				stages = append(stages, rulesProc)
			}
		case "attachment_policy":
			stages = append(stages, a.buildAttachmentPolicyStage(resolver))
		case "antivirus":
			// Ordering note: antispam (above) runs before antivirus, and
			// the runner returns immediately once a stage quarantines a
			// message (runner.go, processMessage) — a message quarantined
			// by antispam is never virus-scanned. Do not reorder stages
			// to "fix" this; see buildAntivirusProcessor's doc comment.
			stages = append(stages, applier.registerAntivirus())
		}
	}

	// Deliver processor is always the final stage.
	deliverProc := pipelinedeliver.NewDeliverProcessor(a, resolver, a.logger)
	if a.Preferences != nil {
		deliverProc.SetPreferences(a.Preferences)
	}
	// Every forward is checked against the owning user's verified targets and
	// rate limit. Without a store no target can be verified, so none is sent.
	if ft := a.forwardTargetStore(); ft != nil {
		deliverProc.SetForwardTargets(ft)
	}
	deliverProc.SetForwardLimiter(mail.NewRateLimiter(a.Config.Pipeline.ForwardMaxPerHour))
	if a.Store != nil {
		deliverProc.SetFeatures(store.NewProfileFeatures(a.Store.Get))
	}
	deliverProc.SetHostedDomains(a.domainHosted)
	// A LOCAL forward leaves signed as its author, so it draws on the same
	// outbound recipient budget as web compose and SMTP submission.
	deliverProc.SetAuthorRecipientLimiter(a.recipientLimiter())
	// SRS: forwards of external mail leave with a sender on the forwarding
	// user's domain, and bounces to an SRS address are reversed here before any
	// recipient resolution. Without a codec forwards keep their original sender.
	// The forwarding user's domain is needed with or without SRS: forwards of
	// unauthenticated mail use a no-relay sender on that domain.
	if a.Store != nil {
		deliverProc.SetUserDomains(&store.UserDomains{Pebble: a.Store})
	}
	if a.SRS != nil && a.Store != nil {
		deliverProc.SetSRS(a.SRS)
		deliverProc.SetSRSBounceLimiters(
			mail.NewRateLimiter(a.Config.SMTP.SRSBouncesPerAddressPerHour),
			mail.NewRateLimiter(a.Config.SMTP.SRSBouncesPerHour))
	}
	// Forwards of mail authored by a local user are DKIM-signed only when
	// send-as allows the header From. Agent-role deposits carry no
	// auth_user_id (the deposit listener is unauthenticated), so they stay
	// unsigned by design.
	if a.AddressStore != nil && a.Store != nil {
		deliverProc.SetSenderAuthorizer(&store.SendAsPolicy{Addresses: a.AddressStore, Pebble: a.Store})
	} else {
		a.logger.Warn("deliver: no address store; forwards of locally authored mail stay unsigned")
	}
	// Attachment deduplication: store large attachments as separate
	// content-addressed blobs + a message skeleton, reconstructed byte-exact
	// on read. The self-check inside the deliver stage falls back to whole-raw
	// storage for anything that cannot be reproduced exactly.
	if a.Blobs != nil {
		deliverProc.SetAttachmentDedup(a.Blobs, int(a.Config.Storage.AttachmentDedupMinBytes()))
	}
	// Trace-header stamping: records SPF/DKIM/DMARC results and the spam
	// decision on the stored message itself, so a raw message view can show
	// why it was filed as spam without relying solely on the antispam log
	// line. The tag threshold comes from the same
	// holder as the antispam stages and drives Junk routing, so X-Spam-Status
	// never disagrees with where the message landed.
	deliverProc.SetTraceHeaders(a.Config.SMTP.Hostname)
	if h := a.spamThresholdHolder(); h != nil {
		deliverProc.SetSpamThresholds(h)
	}
	stages = append(stages, deliverProc)
	return stages, deliverProc
}

// initSRS builds the SRS codec from the effective session secret. The key is
// derived with its own purpose label and is never logged. There is no key
// rotation: changing the secret invalidates outstanding SRS addresses, and all
// nodes must share it or a bounce reaching another node is refused.
func (a *Agent) initSRS(sessionSecret []byte) {
	if len(sessionSecret) == 0 {
		a.SRS = nil
		return
	}
	a.SRS = srs.New(security.DeriveKey(sessionSecret, srs.KeyPurpose), a.Config.SMTP.SRSMaxAgeDays)
}

// initInternalSecret selects the effective session secret at startup, stores it
// on the Agent for every internal-request signer, and derives the SRS codec
// from it. Every session/2FA/setup cookie is HMAC'd with a key derived from
// this value; a weak secret is offline-guessable from a single observed
// cookie, so a meaningful minimum length is required outside dev. In dev an
// empty secret is replaced by a random one.
func (a *Agent) initInternalSecret() ([]byte, error) {
	if err := validateSessionSecret(a.Config.Server.Role, a.Config.Web.SessionSecret); err != nil {
		return nil, err
	}
	sessionSecret := []byte(a.Config.Web.SessionSecret)
	if len(sessionSecret) == 0 {
		sessionSecret = make([]byte, 32)
		if _, err := rand.Read(sessionSecret); err != nil {
			return nil, fmt.Errorf("generating session secret: %w", err)
		}
		a.logger.Info("web: auto-generated session secret for dev mode")
	}
	a.internalSecret = sessionSecret
	a.initSRS(sessionSecret)
	return sessionSecret, nil
}

// validateSessionSecret applies the session-secret rules shared by startup
// and reload. Every session/2FA/setup cookie is HMAC'd with a key derived from
// this value; a weak secret is offline-guessable from a single observed
// cookie, after which an attacker can forge any cookie. Outside dev a secret
// is required and must be at least minSessionSecretLen bytes. The error never
// contains the secret.
func validateSessionSecret(role, secret string) error {
	const minSessionSecretLen = 32
	if secret == "" {
		if role != "dev" {
			return fmt.Errorf("web.session_secret is required outside dev mode")
		}
		return nil
	}
	if role != "dev" && len(secret) < minSessionSecretLen {
		return fmt.Errorf("web.session_secret must be at least %d bytes (got %d); generate one with `openssl rand -base64 32`", minSessionSecretLen, len(secret))
	}
	return nil
}

// currentHotConfig runs fn with the config that holds the live hot values.
// With reload enabled that is the reloader's baseline, read under the lock
// Reload holds for its whole run, so a registration cannot interleave with a
// reload: it sees either the values before it or the values after it, and a
// reload that follows finds the consumer already in the list. Without reload
// it is a.Config, which never changes after startup. Lock order is r.mu then
// reloadMu, the same as Reload; fn must not call Reload.
func (a *Agent) currentHotConfig(fn func(src *config.Config) error) error {
	if r := a.reloader; r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		return fn(r.baseline)
	}
	return fn(a.Config)
}

// registerSMTPBackend records a backend so a reload reaches it and gives it
// the current trusted networks. It returns how many networks were applied.
func (a *Agent) registerSMTPBackend(b *bongosmtp.Backend) (int, error) {
	var n int
	err := a.currentHotConfig(func(src *config.Config) error {
		nets, err := src.SMTP.ParseTrustedNetworks()
		if err != nil {
			return fmt.Errorf("smtp trusted networks: %w", err)
		}
		b.SetTrustedNetworks(nets)
		n = len(nets)
		a.reloadMu.Lock()
		defer a.reloadMu.Unlock()
		a.smtpBackends = append(a.smtpBackends, b)
		return nil
	})
	return n, err
}

// registerClamAV records a ClamAV processor so a reload reaches it and gives
// it the current on_failure policy. Other processor types (and a nil
// interface) are ignored.
func (a *Agent) registerClamAV(proc pipeline.Processor) {
	cp, ok := proc.(*pipelineantivirus.ClamAVProcessor)
	if !ok || cp == nil {
		return
	}
	_ = a.currentHotConfig(func(src *config.Config) error {
		policy := pipelineantivirus.OnFailure(src.Antivirus.ClamAV.FailurePolicy())
		if err := cp.SetOnFailure(policy); err != nil {
			// Startup and reload validation make this unreachable; keep the
			// policy the processor was built with.
			a.logger.Error("antivirus: applying on_failure policy", "error", err)
		}
		a.reloadMu.Lock()
		defer a.reloadMu.Unlock()
		a.clamavProcs = append(a.clamavProcs, cp)
		return nil
	})
}

// recipientLimiter returns the shared per-user external-recipient budget,
// creating it on first use. Both SMTP submission and web compose must draw on
// the same instance. The budget is in memory and per node.
func (a *Agent) recipientLimiter() *mail.RateLimiter {
	if a.RecipientLimiter == nil {
		limits := a.Config.SMTP.Limits
		if limits.OutboundRecipientsPerHour > 0 && limits.OutboundRecipientsPerHour < limits.MaxRecipients {
			a.logger.Warn("smtp.limits.outbound_recipients_per_hour is below max_recipients; a full-size message can never be sent",
				"outbound_recipients_per_hour", limits.OutboundRecipientsPerHour, "max_recipients", limits.MaxRecipients)
		}
		a.RecipientLimiter = mail.NewRateLimiter(limits.OutboundRecipientsPerHour)
	}
	return a.RecipientLimiter
}

// messageLimiter returns the shared per-user messages-per-minute limiter,
// creating it on first use. SMTP submission and web compose must draw on the
// same instance. Its own limit is the global value; a per-user limit is passed
// per call. It is in memory and per node.
func (a *Agent) messageLimiter() *mail.RateLimiter {
	if a.MessageLimiter == nil {
		a.MessageLimiter = mail.NewRateLimiterWindow(a.Config.SMTP.Limits.OutboundMessagesPerMinute, time.Minute)
	}
	return a.MessageLimiter
}

// maxGroupMembers is the largest group (store.MaxGroupMembers).
const maxGroupMembers = store.MaxGroupMembers

// groupFanoutLimiter returns the shared cap on member copies per sender,
// creating it on first use. SMTP and web compose must draw on the same
// instance. It is in memory and per node.
func (a *Agent) groupFanoutLimiter() *mail.FanoutLimiter {
	if a.GroupFanoutLimiter == nil {
		n := a.Config.SMTP.Limits.GroupFanoutPerHour
		if n > 0 && n < maxGroupMembers {
			a.logger.Warn("groups: smtp.limits.group_fanout_per_hour is below the largest group size; a full group can never be posted to",
				"group_fanout_per_hour", n, "max_group_members", maxGroupMembers)
		}
		a.GroupFanoutLimiter = mail.NewFanoutLimiter(n)
	}
	return a.GroupFanoutLimiter
}

// wireComposeLimits gives web compose the shared recipient budget, the
// per-message recipient cap and the group expansion with its fan-out cap.
func (a *Agent) wireComposeLimits(h *handlers.ComposeHandler) {
	h.SetRecipientLimiter(a.recipientLimiter())
	h.SetMessageLimiter(a.messageLimiter())
	if a.Store != nil {
		h.SetSendLimitsReader(func(userID string) (*bongov1.SendLimits, error) {
			return store.ReadSendLimits(a.Store.Get, userID)
		})
	}
	h.SetMaxRecipients(a.Config.SMTP.Limits.MaxRecipients)
	if a.Groups != nil {
		h.SetGroups(a.Groups)
	}
	h.SetGroupFanoutLimiter(a.groupFanoutLimiter())
	h.SetDisclaimers(a.disclaimerPlanner())
}

// calendarSharesPerHour is the per-user, rolling-hour cap on calendar share
// requests. It is fixed rather than configurable: it exists to stop
// the share endpoint doubling as an account-existence oracle.
const calendarSharesPerHour = 20

// wireCalendarShareLimiter caps calendar share requests per user per hour.
func (a *Agent) wireCalendarShareLimiter(h *handlers.CalendarHandler) {
	h.SetShareLimiter(mail.NewRateLimiter(calendarSharesPerHour))
}

// freeBusyLookupsPerHour is the per-user, rolling-hour cap on availability
// requests from the event form. One request is made per edit of the form, so
// it is far above the share cap; it exists so the lookup by address cannot be
// run as a bulk account probe.
const freeBusyLookupsPerHour = 600

// wireCalendarFreeBusyLimiter caps availability lookups per user per hour.
func (a *Agent) wireCalendarFreeBusyLimiter(h *handlers.CalendarHandler) {
	h.SetFreeBusyLimiter(mail.NewRateLimiter(freeBusyLookupsPerHour))
}

// wireAddressVerifyLimiter caps send-as verification mails per user per hour.
func (a *Agent) wireAddressVerifyLimiter(h *handlers.AddressVerifyHandler) {
	h.SetLimiter(mail.NewRateLimiter(a.Config.SMTP.Limits.SendAsVerifyMaxPerHour))
}

// newServerSMTPBackend builds the server-role SMTP backend and registers it as
// a reload consumer (which also sets its trusted networks).
func (a *Agent) newServerSMTPBackend(deliverer bongosmtp.Deliverer, resolver *store.RecipientResolver) (*bongosmtp.Backend, error) {
	backend := bongosmtp.NewBackend(a.Auth, deliverer, a.logger)
	backend.SetRecipientLimiter(a.recipientLimiter())
	backend.SetMessageLimiter(a.messageLimiter())
	if a.Groups != nil {
		backend.SetGroups(a.Groups)
	}
	backend.SetGroupFanoutLimiter(a.groupFanoutLimiter())
	if a.Journaler != nil {
		backend.SetJournaler(a.Journaler)
	}
	if p := a.disclaimerPlanner(); p != nil {
		backend.SetDisclaimers(p)
	}
	// Operator-configured trusted networks: a connecting source IP inside one
	// of these CIDRs is treated as trusted the same as an authenticated
	// submission session (see (*smtp.Session).inboundMeta). Registration
	// applies the current set atomically with joining the reload list.
	n, err := a.registerSMTPBackend(backend)
	if err != nil {
		return nil, err
	}
	if n > 0 {
		a.logger.Info("smtp: trusted networks configured", "count", n)
	}

	// SPF checker for inbound mail.
	a.SPFChecker = a.newSPFChecker()
	backend.SetSPFChecker(a.SPFChecker)

	// Relay policy: accept mail for local recipients from anyone (inbound MX),
	// but only relay to external recipients for authenticated submission.
	// Uses the same shared resolver as the pipeline so RCPT accept and
	// deliver-stage resolution are always consistent.
	backend.SetResolver(resolver)
	backend.SetHostedDomain(a.domainHosted)
	if a.SRS != nil {
		backend.SetSRS(a.SRS, a.domainHosted)
	}

	// Send-as policy for authenticated submission: the envelope sender and the
	// header From must be addresses the user may send as, the same rule as
	// web compose. Without it authenticated submission fails closed.
	backend.SetSenderPolicy(&store.SendAsPolicy{Addresses: a.AddressStore, Pebble: a.Store})

	// Storage quota enforcement at RCPT: reject inbound mail permanently when
	// the recipient's primary domain is at or over its max_storage_bytes
	// limit. Nil when quota store is unavailable (dev/edge/agent — all
	// nil-checked inside the SMTP session).
	if a.DomainQuota != nil {
		backend.SetQuotaChecker(a.DomainQuota)
	}
	backend.SetStorageGate(a.storageGate())
	if a.Spool != nil {
		backend.SetBacklogGate(pipeline.NewBacklogLimit(a.Spool, a.Config.Pipeline.MaxIncoming, a.logger))
	}
	if a.Greylist != nil {
		backend.SetGreylister(a.Greylist)
	}
	return backend, nil
}

// newSPFChecker returns the test override when one is set, otherwise a
// checker on the system resolver.
func (a *Agent) newSPFChecker() *mail.SPFChecker {
	if a.spfChecker != nil {
		return a.spfChecker
	}
	return mail.NewSPFChecker()
}

// newAgentSMTPBackend builds the agent-role SMTP backend and registers it as a
// reload consumer.
func (a *Agent) newAgentSMTPBackend(deliverer bongosmtp.Deliverer) (*bongosmtp.Backend, error) {
	// Agent mode: no local auth required for inbound MX; use nil authenticator.
	// Submission port authentication is handled by the server after deposit.
	backend := bongosmtp.NewBackend(nil, deliverer, a.logger)

	// Trusted networks are wired for future-correctness consistency only:
	// internal/agent/grpc/server.go DepositMessage unconditionally strips
	// Trusted (env.Trusted = false) because the deposit channel is not yet
	// authenticated, so this has no behavioural effect today. Do not remove
	// that strip here or in grpc/server.go; that is a separate trust-boundary
	// change.
	if _, err := a.registerSMTPBackend(backend); err != nil {
		return nil, err
	}

	spfChecker := a.newSPFChecker()
	backend.SetSPFChecker(spfChecker)
	a.SPFChecker = spfChecker

	// SRS bounces: an agent has no store, so it cannot tell a hosted domain
	// from any other, and the HMAC check decides every SRS-shaped recipient
	// instead. The key is derived from the configured secret exactly as the
	// server role derives it, so the secret must match the servers'. This
	// deliberately skips validateSessionSecret: an agent with no secret still
	// starts, and fails closed on SRS recipients only.
	a.initSRS([]byte(a.Config.Web.SessionSecret))
	if a.SRS != nil {
		backend.SetSRSAnyDomain(a.SRS)
	} else {
		a.logger.Warn("smtp agent: no web.session_secret; all SRS recipients refused")
		backend.SetSRSAnyDomain(refuseAllSRS{})
	}
	return backend, nil
}

// refuseAllSRS is the SRS verifier of an agent with no session secret: no
// address can be verified, so every SRS-shaped recipient is refused.
type refuseAllSRS struct{}

func (refuseAllSRS) Reverse(string) (string, error) {
	return "", errors.New("no session secret to verify SRS addresses")
}

// reloadConsumers returns copies of the registered consumer lists.
func (a *Agent) reloadConsumers() ([]*bongosmtp.Backend, []*pipelineantivirus.ClamAVProcessor) {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	return slices.Clone(a.smtpBackends), slices.Clone(a.clamavProcs)
}

// storageGate returns the free-space gate, or a nil interface when the check is
// disabled, so consumers see "no gate" rather than a typed-nil monitor.
func (a *Agent) storageGate() interface{ Low() bool } {
	if a.Storage == nil {
		return nil
	}
	return a.Storage
}

// Run starts the HTTP server and blocks until the context is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	// Validate the optional antispam.dnsbl block before anything else, so a
	// malformed value (bad zone name, out-of-range weight, unparseable
	// timeout/cache_ttl) fails startup with a clear message on every role,
	// not just SMTP-enabled server nodes. This is point-of-use
	// validation, separate from cfg.Validate() (see
	// SMTPConfig.ParseTrustedNetworks below for the same pattern). The
	// checker itself is not constructed here — see dnsblOption.
	if err := a.Config.Antispam.DNSBL.Validate(); err != nil {
		return fmt.Errorf("antispam dnsbl config: %w", err)
	}

	// ACME: build the certificate holders now, so a failure stops startup
	// instead of leaving listeners with no certificate.
	if a.acmeEnabled() {
		if a.acme() == nil && a.acmeErr != nil {
			return a.acmeErr
		}
	}

	// Reload listener certificates on SIGHUP and when their files change.
	// Holders register as the listeners are built, so the loop starts first.
	certsCtx, certsCancel := context.WithCancel(ctx)
	a.certsCancel = certsCancel
	a.goWorker("cert-reload", func() { a.certs.run(certsCtx, a.logger, certPollInterval) })

	// Agent role has a fundamentally different startup path.
	if a.Config.Server.Role == "agent" {
		return a.runAgent(ctx)
	}

	if err := a.initFetch(); err != nil {
		return err
	}
	a.initExport(ctx)

	// Sample free disk space for the lifetime of the server. Only paths that add
	// data consult it (SMTP MAIL, IMAP APPEND, web compose/import, DAV PUT); Raft
	// apply, the queue worker, blob GC and reads never do.
	if a.Storage != nil {
		go a.Storage.Run(ctx)
	}

	// Move this node's blobs and per-user files to the current layout in the
	// background. Reads follow both layouts meanwhile, so nothing waits.
	if a.Blobs != nil || a.Metadata != nil || a.Search != nil {
		layoutCtx, layoutCancel := context.WithCancel(ctx)
		a.storageLayoutCancel = layoutCancel
		a.goWorker("storage-layout", func() { a.runStorageLayout(layoutCtx) })
	}

	a.startDiskUsage(ctx)

	// Build the shared recipient resolver once and share it across compose,
	// the inbound pipeline, and the SMTP backend RCPT guard. A single instance
	// guarantees that local-send (compose) and inbound delivery agree on the
	// address→user mapping.
	//
	// Three-tier resolution: (1) AddressStore Pebble (source of truth, all
	// nodes), (2) legacy /system/alias Pebble key + users-table (post-boot
	// accounts/aliases), (3) per-domain catch-all /system/catchall/{domain}.
	// Miss → reject (550).
	// See store.RecipientResolver for full documentation.
	var sharedSys *store.SystemIndex
	if a.Metadata != nil {
		sharedSys = a.Metadata.System
	}
	sharedResolver := a.newRecipientResolver(sharedSys)

	// Forwarded headers (X-Forwarded-For, X-Forwarded-Proto) are believed only
	// from the configured proxies.
	a.installProxyTrust()

	// The settings service exists before any route is built, so a handler
	// that captures a.Settings never captures nil.
	a.settingsApplierOnce()

	// Set up HTTP routes.
	r := chi.NewRouter()
	// Refuses uploads with 507 while the disk is nearly full, before the body
	// is parsed (a multipart parse would spool it to disk).
	refuseLowStorage := handlers.RefuseWhenStorageLow(a.storageGate())
	r.Use(middleware.SecurityHeaders())
	r.Use(middleware.InjectSourceURL(a.Config.Web.SourceURL))
	r.Use(chimw.Compress(5, "text/html", "text/css", "application/javascript", "application/json", "text/plain", "image/svg+xml"))
	health := handlers.NewHealthHandler(a)
	r.Get("/health/live", health.Live)
	r.Get("/health/ready", health.Ready)
	// /metrics is control-plane data; gate it to private/loopback clients at the
	// code layer so exposure never depends on the reverse proxy's IP allow-list alone.
	r.With(middleware.PrivateOnly(a.Config.Web.BehindTLSProxy)).Handle("/metrics", observability.Handler())

	sessionSecret, err := a.initInternalSecret()
	if err != nil {
		return err
	}

	// The outbound queue store and rate limiter must exist before any HTTP
	// handlers are registered: compose and admin handlers capture them by
	// pointer at route-registration time (below). The rest of the queue
	// subsystem (relay, DKIM signer, worker) is initialised later, once the
	// SMTP pipeline it depends on is available, and reuses these instances.
	// Creating them only in that later block left composeH.queueStore nil, so
	// web-composed mail to external recipients was silently never enqueued.
	if a.Raft != nil && a.QueueStore == nil {
		a.QueueStore = queue.NewQueueStore(a.Store, a)
	}
	if a.RateLimiter == nil {
		a.RateLimiter = mail.NewRateLimiter(a.Config.SMTP.Limits.FloodThreshold)
	}
	a.buildJournaler(sharedResolver)

	// Construct the DKIM registry early (before admin routes) so the admin
	// handler can register per-domain signers via GenerateDKIMKey immediately.
	// The primary-domain signer and stored per-domain keys are seeded later
	// (inside the Raft block) once Pebble is confirmed available; the registry
	// itself is safe to create unconditionally and on all roles.
	if a.DKIMRegistry == nil {
		a.DKIMRegistry = mail.NewDKIMRegistry()
	}

	// Internal control-plane routes. They are served only by the control
	// listener (server.control_addr, loopback), never by the public web router
	// r, and each group keeps its own HMAC gate. Only SecurityHeaders is shared
	// with r: no compression, CSRF or session middleware belongs on this gate.
	cr := chi.NewRouter()
	cr.Use(middleware.SecurityHeaders())
	// pprof sits outside the HMAC group on purpose: go tool pprof cannot sign
	// requests. The protection is the loopback listener plus the off-by-default
	// switch. It is never mounted on r.
	if a.Config.Telemetry.Pprof {
		mountPprof(cr)
	}
	cr.Group(func(cr chi.Router) {
		cr.Use(middleware.RequireInternalAuth(sessionSecret))

		// Raw Pebble access is a development aid only.
		if a.Raft != nil && a.Config.Server.Role == "dev" {
			kv := handlers.NewKVHandler(a)
			cr.Put("/internal/kv/*", kv.Put)
			cr.Get("/internal/kv/*", kv.Get)
			cr.Delete("/internal/kv/*", kv.Delete)
		}

		clusterH := handlers.NewClusterHandler(&lazyMemberLister{agent: a})
		cr.Get("/internal/cluster/members", clusterH.Members)

		if a.Raft != nil {
			userH := handlers.NewUserHandler(a, a.Metadata)
			if a.Mailboxes != nil {
				userH.SetMailboxes(a.Mailboxes)
			}
			cr.Post("/internal/user/create", userH.Create)
			tfaH := handlers.NewTwoFactorResetHandler(a.Store, a, a.logger)
			cr.Post("/internal/user/reset-2fa", tfaH.Reset)
		}
	})

	// Cluster join and blob sync. On a node with peers they are served only by
	// the mutually authenticated peer listener. A node without peers has
	// nobody to join or sync with, so they are reachable only on the control
	// listener, never on the public web router.
	a.registerControlPeerRoutes(cr, sessionSecret)

	// Static assets (public).
	r.Handle("/static/*", http.StripPrefix("/static/", handlers.StaticHandler()))

	// Root icon probes (e.g. iOS apple-touch-icon) — point them at the served
	// favicon so these common requests get a fast redirect instead of a 404.
	appleTouchIcon := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/static/img/bongo-favicon.png", http.StatusMovedPermanently)
	}
	r.Get("/apple-touch-icon.png", appleTouchIcon)
	r.Get("/apple-touch-icon-precomposed.png", appleTouchIcon)

	// Login rate limiter (5 attempts per 15-minute window).
	loginRL := middleware.NewLoginRateLimiter(middleware.DefaultMaxAttempts, middleware.DefaultWindow)

	// Determine whether HTTPS will be used so we can set the Secure cookie flag.
	tlsEnabled := a.Config.Web.TLS.CertFile != "" && a.Config.Web.TLS.KeyFile != "" || a.Config.Web.TLS.ACMEEnabled()
	if a.Config.Server.Role == "dev" && !a.Config.Web.PlainHTTP {
		tlsEnabled = true
	}
	if a.Config.Web.PlainHTTP {
		tlsEnabled = false
	}
	// Behind a trusted TLS-terminating proxy, users reach us over HTTPS even
	// though the local connection is plain HTTP: mark cookies Secure.
	if a.Config.Web.BehindTLSProxy {
		tlsEnabled = true
	}

	// Client-certificate login: the CA pool is read once here, so a bad file
	// fails startup (Config.Validate already checked it).
	clientCAPool, err := a.Config.LoadClientCAPool()
	if err != nil {
		return err
	}

	// Auth routes (public).
	authH := handlers.NewAuthHandler(a.Auth, sessionSecret)
	authH.SetClientCertPool(clientCAPool)
	authH.SetProfileLoader(a)
	authH.SetRateLimiter(loginRL)
	authH.SetTLSEnabled(tlsEnabled)
	if a.Mailboxes != nil {
		authH.SetMailboxEnsurer(a.Mailboxes)
	}
	if a.Raft != nil {
		authH.SetRaftApplier(a)
	}
	if a.Preferences != nil {
		authH.SetPreferences(a.Preferences)
	}
	r.Get("/login", authH.LoginPage)
	r.With(middleware.RequireSameOrigin(), loginRL.LoginRateLimit()).Post("/login", authH.Login)
	r.With(middleware.RequireSameOrigin(), loginRL.LoginRateLimit()).Post("/login/certificate", authH.CertificateLogin)
	r.Get("/login/2fa", authH.TwoFactorPage)
	// The 2FA verification endpoint MUST also be rate limited, otherwise the
	// second factor (a 6-digit TOTP) is brute-forceable once the password is known.
	r.With(middleware.RequireSameOrigin(), loginRL.LoginRateLimit()).Post("/login/2fa", authH.TwoFactorVerify)
	r.With(middleware.RequireSameOrigin()).Post("/logout", authH.Logout)

	// Shared brute-force throttle for DAV Basic Auth (CalDAV + CardDAV): a source
	// IP that fails Basic Auth too many times is locked out with HTTP 429.
	davAuthLimiter := authlimit.New(davMaxAuthFailures, davAuthFailWindow)
	var (
		carddavBackend *bongocarddav.Backend
		caldavBackend  *bongocaldav.Backend
	)
	if a.Contacts != nil {
		carddavBackend = bongocarddav.NewBackend(a.Contacts, a.Search, a.logger)
		carddavBackend.SetAddressBooks(a.AddressBooks)
		if a.ACL != nil {
			carddavBackend.SetGrants(a.ACL)
		}
		if a.DomainQuota != nil {
			carddavBackend.SetQuotaChecker(a.DomainQuota)
		}
		carddavBackend.SetStorageGate(a.storageGate())
		a.wireCardDAVDirectory(carddavBackend)
	}
	if a.Events != nil && a.Calendars != nil {
		caldavBackend = bongocaldav.NewBackend(a.Events, a.Calendars, a.logger)
		if a.DomainQuota != nil {
			caldavBackend.SetQuotaChecker(a.DomainQuota)
		}
		caldavBackend.SetStorageGate(a.storageGate())
		if a.ACL != nil {
			caldavBackend.SetGrants(a.ACL)
		}
		if a.Tasks != nil {
			caldavBackend.SetTaskStore(a.Tasks)
		}
		if a.ScheduleInbox != nil {
			caldavBackend.SetScheduleInbox(a.ScheduleInbox)
		}
		a.caldavBackend = caldavBackend
	}
	carddavHandler, caldavHandler := newDAVHandlers(a.Auth, carddavBackend, caldavBackend, davAuthLimiter, a.logger)

	// CardDAV endpoint with basic auth.
	if carddavBackend != nil {
		r.Handle("/carddav/*", observability.DAVMiddleware(observability.ProtocolCardDAV, carddavHandler))
		r.HandleFunc("/.well-known/carddav", davWellKnown("/carddav/"))
	}

	// CalDAV endpoint with basic auth.
	if caldavBackend != nil {
		r.Handle("/caldav/*", observability.DAVMiddleware(observability.ProtocolCalDAV, caldavHandler))
		r.HandleFunc("/.well-known/caldav", davWellKnown("/caldav/"))
	}

	// Published calendar feeds. Public on purpose and read-only: the link's
	// token is the credential. The route sits on r outside every group, so no
	// session, CSRF or locale middleware reads or sets a cookie.
	if a.Events != nil && a.Calendars != nil {
		r.Get("/pub/calendar/{owner}/{calendar}/{token}.ics", handlers.NewCalendarPublishHandler(a.Events, a.Calendars).ServeFeed)
	}

	// Mail-client autoconfiguration (public: clients fetch these before any
	// credentials exist). Advertises the mail hostname + standard ports so
	// Thunderbird/Outlook/Apple Mail can self-configure from an email address.
	// Advertise the ports the listeners really bind (dev substitutes its own),
	// and 465 only when the SMTP server will serve it: the same predicate
	// NewServer uses, evaluated here because the router is built before SMTP
	// starts.
	imapPort, imapsPort, submissionPort, submissionsPort := autoconfigPorts(a.Config)
	autoconfigH := handlers.NewAutoconfigHandler(
		a.Config.SMTP.Hostname,
		imapPort,
		imapsPort,
		submissionPort,
		submissionsPort,
	)
	// Outside dev, only answer for domains this server actually handles, so the
	// endpoint cannot be used as an open autoconfig generator for arbitrary
	// domains. The allowed set is the server's configured mail domain (DKIM
	// domain and the registered domain of the mail hostname) plus any domains
	// explicitly added to the metadata index. The configured domain matters
	// because a single-domain deployment need never add a row to the domains
	// table — mail still flows via the DKIM/hostname config.
	if a.Config.Server.Role != "dev" {
		configured := map[string]bool{}
		if d := strings.ToLower(strings.TrimSpace(a.Config.SMTP.DKIM.Domain)); d != "" {
			configured[d] = true
		}
		if h := strings.ToLower(strings.TrimSpace(a.Config.SMTP.Hostname)); h != "" {
			if reg, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
				configured[strings.ToLower(reg)] = true
			}
		}
		metadata := a.Metadata
		autoconfigH.SetDomainChecker(func(domain string) bool {
			if configured[domain] {
				return true
			}
			if metadata == nil || metadata.System == nil {
				return false
			}
			var one int
			err := metadata.System.DB().QueryRow("SELECT 1 FROM domains WHERE name = ? AND enabled = 1", domain).Scan(&one)
			return err == nil
		})
	}
	// Mozilla autoconfig (Thunderbird): /.well-known/ path and the autoconfig. vhost path.
	r.Get("/.well-known/autoconfig/mail/config-v1.1.xml", autoconfigH.MozillaConfig)
	r.Get("/mail/config-v1.1.xml", autoconfigH.MozillaConfig)
	// Microsoft Autodiscover (Outlook): POST carries the address; GET is a fallback.
	// Register the common path casings since chi matches case-sensitively.
	for _, p := range []string{"/autodiscover/autodiscover.xml", "/Autodiscover/Autodiscover.xml", "/AutoDiscover/AutoDiscover.xml"} {
		r.Post(p, autoconfigH.Autodiscover)
		r.Get(p, autoconfigH.Autodiscover)
	}
	// Apple profile (iOS/macOS Mail): downloadable, unsigned .mobileconfig.
	r.Get("/.well-known/mobileconfig", autoconfigH.AppleMobileconfig)
	// The QR link of Add a device. Registered on the root router, outside the
	// session and CSRF groups, on purpose: the phone has no session, the route
	// reads and sets no cookie (so CSRF has nothing to protect), and the
	// one-time token in the path is the credential. It has its own throttle,
	// with the login limits and the login's client IP, so stale rescans do not
	// count against web login for a household behind one address. GET only: a
	// HEAD gets the router's 405 and consumes nothing.
	if a.AppPasswords != nil && a.DeviceLinks != nil {
		deviceLinkRL := middleware.NewLoginRateLimiter(middleware.DefaultMaxAttempts, middleware.DefaultWindow)
		deviceLinkH := handlers.NewDeviceLinkHandler(a.DeviceLinks, a.AppPasswords, a, autoconfigH.SettingsForHost, deviceLinkRL)
		r.With(deviceLinkRL.LoginRateLimit()).Get("/device-link/{user}/{token}", deviceLinkH.Redeem)
	}

	// The root redirect to the user's start page is in the protected group below.

	// Construct the domain-admin store before the admin group so the gate
	// middleware (RequireAdminOrDomainAdmin) can call AuthorizedDomains. It
	// backs domain ownership, the tenant model, and the tenant isolation gate.
	var domainAdminStoreForAdmin *store.DomainAdminStore
	if a.Store != nil {
		domainAdminStoreForAdmin = store.NewDomainAdminStore(a.Store, a)
	}

	// Admin routes (require auth + global-admin or domain-admin with scope).
	// RequireAdminOrDomainAdmin replaces RequireAdmin: it gates the group and
	// injects an AdminScope into the context for per-handler isolation checks.
	r.Group(func(r chi.Router) {
		r.Use(middleware.RequireAuth(sessionSecret, a.userSessionState))
		// Every cookie-authenticated group is RequireAuth then Require2FA, so
		// the require_2fa policy covers the admin console too.
		r.Use(middleware.Require2FA(a))
		r.Use(middleware.InjectLocale(a))
		r.Use(middleware.RequireAdminOrDomainAdmin(func(userID string, isGlobalAdmin bool) ([]string, error) {
			if domainAdminStoreForAdmin == nil {
				return nil, nil
			}
			return domainAdminStoreForAdmin.AuthorizedDomains(userID, isGlobalAdmin)
		}))
		r.Use(middleware.RequireSameOrigin())
		// Double-submit CSRF token, defence-in-depth on top of same-origin.
		r.Use(middleware.InjectCSRF(sessionSecret))
		r.Use(middleware.RequireCSRF(sessionSecret, a.Config.Server.Role != "dev"))

		adminH := handlers.NewAdminHandler(a.Store, a.Blobs, a.Metadata, a, a.logger)
		if a.QueueStore != nil {
			adminH.SetQueueStore(a.QueueStore)
		}
		if a.Gossip != nil {
			adminH.SetGossip(a.Gossip)
		}
		if a.Raft != nil {
			adminH.SetRaftState(&raftStateAdapter{raft: a.Raft})
		}
		if a.LogSink != nil {
			adminH.SetLogSink(a.LogSink)
		}
		if a.Mailboxes != nil {
			adminH.SetMailboxStore(a.Mailboxes)
		}
		adminH.SetStorageGate(a.storageGate())
		adminH.SetDiskUsage(a.diskUsageSnapshot)
		adminH.SetIndexLag(a.searchIndexLag)
		updateStatus := a.updateCheckStatus()
		adminH.SetUpdateCheck(updateStatus)
		// The calendar handler is built after this group; resolve it per request.
		adminH.SetResourceBookings(func() handlers.ResourceBookings {
			if a.calendarHandler == nil {
				return nil
			}
			return a.calendarHandler
		})
		// Wire the DKIM registry so GenerateDKIMKey can register signers
		// immediately after key generation (registry was created above).
		adminH.SetDKIMRegistry(a.DKIMRegistry)
		adminH.SetSharedInbox(a.ACL, a.Groups)
		adminH.SetSearchManager(a.Search)
		if a.AppPasswords != nil {
			adminH.SetAppPasswords(a.AppPasswords)
		}
		if a.Auth != nil && a.Auth.HasDirectory() {
			adminH.SetDirectory(a.Auth)
		}

		// Wire the catch-all store so SetCatchAll/ClearCatchAll can persist
		// per-domain catch-all configuration via Raft. The resolver reads
		// catch-all directly from Pebble (CatchAllKey) so no separate field
		// on the resolver is required.
		if a.Store != nil {
			adminH.SetCatchAllStore(store.NewCatchAllStore(a.Store, a))
		}

		// Reuse the pre-constructed domain-admin store (same instance as the
		// gate middleware uses) for SetDomainOwner, GrantDomainAdmin, etc.
		if domainAdminStoreForAdmin != nil {
			adminH.SetDomainAdminStore(domainAdminStoreForAdmin)
		}

		// Wire the address store so AddAddress/RemoveAddress can manage
		// per-user address records via Raft.
		if a.AddressStore != nil {
			adminH.SetAddressStore(a.AddressStore)
		}

		// Wire the domain quota store: max-users + storage
		// quota enforcement for admin user creation and the quota set endpoint.
		if a.DomainQuota != nil {
			adminH.SetDomainQuotaStore(a.DomainQuota)
		}

		// Wire the mail hostname so the domain detail page can hint the expected
		// MX value. Fall back to the OS hostname when SMTP.Hostname is unset so
		// the DNS checks still have a non-empty expected target.
		mailHost := strings.ToLower(strings.TrimSpace(a.Config.SMTP.Hostname))
		if mailHost == "" {
			if h, err := os.Hostname(); err == nil {
				mailHost = strings.ToLower(strings.TrimSpace(h))
			}
		}
		adminH.SetMailHostname(mailHost)
		_, _, _, submissionsAdvertised := autoconfigPorts(a.Config)
		adminH.SetSubmissionsEnabled(submissionsAdvertised != 0)
		adminH.SetGlobalSendLimits(a.Config.SMTP.Limits.OutboundMessagesPerMinute,
			a.Config.SMTP.Limits.OutboundRecipientsPerHour, a.Config.SMTP.Limits.MaxRecipients)
		adminH.SetACMEStatus(a.acmeStatusReader())
		adminH.SetServiceOverview(a.Config, a)
		adminH.SetAgentLister(a)
		if a.Exports != nil {
			adminH.SetExports(a.Exports)
		}

		r.Get("/admin", adminH.Dashboard)
		r.Get("/admin/users", adminH.ListUsers)
		r.Get("/admin/users/new", adminH.NewUserForm)
		r.Post("/admin/users", adminH.CreateUser)
		r.Get("/admin/resources/new", adminH.NewResourceForm)
		r.Get("/admin/shared-inboxes/new", adminH.NewSharedInboxForm)
		r.Post("/admin/users/{userID}/members", adminH.AddSharedMember)
		r.Post("/admin/users/{userID}/members/remove", adminH.RemoveSharedMember)
		r.Get("/admin/users/{userID}", adminH.ShowUser)
		r.Post("/admin/users/{userID}", adminH.UpdateUser)
		r.Post("/admin/users/{userID}/features", adminH.UpdateUserFeatures)
		r.Post("/admin/users/{userID}/toggle-disabled", adminH.ToggleDisabled)
		r.Post("/admin/users/{userID}/reset-password", adminH.ResetPassword)
		r.Post("/admin/users/{userID}/reset-2fa", adminH.ResetTwoFactor)
		r.Post("/admin/users/{userID}/app-passwords/revoke", adminH.RevokeAllAppPasswords)
		r.Get("/admin/users/{userID}/bookings", adminH.ResourceBookings)
		r.Post("/admin/users/{userID}/bookings/{guid}/cancel", adminH.CancelResourceBooking)
		r.Post("/admin/users/{userID}/delete", adminH.DeleteUser)
		r.Post("/admin/users/{userID}/export", adminH.StartUserExport)
		r.Get("/admin/users/{userID}/exports/{eid}/download", adminH.DownloadUserExport)
		r.Post("/admin/users/{userID}/addresses", adminH.AddAddress)
		r.Post("/admin/users/{userID}/addresses/delete", adminH.RemoveAddress)
		r.Post("/admin/users/{userID}/addresses/grant-send", adminH.GrantSend)
		r.Get("/admin/domains", adminH.ListDomains)
		r.Post("/admin/domains", adminH.CreateDomain)
		r.Get("/admin/domains/{domain}", adminH.ShowDomain)
		r.Get("/admin/domains/{domain}/dns.zone", adminH.DownloadDNSZone)
		r.Post("/admin/domains/{domain}/toggle", adminH.ToggleDomain)
		r.Post("/admin/domains/{domain}/delete", adminH.DeleteDomain)
		r.Post("/admin/domains/{domain}/dkim/generate", adminH.GenerateDKIMKey)
		r.Post("/admin/domains/{domain}/catchall", adminH.SetCatchAll)
		r.Post("/admin/domains/{domain}/catchall/delete", adminH.ClearCatchAll)
		r.Post("/admin/domains/{domain}/owner", adminH.SetDomainOwner)
		r.Post("/admin/domains/{domain}/admins", adminH.GrantDomainAdmin)
		r.Post("/admin/domains/{domain}/admins/revoke", adminH.RevokeDomainAdmin)
		r.Post("/admin/domains/{domain}/quota", adminH.SetDomainQuota)
		if a.AttachmentPolicy != nil && a.Store != nil {
			attH := handlers.NewAdminAttachmentsHandler(a.AttachmentPolicy, a.Store, a.logger)
			r.Get("/admin/domains/{domain}/attachments", attH.Show)
			r.Post("/admin/domains/{domain}/attachments", attH.Save)
		}
		if a.JournalStore != nil && a.Store != nil && a.AddressStore != nil {
			journalH := handlers.NewAdminJournalHandler(a.JournalStore, a.Store, a.AddressStore, a.logger)
			r.Get("/admin/domains/{domain}/journal", journalH.Show)
			r.Post("/admin/domains/{domain}/journal", journalH.Save)
			adminH.SetJournalStore(a.JournalStore)
		}
		if a.Disclaimers != nil && a.Store != nil {
			discH := handlers.NewAdminDisclaimerHandler(a.Disclaimers, a.Store, a.logger)
			r.Get("/admin/domains/{domain}/disclaimer", discH.Show)
			r.Post("/admin/domains/{domain}/disclaimer", discH.Save)
		}
		r.Get("/admin/aliases", adminH.ListAliases)
		r.Post("/admin/aliases", adminH.CreateAlias)
		r.Post("/admin/aliases/{address}/delete", adminH.DeleteAlias)
		if a.Groups != nil {
			groupsH := handlers.NewAdminGroupsHandler(a.Groups, a.Store, a.Metadata, a.logger)
			r.Get("/admin/groups", groupsH.List)
			r.Get("/admin/groups/new", groupsH.NewForm)
			r.Post("/admin/groups", groupsH.Create)
			r.Get("/admin/groups/{id}", groupsH.EditForm)
			r.Post("/admin/groups/{id}", groupsH.Update)
			r.Post("/admin/groups/{id}/delete", groupsH.Delete)
		}
		r.Get("/admin/queue", adminH.QueueDashboard)
		r.Post("/admin/queue/{id}/retry", adminH.RetryMessage)
		r.Post("/admin/queue/{id}/drop", adminH.DropMessage)
		r.Post("/admin/queue/flush", adminH.FlushQueue)
		r.Get("/admin/cluster", adminH.ClusterOverview)
		r.Get("/admin/services", adminH.ServicesOverview)
		r.Get("/admin/logs", adminH.LogViewer)
		r.Get("/admin/logs/stream", adminH.LogStream)
		r.Get("/admin/version", handlers.NewVersionHandler(updateStatus).ServeHTTP)
		r.Post("/admin/settings/require-2fa", adminH.ToggleRequire2FA)
		// The settings pages go through the getter, so they never see a
		// service that was nil when the router was built.
		settingsH := handlers.NewAdminSettingsHandler(func() handlers.SettingsEditor { return a.SettingsService() }, a.logger)
		r.Get("/admin/settings", settingsH.Index)
		for _, area := range store.SettingsAreas {
			r.Get("/admin/settings/"+area, settingsH.Show(area))
			r.Post("/admin/settings/"+area, settingsH.Save(area))
		}
	})

	// Quarantine admin routes are registered later (after spool init) via
	// registerQuarantineRoutes, because a.Spool is not available yet here.

	// Protected routes.
	r.Group(func(r chi.Router) {
		r.Use(middleware.RequireAuth(sessionSecret, a.userSessionState))
		r.Use(middleware.Require2FA(a))
		r.Use(middleware.InjectLocale(a))
		r.Use(middleware.RequireSameOrigin())
		// Double-submit CSRF token, defence-in-depth on top of same-origin.
		r.Use(middleware.InjectCSRF(sessionSecret))
		r.Use(middleware.RequireCSRF(sessionSecret, a.Config.Server.Role != "dev"))
		// The sidebar's "Shared with me" section is loaded lazily, per request.
		if a.ACL != nil && a.Mailboxes != nil {
			r.Use(handlers.SharedMailSidebar(a.ACL, a.Mailboxes))
		}

		// Root: the start_page preference decides between the summary page
		// and the inbox. Visitors who are not signed in are sent to /login by
		// RequireAuth.
		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			var prefs *bongov1.UserPreferences
			if a.Preferences != nil {
				userID, _ := middleware.UserFromContext(r.Context())
				prefs = a.Preferences.Get(userID)
			}
			http.Redirect(w, r, store.StartPath(prefs), http.StatusSeeOther)
		})

		// Security settings (TOTP, password change).
		securityH := handlers.NewSecurityHandler(a, a, a.Auth, sessionSecret)
		securityH.SetTLSEnabled(tlsEnabled)
		securityH.SetRateLimiter(loginRL)
		securityH.SetPasswordVerifier(a.Auth)
		securityH.SetClientCertPool(clientCAPool)
		if a.AppPasswords != nil {
			securityH.SetAppPasswords(a.AppPasswords)
		}
		securityH.SetClientSettings(autoconfigH.ClientSettings)
		if a.DeviceLinks != nil {
			securityH.SetDeviceLinks(a.DeviceLinks)
		}
		r.Get("/settings/security", securityH.SecuritySettings)
		r.Post("/settings/security/totp/setup", securityH.SetupTOTP)
		r.Post("/settings/security/totp/confirm", securityH.ConfirmTOTP)
		r.Post("/settings/security/totp/disable", securityH.DisableTOTP)
		r.Post("/settings/security/password", securityH.ChangePassword)
		r.Post("/settings/security/client-certs", securityH.AddClientCert)
		r.Post("/settings/security/client-certs/remove", securityH.RemoveClientCert)
		r.Post("/settings/security/app-passwords", securityH.CreateAppPassword)
		r.Post("/settings/security/app-passwords/revoke", securityH.RevokeAppPassword)
		r.Get("/settings/security/devices", securityH.AddDevice)
		r.Post("/settings/security/devices", securityH.CreateDevice)
		r.Get("/settings/security/devices/link", securityH.DeviceLinkStatus)
		r.Post("/settings/security/require-app-passwords/on", securityH.RequireAppPasswordsOn)
		r.Post("/settings/security/require-app-passwords/off", securityH.RequireAppPasswordsOff)

		var mailH *handlers.MailHandler
		if a.Mailboxes != nil {
			mailH = handlers.NewMailHandler(a.Store, a.Blobs, a.Mailboxes, a.logger)
			a.mailHandler = mailH
			mailH.SetApplier(a)
			mailH.SetNamespacePrefixes(a.Config.IMAP.OtherUsersPrefix, a.Config.IMAP.SharedPrefix)
			if a.DomainQuota != nil {
				mailH.SetQuotaChecker(a.DomainQuota)
			}
			if a.Threads != nil {
				mailH.SetThreadStore(a.Threads)
			}
			if a.Preferences != nil {
				mailH.SetPreferences(a.Preferences)
			}
			if a.Contacts != nil {
				mailH.SetContacts(a.Contacts)
			}
			mailH.SetSpamReporter(a.spamReporter())
			// One-click unsubscribe: the safe client keeps its default options
			// (no private networks) because the URL comes from any sender.
			// The limiter is in memory, so the budget is per node.
			a.oneClickClient = netx.NewClient(netx.Options{})
			mailH.SetUnsubscribe(a.oneClickClient, func(ctx context.Context, raw []byte) bool {
				return unsubscribe.VerifyOneClick(ctx, raw, nil)
			}, mail.NewRateLimiter(handlers.UnsubscribesPerHour))
			mailH.SetSpamThreshold(a.spamTagThreshold)
			if a.Metadata != nil {
				mailH.SetMetadata(a.Metadata)
			}
			if a.Search != nil {
				mailH.SetSearch(a.Search)
			}
			mailH.SetTagStore(store.NewTagStore(a.Store, a))
			if a.ACL != nil {
				mailH.SetACL(a.ACL)
				// Shared folders have their own tree, outside /mail/{mailbox}, so
				// a folder named "shared" stays reachable. Every handler resolves
				// the grant on every request.
				r.Get("/shared/mail/{owner}/{folder}", mailH.SharedList)
				r.Get("/shared/mail/{owner}/{folder}/{uid}", mailH.SharedShow)
				r.Get("/shared/mail/{owner}/{folder}/{uid}/attachment/{idx}", mailH.SharedAttachment)
				r.Get("/shared/mail/{owner}/{folder}/{uid}/source", mailH.SharedSource)
				r.Get("/shared/mail/{owner}/{folder}/{uid}/export", mailH.SharedExport)
				r.Post("/shared/mail/{owner}/{folder}/{uid}/flags", mailH.SharedFlags)
				r.Post("/shared/mail/{owner}/{folder}/{uid}/delete", mailH.SharedDelete)
			}
			r.Get("/mail/tag/{name}", mailH.ListTagMessages)
			r.Post("/mail/tag/{name}/bulk", mailH.BulkTagView)
			// Header-based views live under /mail/view/ and are registered
			// before /mail/{mailbox}. Only multi-segment paths are static:
			// /mail/view and /mail/view/bulk stay free for a folder called
			// "view", and a folder called "to-me" or "lists" is an ordinary
			// /mail/{mailbox}.
			r.Get("/mail/view/to-me", mailH.ListToMe)
			r.Get("/mail/view/from-contacts", mailH.ListFromContacts)
			r.Get("/mail/view/lists", mailH.ListMailingLists)
			// Before /mail/view/lists/{listID}: the newest message of a list
			// supplies its unsubscribe control.
			r.Get("/mail/view/lists/{listID}/unsubscribe", mailH.ListUnsubscribe)
			r.Get("/mail/view/lists/{listID}", mailH.ListMailingList)
			r.Post("/mail/view/to-me/bulk", mailH.BulkToMe)
			r.Post("/mail/view/from-contacts/bulk", mailH.BulkFromContacts)
			r.Post("/mail/view/lists/{listID}/bulk", mailH.BulkMailingList)
			r.Get("/api/mail/unread-counts", mailH.UnreadCounts)
			r.Get("/api/mail/{mailbox}/{uid}/row", mailH.LiveMessageRow)
			r.Get("/mail/{mailbox}", mailH.ListMessages)
			r.Get("/mail/{mailbox}/thread/{rootGUID}", mailH.ShowThread)
			r.Post("/mail/{mailbox}/bulk", mailH.BulkAction)
			r.Post("/mail/{mailbox}/empty-trash", mailH.EmptyTrash)
			r.Post("/mail/bulk/tags", mailH.BulkTagAction)
			r.Get("/mail/{mailbox}/{uid}/export", mailH.ExportEML)
			r.Get("/mail/{mailbox}/{uid}/source", mailH.ViewSource)
			r.Get("/mail/{mailbox}/{uid}/attachment/{idx}", mailH.ServeAttachment)
			// The user's answer to an iMIP invitation in the message: CSRF
			// protected like the other cookie-authenticated POSTs above, and
			// a write like event create, so it stops when storage is low.
			r.With(refuseLowStorage).Post("/mail/{mailbox}/{uid}/invitation", mailH.AnswerInvitation)
			r.Get("/mail/{mailbox}/{uid}", mailH.ShowMessage)
			r.Get("/mail/blob/{hash}", mailH.ServeBlob)
			r.Post("/mail/{mailbox}/{uid}/flags", mailH.ToggleFlags)
			r.Post("/mail/{mailbox}/{uid}/move", mailH.MoveMessage)
			r.Post("/mail/{mailbox}/{uid}/archive", mailH.ArchiveMessage)
			r.Post("/mail/{mailbox}/{uid}/unarchive", mailH.UnarchiveMessage)
			r.Post("/mail/{mailbox}/{uid}/spam", mailH.MarkSpam)
			r.Post("/mail/{mailbox}/{uid}/not-spam", mailH.MarkNotSpam)
			r.Post("/mail/{mailbox}/{uid}/delete", mailH.DeleteMessage)
			// One-click unsubscribe: CSRF protected, owner only, rate limited.
			r.Post("/mail/{mailbox}/{uid}/unsubscribe", mailH.Unsubscribe)
			r.Post("/mail/{mailbox}/{uid}/tags", mailH.UpdateMessageTags)
			r.Get("/import", mailH.ImportPage)
			r.With(refuseLowStorage).Post("/import", mailH.ImportMbox)

			scanH := handlers.NewScanHandler(a.Store, a.Blobs, a.Mailboxes, a, a.logger)
			r.Post("/api/mailbox/{mailbox}/scan", scanH.StartScan)
			r.Get("/api/mailbox/{mailbox}/scan/progress", scanH.ScanProgress)
			r.Delete("/api/mailbox/{mailbox}/scan", scanH.CancelScan)
		}

		if a.Mailboxes != nil {
			composeH := handlers.NewComposeHandler(a.Store, a.Blobs, a.Mailboxes, a.Search, a, a.logger)
			// Attachment dedup for sent mail / drafts: store a skeleton
			// + deduplicated attachment blobs; the queue reconstructs byte-exact
			// before relaying.
			composeH.SetAttachmentDedup(int(a.Config.Storage.AttachmentDedupMinBytes()))
			if a.DomainQuota != nil {
				composeH.SetQuotaChecker(a.DomainQuota)
			}
			if a.QueueStore != nil {
				composeH.SetQueueStore(a.QueueStore)
			}
			if a.RateLimiter != nil {
				composeH.SetRateLimiter(a.RateLimiter)
			}
			a.wireComposeLimits(composeH)
			a.wireComposeDirectory(composeH)
			if a.Journaler != nil {
				composeH.SetJournaler(a.Journaler)
			}
			a.composeHandler = composeH
			if a.Preferences != nil {
				composeH.SetPreferences(a.Preferences)
			}
			// Unified resolver: same instance as the inbound SMTP path so
			// local-send and inbound delivery agree on address→user mapping.
			composeH.SetLocalResolver(sharedResolver)
			// Address store for From picker and server-side send-as enforcement.
			if a.AddressStore != nil {
				composeH.SetAddressStore(a.AddressStore)
				composeH.SetACLStore(a.ACL)
			}
			r.Get("/compose", composeH.NewMessage)
			r.Get("/compose/reply/{mailbox}/{uid}", composeH.Reply)
			// POST carries the quick reply text from the message view.
			r.Post("/compose/reply/{mailbox}/{uid}", composeH.Reply)
			// GET only: the list address is derived server side from the message.
			r.Get("/compose/reply-list/{mailbox}/{uid}", composeH.ReplyList)
			// GET only: the mailto: URI is read from the stored message.
			composeH.SetSpamThreshold(a.spamTagThreshold)
			r.Get("/compose/unsubscribe/{mailbox}/{uid}", composeH.UnsubscribeMailto)
			r.Get("/compose/forward/{mailbox}/{uid}", composeH.Forward)
			r.Get("/compose/draft/{mailbox}/{uid}", composeH.EditDraft)
			r.With(refuseLowStorage).Post("/compose/send", composeH.Send)
			r.With(refuseLowStorage).Post("/compose/draft", composeH.SaveDraft)
			r.Get("/api/gal", composeH.GALSearch)
			if a.Contacts != nil {
				composeH.SetContacts(a.Contacts)
				r.Get("/api/contact-groups/{guid}/addresses", composeH.ContactGroupAddresses)
			}
		}

		if a.Search != nil {
			searchH := handlers.NewSearchHandler(a.Store, a.Mailboxes, a.Search)
			searchH.SetTagStore(store.NewTagStore(a.Store, a))
			if mailH != nil {
				// The conversations view is the mail handler's list, so it
				// groups threads and acts on real mailboxes.
				searchH.SetParticipantHandler(mailH.ListParticipants)
				mailH.SetSearchHandler(searchH)
				r.Post("/search/bulk", mailH.BulkSearch)
			}
			r.Get("/search", searchH.Search)
		}

		if a.Notifier != nil {
			sseH := handlers.NewSSEHandler(a.Notifier, a.Store, a.Mailboxes)
			r.Get("/events", sseH.Events)
		}

		var contactsH *handlers.ContactsHandler
		if a.Contacts != nil {
			contactsH = handlers.NewContactsHandler(a.Contacts, a.Search)
			contactsH.SetAddressBooks(a.AddressBooks)
			contactsH.SetACL(a.ACL)
			if a.DomainQuota != nil {
				contactsH.SetQuotaChecker(a.DomainQuota)
			}
			r.Get("/contacts", contactsH.ListContacts)
			r.Post("/contacts", contactsH.CreateContact)
			r.Get("/contacts/export", contactsH.ExportContacts)
			r.With(refuseLowStorage).Post("/contacts/import", contactsH.ImportContacts)
			r.Post("/contacts/quick-add", contactsH.QuickAddContact)
			r.Post("/contacts/books", contactsH.CreateAddressBook)
			r.Post("/contacts/books/{id}/rename", contactsH.RenameAddressBook)
			r.Post("/contacts/books/{id}/delete", contactsH.DeleteAddressBook)
			r.Post("/contacts/groups", contactsH.CreateContactGroup)
			r.Post("/contacts/groups/{guid}/rename", contactsH.RenameContactGroup)
			r.Post("/contacts/groups/{guid}/delete", contactsH.DeleteContactGroup)
			r.Post("/contacts/groups/{guid}/members/remove", contactsH.RemoveContactGroupMember)
			r.Post("/contacts/{guid}/add-to-group", contactsH.AddToContactGroup)
			r.Post("/contacts/{guid}/self", contactsH.MarkSelf)
			r.Post("/contacts/{guid}/self/clear", contactsH.ClearSelf)
			if a.ACL != nil && a.AddressBooks != nil {
				// Shared books have their own tree, outside /contacts/{guid}, so a
				// contact whose guid is "shared" stays reachable. Every handler
				// resolves the grant on every request.
				r.Get("/shared/contacts/{owner}/{book}", contactsH.SharedList)
				r.Get("/shared/contacts/{owner}/{book}/{guid}", contactsH.SharedShow)
			}
			r.Get("/contacts/{guid}", contactsH.ShowContact)
			r.Get("/contacts/{guid}/detail", contactsH.ShowContactDetail)
			r.Post("/contacts/{guid}", contactsH.UpdateContact)
			r.Delete("/contacts/{guid}", contactsH.DeleteContact)
		}

		if a.Events != nil && a.Calendars != nil {
			calendarH := handlers.NewCalendarHandler(a.Events, a.Calendars, a.Search)
			if a.DomainQuota != nil {
				calendarH.SetQuotaChecker(a.DomainQuota)
			}
			calendarH.SetShareResolver(sharedResolver)
			calendarH.SetACL(a.ACL)
			if a.Groups != nil {
				calendarH.SetGroups(a.Groups)
			}
			if a.Mailboxes != nil {
				calendarH.SetMailboxes(a.Mailboxes)
			}
			if a.AddressBooks != nil {
				calendarH.SetAddressBooks(a.AddressBooks)
			}
			calendarH.SetProfiles(a.Store)
			if a.Preferences != nil {
				calendarH.SetLocaleSource(a.Preferences)
			}
			// Invitations go out through the compose delivery path. The guard
			// keeps a nil *ComposeHandler (no Mailboxes) from becoming a
			// non-nil interface.
			if a.composeHandler != nil {
				calendarH.SetInviteSender(a.composeHandler)
				// Share invitation emails are built and delivered by a
				// background worker (started in Run), off the request path.
				var prefs interface {
					Get(string) *bongov1.UserPreferences
				}
				if a.Preferences != nil {
					prefs = a.Preferences
				}
				a.shareInviter = handlers.NewShareInviter(a.composeHandler, prefs, a.logger)
				calendarH.SetShareInviter(a.shareInviter)
				a.reminderMailer = handlers.NewReminderMailer(a.composeHandler, prefs, a.logger)
			}
			if a.AddressStore != nil {
				calendarH.SetAddressStore(a.AddressStore)
			}
			if a.Preferences != nil {
				calendarH.SetZoneSource(a.Preferences)
			}
			if a.Tasks != nil {
				calendarH.SetTaskStore(a.Tasks)
			}
			// The delivery stage stamps Authentication-Results under this
			// authserv-id; the invitation card reads the DMARC verdict from it.
			calendarH.SetAuthservID(a.Config.SMTP.Hostname)
			if mailH != nil {
				mailH.SetInvitations(calendarH)
			}
			a.wireCalendarShareLimiter(calendarH)
			if a.ACL != nil && a.Mailboxes != nil {
				// The folder form draws on the calendar handler's share limiter,
				// so the web calendar, this form and IMAP SETACL share one budget.
				folderH := handlers.NewFolderShareHandler(a.ACL, a.Mailboxes)
				folderH.SetShareResolver(sharedResolver)
				folderH.SetShareLimiter(calendarH.ShareLimiter())
				folderH.SetShareInviter(a.shareInviter)
				folderH.SetAuthservID(a.Config.SMTP.Hostname)
				folderH.SetNamespacePrefixes(a.Config.IMAP.OtherUsersPrefix, a.Config.IMAP.SharedPrefix)
				if a.Groups != nil {
					folderH.SetGroups(a.Groups)
				}
				r.Get("/settings/folders", folderH.ShowFolders)
				r.Post("/settings/folders/create", folderH.CreateFolder)
				r.Post("/settings/folders/rename", folderH.RenameFolder)
				r.Get("/settings/folders/delete", folderH.ShowDeleteFolder)
				r.Post("/settings/folders/delete", folderH.DeleteFolder)
				r.Post("/settings/folders/share", folderH.ShareFolder)
				r.Post("/settings/folders/unshare", folderH.UnshareFolder)
			}
			if a.ACL != nil && a.AddressBooks != nil && contactsH != nil {
				// The book form draws on the same share limiter as the calendar and
				// folder forms and IMAP SETACL: one budget, so the account oracle
				// is not multiplied.
				bookH := handlers.NewBookShareHandler(a.ACL, a.AddressBooks)
				bookH.SetContacts(contactsH)
				bookH.SetShareResolver(sharedResolver)
				bookH.SetShareLimiter(calendarH.ShareLimiter())
				bookH.SetShareInviter(a.shareInviter)
				bookH.SetAuthservID(a.Config.SMTP.Hostname)
				if a.Groups != nil {
					bookH.SetGroups(a.Groups)
				}
				r.Get("/contacts/books/{id}/sharing", bookH.ShowSharing)
				r.Post("/contacts/books/{id}/share", bookH.ShareBook)
				r.Post("/contacts/books/{id}/unshare", bookH.UnshareBook)
			}
			a.wireCalendarFreeBusyLimiter(calendarH)
			a.calendarHandler = calendarH
			// CalDAV implicit scheduling sends through the calendar handler's
			// invitation path, so it needs a sender: without one the server
			// advertises no scheduling and clients keep sending iMIP themselves.
			if caldavBackend != nil && a.composeHandler != nil {
				var prefs interface {
					Get(string) *bongov1.UserPreferences
				}
				if a.Preferences != nil {
					prefs = a.Preferences
				}
				caldavBackend.SetScheduler(handlers.NewCalDAVScheduler(calendarH, prefs, a.ACL))
			}
			r.Get("/calendar", calendarH.CalendarIndex)
			r.Post("/calendar", calendarH.CreateCalendar)
			r.Get("/calendar/mini", calendarH.MiniCalendar)
			r.Get("/calendar/agenda", calendarH.AgendaView)
			r.Get("/calendar/settings", calendarH.CalendarSettings)
			r.Get("/calendar/{year}/{month}", calendarH.MonthView)
			r.Get("/calendar/event/new", calendarH.NewEvent)
			r.Post("/calendar/event", calendarH.CreateEvent)
			r.Get("/calendar/event/{guid}", calendarH.ShowEvent)
			r.Post("/calendar/event/{guid}", calendarH.UpdateEvent)
			r.Delete("/calendar/event/{guid}", calendarH.DeleteEvent)
			r.Get("/calendar/week/{year}/{week}", calendarH.WeekView)
			r.Get("/calendar/day/{year}/{month}/{day}", calendarH.DayView)
			r.Post("/calendar/event/{guid}/reschedule", calendarH.RescheduleEvent)
			r.Put("/calendar/{calendarID}", calendarH.UpdateCalendar)
			r.Delete("/calendar/{calendarID}", calendarH.DeleteCalendar)
			r.Post("/calendar/{calendarID}/share", calendarH.ShareCalendar)
			r.Post("/calendar/{calendarID}/unshare", calendarH.UnshareCalendar)
			// The shares page is general now; the old path stays for links in
			// mails already sent, and the old POST paths for a page left open
			// across an upgrade.
			r.Get("/shares", calendarH.ShareInvitations)
			r.Post("/shares/accept", calendarH.AcceptShare)
			r.Post("/shares/decline", calendarH.DeclineShare)
			r.Post("/shares/leave", calendarH.LeaveShare)
			r.Get("/calendar/shares", handlers.SharesRedirect)
			r.Post("/calendar/shares/accept", calendarH.AcceptShare)
			r.Post("/calendar/shares/decline", calendarH.DeclineShare)
			r.Post("/calendar/shares/leave", calendarH.LeaveShare)
			r.Post("/calendar/{calendarID}/publish/send", calendarH.SendPublicLink)
			r.Post("/calendar/{calendarID}/publish", calendarH.PublishCalendar)
			r.Post("/calendar/{calendarID}/publish/regenerate", calendarH.RegeneratePublish)
			r.Post("/calendar/{calendarID}/publish/password", calendarH.SetPublishPassword)
			r.Post("/calendar/{calendarID}/unpublish", calendarH.UnpublishCalendar)
			r.Post("/calendar/subscribe", calendarH.SubscribeCalendar)
			r.Post("/calendar/{calendarID}/unsubscribe", calendarH.UnsubscribeCalendar)
			r.Get("/calendar/freebusy", calendarH.FreeBusy)
			r.Get("/calendar/export", calendarH.ExportCalendar)
			r.With(refuseLowStorage).Post("/calendar/import", calendarH.ImportCalendar)
			r.Get("/calendar/search", calendarH.SearchEvents)
		}

		// Summary page. Each section has its own source and an absent one
		// shows its empty state.
		summaryH := handlers.NewSummaryHandler(a.logger)
		summaryH.SetSidebar(a.Mailboxes, store.NewTagStore(a.Store, a))
		if a.Mailboxes != nil {
			var zone func(string) *time.Location
			if a.Preferences != nil {
				zone = a.Preferences.Location
			}
			if a.Metadata != nil {
				summaryH.SetMailSource(handlers.NewMailSummary(a.Mailboxes, a.Metadata, a.Store, zone))
			} else {
				summaryH.SetMailSource(handlers.NewMailSummary(a.Mailboxes, nil, a.Store, zone))
			}
		}
		if a.calendarHandler != nil {
			cs := handlers.NewCalendarSummary(a.calendarHandler, a.Mailboxes, a.Store)
			if a.ScheduleInbox != nil {
				cs.SetScheduleInbox(a.ScheduleInbox)
			}
			summaryH.SetInvitations(cs)
			summaryH.SetUpcoming(cs)
		}
		r.Get("/summary", summaryH.Summary)

		if a.Tasks != nil && a.Calendars != nil {
			tasksH := handlers.NewTasksHandler(a.Tasks, a.Calendars)
			if a.ACL != nil {
				tasksH.SetACL(a.ACL)
			}
			if a.DomainQuota != nil {
				tasksH.SetQuotaChecker(a.DomainQuota)
			}
			if a.Preferences != nil {
				tasksH.SetZoneSource(a.Preferences)
			}
			r.Get("/tasks", tasksH.List)
			r.With(refuseLowStorage).Post("/tasks", tasksH.Create)
			r.Get("/tasks/{guid}", tasksH.Edit)
			r.Post("/tasks/{guid}", tasksH.Update)
			r.Post("/tasks/{guid}/complete", tasksH.Complete)
			r.Post("/tasks/{guid}/reopen", tasksH.Reopen)
			r.Post("/tasks/{guid}/delete", tasksH.Delete)
		}

		// Forwarding-target verification, shared by the settings page and the
		// rules editor. Hosted targets resolve through the same resolver the
		// deliver stage uses, so both agree on what needs verifying.
		var fwdVerifier *handlers.ForwardVerifier
		if ft := a.forwardTargetStore(); ft != nil {
			fwdVerifier = handlers.NewForwardVerifier(ft, a.hostedForwardTarget(sharedResolver), a.logger)
			if a.Blobs != nil && a.QueueStore != nil {
				fwdVerifier.SetMailer(a.Blobs, a.QueueStore)
			}
			fwdVerifier.SetLimiter(mail.NewRateLimiter(a.Config.Pipeline.ForwardVerifyMaxPerHour))
			fwdGate := r.With(middleware.RequireFeature(store.FeatureForwarding))
			fwdGate.Post("/settings/forwarding/request", fwdVerifier.Request)
			fwdGate.Post("/settings/forwarding/verify", fwdVerifier.Submit)
		}

		if a.Preferences != nil {
			prefH := handlers.NewPreferencesHandler(a.Preferences)
			prefH.SetForwardVerifier(fwdVerifier)
			r.Get("/settings", prefH.ShowSettings)
			r.Post("/settings", prefH.SaveSettings)
			r.Get("/api/user-prefs", prefH.UserPrefsJSON)

			// Vacation reply settings. Disabling deletes the reply tracking
			// records through Raft, which needs the store.
			vacationH := handlers.NewVacationHandler(a.Preferences, a.Store, a, a.logger)
			vacationGate := r.With(middleware.RequireFeature(store.FeatureVacation))
			vacationGate.Get("/settings/vacation", vacationH.Show)
			vacationGate.Post("/settings/vacation", vacationH.Save)
		}

		// Remote POP3 and IMAP accounts. Without the credentials key the page
		// lists and deletes only; the handler answers 503 to the other writes.
		if a.Fetch != nil {
			fetchH := handlers.NewFetchHandler(a.Fetch, a.logger)
			fetchH.SetKeyring(a.FetchKeyring)
			if a.fetchClient != nil {
				fetchH.SetTester(a.fetchClient)
			}
			fetchH.SetLimiters(mail.NewRateLimiter(10), mail.NewRateLimiter(120))
			fetchH.Register(r)
		}

		// Whole-account export (node-local files; see internal/export).
		if a.Exports != nil {
			handlers.NewExportHandler(a.Exports, a.logger).Register(r)
		}

		if a.Rules != nil && a.Mailboxes != nil {
			rulesH := handlers.NewRulesHandler(a.Rules, a.Mailboxes, a.Store, a.Blobs)
			rulesH.SetForwardVerifier(fwdVerifier)
			if mailH != nil {
				rulesH.SetMessageTagger(mailH)
			}
			rulesGate := r.With(middleware.RequireFeature(store.FeatureRules))
			rulesGate.Get("/settings/rules", rulesH.ListRules)
			rulesGate.Get("/settings/rules/new", rulesH.NewRule)
			rulesGate.Post("/settings/rules", rulesH.CreateRule)
			rulesGate.Post("/settings/rules/reorder", rulesH.ReorderRules)
			rulesGate.Get("/settings/rules/{id}", rulesH.EditRule)
			rulesGate.Post("/settings/rules/{id}", rulesH.UpdateRule)
			rulesGate.Delete("/settings/rules/{id}", rulesH.DeleteRule)
			rulesGate.Post("/settings/rules/{id}/run", rulesH.RunRule)
		}

		if a.Store != nil {
			tagsH := handlers.NewTagsHandler(store.NewTagStore(a.Store, a), a.Store, a)
			r.Get("/settings/tags", tagsH.ShowTagSettings)
			r.Get("/api/tags", tagsH.ListTags)
			r.Post("/api/tags", tagsH.CreateTag)
			r.Put("/api/tags/{name}", tagsH.UpdateTag)
			r.Delete("/api/tags/{name}", tagsH.DeleteTag)
		}

		// Self-serve send-as address verification.
		// Requires the address store and verify store; degrades gracefully on
		// edge/agent nodes where neither may be available.
		if a.AddressStore != nil && a.Store != nil {
			addrVerifyH := handlers.NewAddressVerifyHandler(a.logger)
			addrVerifyH.SetAddressStore(a.AddressStore)
			addrVerifyH.SetOwnershipStores(a.Store, a.Metadata, a)
			addrVerifyH.SetVerifyStore(store.NewAddressVerifyStore(a.Store, a))
			a.wireAddressVerifyLimiter(addrVerifyH)
			a.addrVerifyHandler = addrVerifyH
			if a.Blobs != nil {
				addrVerifyH.SetBlobStore(a.Blobs)
			}
			if a.QueueStore != nil {
				addrVerifyH.SetQueueStore(a.QueueStore)
			}
			r.Get("/settings/addresses", addrVerifyH.ShowAddresses)
			r.Post("/settings/addresses", addrVerifyH.AddSendAsAddress)
			r.Post("/settings/addresses/{address}/verify-request", addrVerifyH.RequestVerification)
			r.Post("/settings/addresses/{address}/verify-submit", addrVerifyH.SubmitCode)
		}
	})

	port := a.Config.Web.ListenPort(a.Config.Server.Role == "dev")

	addr := net.JoinHostPort(a.Config.Server.BindAddr, strconv.Itoa(port))
	a.httpServer = newHTTPServer(addr, r, a.logger)

	// Configure TLS for the web server (skip when plain_http is enabled).
	webTLSCfg, err := a.webTLSConfig()
	if err != nil {
		return err
	}

	if webTLSCfg != nil {
		// Ask browsers for a client certificate (never require one). Set on
		// the config the web listener owns only: the peer and redirect
		// listeners build their own.
		if clientCAPool != nil {
			handlers.ApplyClientCertTLS(webTLSCfg, clientCAPool)
		}
		a.httpServer.TLSConfig = webTLSCfg
	}

	// Wait for Raft leadership in dev mode (single-node, should be immediate).
	if a.Raft != nil {
		leaderAddr, err := a.Raft.WaitForLeader(10 * time.Second)
		if err != nil {
			return fmt.Errorf("waiting for raft leader: %w", err)
		}
		a.logger.Info("raft: leadership acquired", "leader", string(leaderAddr))
	}

	// A node with peers serves blob sync and cluster join on a private mTLS
	// listener. Load the strict cluster TLS config and bind it before gossip
	// starts, so the peer address gossip advertises is already live; a missing
	// or unreadable file fails startup before anything is advertised.
	if peerListenerEnabled(a.Config) {
		peerTLS, err := cluster.LoadPeerTLS(a.Config)
		if err != nil {
			return fmt.Errorf("loading peer listener TLS: %w", err)
		}
		a.peerTLS = peerTLS
		a.peerClient = newPeerHTTPClient(peerTLS)
		if err := a.startPeerListener(sessionSecret); err != nil {
			return err
		}
	}

	// Start memberlist gossip for node discovery.
	if a.Config.Server.Role == "server" || a.Config.Server.Role == "dev" {
		raftAddr := ""
		if a.Raft != nil && a.Raft.Transport != nil {
			raftAddr = string(a.Raft.Transport.LocalAddr())
		}
		var gossipOpts []cluster.GossipOption
		if table := a.initGreylist(ctx); table != nil {
			gossipOpts = append(gossipOpts, cluster.WithGreylist(table))
		}
		gossip, err := cluster.NewGossipNode(a.Config, addr, raftAddr, a.logger, gossipOpts...)
		if err != nil {
			return fmt.Errorf("starting gossip: %w", err)
		}
		a.Gossip = gossip

		// Join existing cluster if --join addresses are provided.
		if len(a.Config.Cluster.Join) > 0 {
			if _, err := gossip.Join(a.Config.Cluster.Join); err != nil {
				a.logger.Warn("failed to join cluster", "error", err)
			} else if a.Raft != nil && a.Config.Server.Role == "server" {
				// Auto-join Raft cluster via the leader's join endpoint.
				a.autoJoinRaft()
			}
		}
	}

	// Set up blob syncer and wire to FSM.
	if a.Raft != nil {
		blobSyncCtx, blobSyncCancel := context.WithCancel(ctx)
		a.blobSyncCancel = blobSyncCancel

		a.BlobSync = cluster.NewBlobSyncer(a.Blobs, &lazyMemberLister{agent: a}, a.logger)
		a.BlobSync.SetSharedSecret(sessionSecret)
		if a.peerTLS != nil {
			a.BlobSync.SetPeerTLS(a.peerTLS)
		}
		a.Raft.FSM.SetBlobSyncer(a.BlobSync)
		a.Raft.FSM.SetSearchManager(a.Search)

		// Move derived-index maintenance off the Raft apply path. Both index
		// backends are wired by now, so the worker has everything it needs.
		// Without this, opening a user's SQLite and Bleve handles happens
		// inside the apply loop and blocks delivery — measured at 85s for the
		// first message after a restart, against 63ms once warm.
		indexerCtx, indexerCancel := context.WithCancel(ctx)
		a.fsmIndexerCancel = indexerCancel
		a.Raft.FSM.StartIndexer(indexerCtx)
		a.logger.Info("fsm: derived index worker started")

		// Per-node, not leader-only: the SQLite indexes are node-local and
		// the job writes no Raft state.
		if a.Store != nil && a.Metadata != nil {
			previewCtx, previewCancel := context.WithCancel(ctx)
			a.previewCancel = previewCancel
			backfill := cluster.NewPreviewBackfill(a.Store, a.Blobs, a.Metadata, a.logger)
			a.goWorker("preview-backfill", func() { backfill.Run(previewCtx) })

			// Fills the To me / From my contacts / Mailing lists columns of
			// mail indexed before they existed.
			headerCtx, headerCancel := context.WithCancel(ctx)
			a.headerBackfillCancel = headerCancel
			headerBackfill := cluster.NewHeaderBackfill(a.Store, a.Blobs, a.Metadata, a.logger)
			a.goWorker("header-backfill", func() { headerBackfill.Run(headerCtx) })
		}

		a.goWorker("blob-sync", func() { a.BlobSync.Run(blobSyncCtx) })
		a.logger.Info("blob syncer started")
	}

	// Wire Notifier to FSM (MailboxStore and Notifier created in NewAgent).
	if a.Raft != nil && a.Notifier != nil {
		a.Raft.FSM.SetNotifier(a)
	}

	// Set up inbound pipeline spool and Runner (before SMTP server so
	// enqueued messages can be processed immediately).
	var smtpPipeline *bongosmtp.DeliveryPipeline
	var deliverProc *pipelinedeliver.DeliverProcessor
	if a.Raft != nil {
		spoolDir := filepath.Join(a.dataDir, "spool")
		spool, err := pipeline.NewSpoolStore(spoolDir, a.logger)
		if err != nil {
			return fmt.Errorf("creating spool store: %w", err)
		}
		a.Spool = spool
		// Compose hands local recipients to the same spool as SMTP submission.
		// The handler was built earlier; Serve has not started, so this is
		// race-free.
		if a.composeHandler != nil {
			a.composeHandler.SetSpool(spool)
		}

		// Build pipeline processors from PipelineConfig stage list.
		var stages []pipeline.Processor
		stages, deliverProc = a.buildPipelineStages(sharedResolver)
		// Live apply of the web-editable settings: the FSM hook and the poll.
		a.startSettings(ctx)
		// iMIP replies are applied to the organiser's events by the calendar
		// handler, which the router built above. The nil guard keeps a nil
		// *CalendarHandler out of the interface.
		a.deliverProc = deliverProc
		if deliverProc != nil && a.calendarHandler != nil {
			deliverProc.SetCalendarReplies(a.calendarHandler)
			deliverProc.SetResourceBookings(a.calendarHandler)
		}
		// Incoming REQUEST, REPLY and CANCEL also go to the schedule inbox
		// CalDAV clients read, when there is a CalDAV endpoint to read it.
		if deliverProc != nil && a.ScheduleInbox != nil && a.caldavBackend != nil {
			deliverProc.SetScheduleInbox(a.ScheduleInbox)
		}

		// Create blob reader adapter and start the Runner with config-driven options.
		blobReader := &bongosmtp.BlobStoreAdapter{Blobs: a.Blobs}
		a.PipelineRunner = pipeline.NewRunner(spool, blobReader, stages, a.logger,
			pipeline.WithWorkers(a.Config.Pipeline.Workers),
			pipeline.WithPollInterval(a.Config.Pipeline.PipelinePollInterval()),
			pipeline.WithMessageTimeout(a.Config.Pipeline.MessageTimeoutDuration()),
			pipeline.WithRetryPolicy(pipeline.RetryPolicy{
				MaxAttempts:    a.Config.Pipeline.Retry.Attempts(),
				MaxAge:         a.Config.Pipeline.Retry.Age(),
				InitialBackoff: a.Config.Pipeline.Retry.Initial(),
				MaxBackoff:     a.Config.Pipeline.Retry.Max(),
			}),
		)

		pipelineCtx, pipelineCancel := context.WithCancel(ctx)
		a.pipelineCancel = pipelineCancel
		a.startPipelineRunner(pipelineCtx)
		a.logger.Info("pipeline: runner started",
			"spool_dir", spoolDir,
			"workers", a.Config.Pipeline.Workers,
			"poll_interval", a.Config.Pipeline.PollInterval,
		)

		// Start quarantine auto-purge (pipeline.quarantine_retention, hourly checks).
		purgeCtx, purgeCancel := context.WithCancel(ctx)
		a.quarantinePurgeCancel = purgeCancel
		startQuarantinePurge(purgeCtx, spool, a.Blobs, a.Config, a.logger, handlers.RunAutoPurge)
		// Error-spool purge (pipeline.error_retention). Per node, like the
		// quarantine purge: the spool is local disk. Stopped by the same cancel.
		startErrorPurge(purgeCtx, spool, a.Config, a.logger, pipeline.RunErrorPurge)

		// Register quarantine admin routes (spool is now available).
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireAuth(sessionSecret, a.userSessionState))
			r.Use(middleware.Require2FA(a))
			r.Use(middleware.InjectLocale(a))
			r.Use(middleware.RequireAdmin(sessionSecret))
			r.Use(middleware.RequireSameOrigin())
			// Double-submit CSRF token, defence-in-depth on top of same-origin.
			r.Use(middleware.InjectCSRF(sessionSecret))
			r.Use(middleware.RequireCSRF(sessionSecret, a.Config.Server.Role != "dev"))

			quarantineH := handlers.NewQuarantineHandler(a.Spool, a.Blobs, a.logger)
			r.Get("/admin/quarantine", quarantineH.ListQuarantine)
			r.Post("/admin/quarantine/{id}/release", quarantineH.ReleaseMessage)
			r.Post("/admin/quarantine/{id}/delete", quarantineH.DeleteMessage)
			r.Post("/admin/quarantine/bulk", quarantineH.BulkAction)
		})

		// Create inbound delivery pipeline (stores blob + enqueues to spool).
		smtpPipeline = bongosmtp.NewDeliveryPipeline(a.Blobs, spool, a.logger)
	} else {
		a.startSettings(ctx)
	}

	// Start SMTP server.
	if a.Config.SMTP.Enabled && a.Raft != nil && smtpPipeline != nil {
		isDev := a.Config.Server.Role == "dev"
		backend, err := a.newServerSMTPBackend(smtpPipeline, sharedResolver)
		if err != nil {
			return err
		}

		a.SMTP = a.newSMTPServer(backend, isDev)
		if err := a.SMTP.Listen(); err != nil {
			return fmt.Errorf("smtp listen: %w", err)
		}
		go func() {
			if err := a.SMTP.Serve(); err != nil {
				a.logger.Error("smtp server error", "error", err)
			}
		}()
		a.logger.Info("smtp: started", "mx", a.SMTP.MXAddr(), "submission", a.SMTP.SubmissionAddr(), "submissions", a.SMTP.SubmissionsAddr())
	}

	// Initialize outbound queue subsystem. a.QueueStore was already created
	// before route registration (handlers capture it by pointer); reuse it.
	if a.Raft != nil {
		if a.QueueStore == nil {
			a.QueueStore = queue.NewQueueStore(a.Store, a)
		}

		// Allow authenticated SMTP submission to relay to external recipients.
		if a.SMTP != nil {
			a.SMTP.SetRelayQueue(a.QueueStore)
		}

		// Wire forward queuer to deliver processor.
		if deliverProc != nil {
			deliverProc.SetQueuer(a.QueueStore)
		}

		// DKIM signer (nil if no key configured). The signing domain comes from
		// smtp.dkim.domain; fall back to localhost when unset (dev/test).
		dkimDomain := a.Config.SMTP.DKIM.Domain
		if dkimDomain == "" {
			dkimDomain = "localhost"
		}
		signer, err := mail.NewDKIMSigner(&a.Config.SMTP.DKIM, dkimDomain)
		if err != nil {
			a.logger.Warn("dkim: failed to load signer", "error", err)
		}
		a.DKIMSigner = signer

		// Seed the per-domain DKIM registry with the primary (config-built)
		// signer so that single-domain behaviour is byte-identical to the
		// previous implementation. The registry itself was constructed earlier
		// (before admin routes) so the admin handler already holds a reference.
		if signer != nil {
			a.DKIMRegistry.Seed(dkimDomain, signer)
		}
		// Load stored per-domain DKIM keys from Pebble into the registry so
		// that signing survives a restart (keys generated via the admin UI).
		handlers.LoadStoredDKIMKeys(a.Store, a.DKIMRegistry, a.logger)

		// Outbound relay. The HELO/EHLO name is resolved once at startup (never
		// per-connection: it must stay immutable while shared across
		// queue-worker goroutines, and re-deriving it per delivery would add a
		// syscall and log spam to every outbound message). Resolution order and
		// the "never literal localhost" guarantee are in bongosmtp.ResolveHELOName.
		heloName, heloOK := bongosmtp.ResolveHELOName(a.Config.SMTP.Hostname, a.Config.SMTP.DKIM.Domain)
		if !heloOK {
			a.logger.Warn(bongosmtp.HELONotQualifiedWarning)
		}
		a.Relay = bongosmtp.NewRelay(&a.Config.SMTP.Relay, heloName, a.logger)

		// Rate limiter (already created before route registration; reuse it).
		if a.RateLimiter == nil {
			a.RateLimiter = mail.NewRateLimiter(a.Config.SMTP.Limits.FloodThreshold)
		}

		// Bounce generator (uses inbound delivery pipeline for bounce messages).
		// Resolve the server's primary domain using the same chain as
		// ensureConfiguredDomain / autoconfig: DKIM domain -> registered domain
		// from SMTP hostname -> SMTP hostname -> os.Hostname() -> "localhost".
		if smtpPipeline != nil {
			a.BounceGen = a.newBounceGenerator(smtpPipeline)
			// NOTIFY=SUCCESS reports go out through the same generator, and so
			// the same local inbound pipeline, as bounces.
			if deliverProc != nil {
				deliverProc.SetDeliveryReporter(a.BounceGen)
			}
		}

		// Vacation replies: to an external sender through the outbound queue
		// set above, to a local one through the inbound pipeline like bounces.
		// The cap is a constant per node (a config key would need a default,
		// validation and a reload class for no operator need). Without every
		// dependency the stage sends no reply.
		if deliverProc != nil && smtpPipeline != nil && a.Blobs != nil && a.Store != nil && sharedResolver != nil {
			deliverProc.SetVacation(pipelinedeliver.VacationConfig{
				Accounts: sharedResolver,
				Profiles: &store.UserDomains{Pebble: a.Store},
				Tracker:  a.Store,
				Blobs:    a.Blobs,
				Local:    smtpPipeline,
				Limiter:  mail.NewRateLimiter(store.VacationRepliesPerHour),
				DKIM:     a.DKIMRegistry,
			})
		}

		if a.Config.Queue.DelayWarningUnreachable() {
			a.logger.Warn("queue: delay reports can never be sent, queue.delay_warning_after is not below queue.max_lifetime",
				"delay_warning_after", a.Config.Queue.QueueDelayWarningAfter().String(),
				"max_lifetime", a.Config.Queue.QueueMaxLifetime().String())
		}

		// Queue worker (leader-only processing).
		a.QueueWorker = queue.NewWorker(a.QueueStore, a.Relay, a.DKIMRegistry, a, a.BounceGen, a.Blobs, a.logger,
			queue.WithPollInterval(a.Config.Queue.QueuePollInterval()),
			queue.WithMaxLifetime(a.Config.Queue.QueueMaxLifetime()),
			queue.WithMaxRetryInterval(a.Config.Queue.QueueMaxRetryInterval()),
			queue.WithDelayWarningAfter(a.Config.Queue.QueueDelayWarningAfter()),
			queue.WithConcurrency(a.Config.Queue.QueueConcurrency()))
		queueCtx, queueCancel := context.WithCancel(ctx)
		a.queueWorkerCancel = queueCancel
		a.goWorker("queue-worker", func() { a.QueueWorker.Run(queueCtx) })

		// Queue HTTP routes.
		cr.Group(func(cr chi.Router) {
			cr.Use(middleware.RequireInternalAuth(sessionSecret))
			queueH := handlers.NewQueueHandler(a.QueueStore)
			cr.Get("/internal/queue/stats", queueH.Stats)
			cr.Post("/internal/queue/{id}/retry", queueH.Retry)
			cr.Delete("/internal/queue/{id}", queueH.Drop)
		})

		// Address-index repair routes. Same private/internal gate as the queue
		// routes above: these mutate mail routing and must never be public.
		cr.Group(func(cr chi.Router) {
			cr.Use(middleware.RequireInternalAuth(sessionSecret))
			addrRepairH := handlers.NewAddressRepairHandler(a.Store, a.AddressStore, a.logger)
			cr.Get("/internal/addresses/orphaned", addrRepairH.List)
			cr.Post("/internal/addresses/repair", addrRepairH.Repair)
		})

		// Read-only directory listings for the CLI (user, domain and address
		// alias lists). Control listener only, behind the same internal gate;
		// they read Pebble and never write. "/internal/" here is the path
		// prefix of the loopback control router, not the public one.
		cr.Group(func(cr chi.Router) {
			cr.Use(middleware.RequireInternalAuth(sessionSecret))
			dirH := handlers.NewDirectoryListHandler(a.Store, a.logger)
			cr.Get("/internal/users", dirH.Users)
			cr.Get("/internal/domains", dirH.Domains)
			cr.Get("/internal/aliases", dirH.AddressAliases)
		})

		// Forced raft snapshot. Same private/internal gate: this drives the
		// leader's state machine and truncates the raft log.
		cr.Group(func(cr chi.Router) {
			cr.Use(middleware.RequireInternalAuth(sessionSecret))
			snapH := handlers.NewClusterSnapshotHandler(a.Raft.Raft, a.logger)
			cr.Post("/internal/cluster/snapshot", snapH.Snapshot)
		})

		// Dangling-mail routes: metadata whose body blob is missing. Same
		// private/internal gate -- the purge destroys mail metadata.
		cr.Group(func(cr chi.Router) {
			cr.Use(middleware.RequireInternalAuth(sessionSecret))
			danglingH := handlers.NewDanglingMailHandler(a.Store, a.Blobs, a, a.logger)
			cr.Get("/internal/mail/dangling", danglingH.List)
			cr.Post("/internal/mail/purge-dangling", danglingH.Purge)
		})

		// Per-user backup and backup search. Control listener only: it
		// writes files to an operator-chosen directory on this node.
		if a.Store != nil && a.Blobs != nil {
			forbidden := backupForbiddenDirs(a.Config, a.dataDir)
			runner := backup.NewRunner(func() (backup.Snapshot, func() error) {
				snap := a.Store.NewSnapshot()
				return snap, snap.Close
			}, a.Blobs, forbidden, a.logger)
			runner.LowDisk = backup.LowDiskCheck(a.Storage.Low, a.Config.Storage.MinFreeBytes(), diskspace.FreeBytes)
			cr.Group(func(cr chi.Router) {
				cr.Use(middleware.RequireInternalAuth(sessionSecret))
				backupH := handlers.NewBackupHandler(runner, forbidden, a.logger)
				if a.Mailboxes != nil && a.DomainQuota != nil {
					backupH.SetRestorer(a.newRestorer(runner))
				}
				cr.Post("/internal/backup/user", backupH.User)
				cr.Post("/internal/backup/search", backupH.Search)
				cr.Post("/internal/backup/restore", backupH.Restore)
				cr.Post("/internal/backup/runs", backupH.Runs)
			})
		}
	}

	// Start event reminder checker.
	reminderCtx, reminderCancel := context.WithCancel(ctx)
	a.reminderCancel = reminderCancel
	if a.Events != nil && a.Notifier != nil {
		a.goWorker("reminder-checker", func() { a.runReminderChecker(reminderCtx) })
		a.logger.Info("event reminder checker started")
	}
	// Email reminders: one leader-only worker. It is not gated on the
	// Notifier, which is the browser path's.
	if a.Events != nil && a.Raft != nil && a.reminderMailer != nil {
		pass := a.newEmailReminderPass(a.reminderMailer)
		a.goWorker("reminder-mailer", func() { a.runEmailReminders(reminderCtx, pass) })
		a.logger.Info("email reminder worker started")
	}

	// Start IMAP server.
	if a.Config.IMAP.Enabled && a.Raft != nil {
		isDev := a.Config.Server.Role == "dev"

		// Resolve TLS config. Non-dev roles fail hard when a configured cert exists
		// but cannot be loaded; absent certs (first-boot) produce a loud WARN + fallback.
		tlsCfg, err := a.mailListenerTLS(
			"imap/pop3",
			a.Config.Cluster.TLS.CertFile,
			a.Config.Cluster.TLS.KeyFile,
			[]string{"localhost", "127.0.0.1"},
		)
		if err != nil {
			return fmt.Errorf("imap: resolving TLS config: %w", err)
		}

		a.IMAP = bongoimap.NewServer(
			a.Auth, a.Store, a.Blobs, a.Mailboxes,
			store.NewTagStore(a.Store, a), a.Metadata,
			a.Search, a.Notifier,
			tlsCfg, isDev, a.logger,
		)

		// Dev supplies non-privileged defaults but never overrides an explicit
		// port (config.IMAPConfig.ListenPorts, shared with Validate).
		imapPort, imapTLSPort := a.Config.IMAP.ListenPorts(isDev)

		plainAddr := net.JoinHostPort(a.Config.Server.BindAddr, strconv.Itoa(imapPort))
		tlsAddr := net.JoinHostPort(a.Config.Server.BindAddr, strconv.Itoa(imapTLSPort))

		if a.DomainQuota != nil {
			a.IMAP.SetQuotaChecker(a.DomainQuota)
		}
		a.IMAP.SetStorageGate(a.storageGate())
		a.IMAP.SetACLStore(a.ACL)
		// The same reporter the web handlers use, so a client report and a
		// web report share one training budget.
		a.IMAP.SetSpamReporter(a.spamReporter())
		a.wireIMAPSharing(sharedResolver)
		a.IMAP.SetConnectionLimits(a.Config.IMAP.MaxConnections, a.Config.IMAP.MaxConnectionsPerIP)
		a.IMAP.SetTLSHandshakeGate(a.tlsHandshakes)
		a.IMAP.SetNamespacePrefixes(a.Config.IMAP.OtherUsersPrefix, a.Config.IMAP.SharedPrefix)
		if err := a.IMAP.Listen(plainAddr, tlsAddr, tlsCfg, a.Config.IMAP.ProxyProtocol, a.proxyTrust); err != nil {
			return fmt.Errorf("imap listen: %w", err)
		}
		go func() {
			if err := a.IMAP.Serve(); err != nil {
				a.logger.Error("imap server error", "error", err)
			}
		}()
		a.logger.Info("imap: started", "plain", plainAddr, "tls", tlsAddr)
	}

	// Start POP3 server.
	if a.Config.POP3.Enabled && a.Raft != nil {
		isDev := a.Config.Server.Role == "dev"

		// Resolve TLS config. Non-dev roles fail hard when a configured cert exists
		// but cannot be loaded; absent certs (first-boot) produce a loud WARN + fallback.
		pop3TLSCfg, err := a.mailListenerTLS(
			"imap/pop3",
			a.Config.Cluster.TLS.CertFile,
			a.Config.Cluster.TLS.KeyFile,
			[]string{"localhost", "127.0.0.1"},
		)
		if err != nil {
			return fmt.Errorf("pop3: resolving TLS config: %w", err)
		}

		a.POP3 = bongopop3.NewServer(a.Auth, a.Mailboxes, a.Store, a.Blobs, pop3TLSCfg, isDev, a.logger)

		pop3Port, pop3TLSPort := a.Config.POP3.ListenPorts(isDev)

		pop3PlainAddr := net.JoinHostPort(a.Config.Server.BindAddr, strconv.Itoa(pop3Port))
		pop3TlsAddr := net.JoinHostPort(a.Config.Server.BindAddr, strconv.Itoa(pop3TLSPort))

		a.POP3.SetConnectionLimits(a.Config.POP3.MaxConnections, a.Config.POP3.MaxConnectionsPerIP)
		a.POP3.SetTLSHandshakeGate(a.tlsHandshakes)
		if err := a.POP3.Listen(pop3PlainAddr, pop3TlsAddr, a.Config.POP3.ProxyProtocol, a.proxyTrust); err != nil {
			return fmt.Errorf("pop3 listen: %w", err)
		}
		go func() {
			if err := a.POP3.Serve(); err != nil {
				a.logger.Error("pop3 server error", "error", err)
			}
		}()
		a.logger.Info("pop3: started", "plain", pop3PlainAddr, "tls", pop3TlsAddr)
	}

	// Read-only LDAP directory listener (off unless ldap_directory.enabled).
	if a.Config.LDAPDirectoryEnabled() && a.Raft != nil {
		if err := a.startLDAPDirectory(); err != nil {
			return err
		}
	}

	// Agent registration (server role only, off by default). Registration
	// only: no deposit, blob or processing RPC is reachable. A failure fails
	// startup because the operator asked for the service.
	if a.Config.Server.Role == "server" && a.Config.AgentRegistrationEnabled() {
		if err := a.startAgentRegistration(); err != nil {
			return err
		}
	}

	// Dev mode: auto-create test user.
	if a.Config.Server.Role == "dev" && a.Raft != nil {
		if err := a.createDevUser(); err != nil {
			a.logger.Warn("dev mode: failed to create test user", "error", err)
		}
	}

	// Seed the server's configured mail domain as a managed domain (leader-only,
	// idempotent). Self-gates on Raft + leadership, so it is a no-op on edge/agent
	// nodes and on followers.
	a.ensureConfiguredDomain()

	// Report addresses stored with upper-case characters before the migration
	// runs. Every lookup path lower-cases before reading, so these were
	// unreachable from creation until this boot — and an unresolvable recipient
	// on an authenticated submission session is relayed off-server rather than
	// rejected, so the mail did not bounce either. Reporting only; the operator
	// decides whether to recreate them.
	a.reportMixedCaseAddresses()

	// Warn about hosted domains where postmaster@ and abuse@ have no target.
	a.reportPostmasterTargets()

	// Revoke verified identity records that collide with another account's
	// address or alias, and report the rest. Must run before
	// migrateAddressIndex so its create-only pass rebuilds the owner's
	// record that the identity overwrote.
	a.reconcileShadowedIdentities()

	// Populate the global address index from existing user profiles and aliases.
	// Leader-only, idempotent, additive — never deletes or modifies existing
	// users, aliases, profiles, or mailboxes.
	a.migrateAddressIndex()

	// Drop calendar share entries that are not user IDs. Leader-only, and it
	// must stay before the listeners open: it rewrites whole calendar records.
	a.pruneLegacyCalendarShares()

	// Turn the remaining shared_with entries into grants. Leader-only and
	// before the listeners open, because free/busy no longer reads shared_with:
	// an unmigrated share grants nothing. A node that gains leadership later,
	// or a boot pass that failed, is covered by the retry worker.
	a.migrateCalendarGrantsPass(a.IsLeader)
	if a.Raft != nil && a.ACL != nil {
		grantsCtx, grantsCancel := context.WithCancel(ctx)
		a.grantsMigrationCancel = grantsCancel
		a.goWorker("calendar-grants", func() {
			a.runCalendarGrantsMigration(grantsCtx, calendarGrantsInterval, a.IsLeader)
		})
	}

	// The old per-user shared-folder subscription keys are no longer read
	// (shared folders are subscribed by default); delete them once.
	a.cleanupSharedSubPass(a.IsLeader)
	if a.Raft != nil && a.Store != nil {
		subCtx, subCancel := context.WithCancel(ctx)
		a.sharedSubCleanupCancel = subCancel
		a.goWorker("sharedsub-cleanup", func() {
			a.runSharedSubCleanup(subCtx, sharedSubCleanupInterval, a.IsLeader)
		})
	}

	// Forwards that predate verification are grandfathered so they keep
	// working, then listed so the operator can decide. Runs after the address
	// index is populated so hosted targets resolve and are skipped.
	a.migrateForwardTargets()
	a.reportGrandfatheredForwards()

	// Rules written before several-actions-per-rule keep their first-match
	// behaviour. Leader-only. On the node that is leader here it runs before
	// the listeners open, so it cannot race a user editing a rule. A node that
	// gains leadership later is covered by the worker below, which can overlap
	// user edits (see MigrateFirstMatch).
	a.migrateRulesFirstMatchPass(a.IsLeader)
	if a.Raft != nil && a.Rules != nil {
		rulesCtx, rulesCancel := context.WithCancel(ctx)
		a.rulesMigrationCancel = rulesCancel
		a.goWorker("rules-first-match", func() {
			a.runRulesFirstMatchMigration(rulesCtx, rulesFirstMatchInterval, a.IsLeader)
		})
	}

	// The events that VTODO PUTs left behind are listed once. Leader-only and
	// marked, like the rules migration above.
	a.migrateTasksPass(a.IsLeader)
	if a.Raft != nil && a.Store != nil {
		tasksCtx, tasksCancel := context.WithCancel(ctx)
		a.tasksMigrationCancel = tasksCancel
		a.goWorker("tasks-migration", func() {
			a.runTasksMigration(tasksCtx, tasksMigrationInterval, a.IsLeader)
		})
	}

	// Reclaim orphaned metadata: MailMeta + derived indexes left behind by
	// EXPUNGE, and users-index rows with no Pebble profile. Leader-only,
	// self-gating; conservative two-pass sweep.
	if a.Raft != nil {
		gcCtx, gcCancel := context.WithCancel(ctx)
		a.orphanGCCancel = gcCancel
		a.goWorker("orphan-gc", func() { a.runOrphanGC(gcCtx, orphanGCInterval, orphanGCMinAge) })
	}

	// Recompute per-domain aggregate storage usage.
	// Leader-only, periodic, idempotent. Used by the SMTP RCPT quota check.
	if a.Raft != nil && a.DomainQuota != nil {
		usageCtx, usageCancel := context.WithCancel(ctx)
		a.usageCancel = usageCancel
		a.goWorker("usage-recompute", func() { a.runUsageRecompute(usageCtx, usageRecomputeInterval) })
	}

	// Keep subscribed calendars in step with their external ICS feeds.
	// Leader-only, periodic; see calsubscriptions.go.
	if a.Raft != nil && a.Events != nil && a.Calendars != nil && a.Metadata != nil {
		subsCtx, subsCancel := context.WithCancel(ctx)
		a.subscriptionsCancel = subsCancel
		a.subscriptionClient = netx.NewClient(netx.Options{AllowPrivateNetworks: a.Config.SubscriptionsAllowPrivateNetworks()})
		feedClient := a.subscriptionClient
		a.goWorker("calendar-subscriptions", func() {
			a.runCalendarSubscriptions(subsCtx, subscriptionTick, a.IsLeader, feedClient)
		})
	}

	// Daily version check. Leader-only, periodic; see updatecheck.go. Never
	// started in dev, edge or agent roles, or with server.update_check off.
	a.startUpdateCheck(ctx)

	// Collect mail from users' remote POP3 and IMAP accounts. Leader-only,
	// periodic; see fetchworker.go. Off without a credentials key.
	if a.Raft != nil && a.FetchKeyring != nil && a.Fetch != nil && a.fetchClient != nil &&
		smtpPipeline != nil && a.DomainQuota != nil && a.Metadata != nil && a.Store != nil {
		fetchCtx, fetchCancel := context.WithCancel(ctx)
		a.fetchCancel = fetchCancel
		w := a.newFetchWorker(smtpPipeline)
		a.goWorker("fetch", func() { w.run(fetchCtx, fetchTick) })
	}

	// Send-as verification mail is built and queued off the request path. The
	// worker context is deliberately not derived from ctx: SIGTERM cancels ctx
	// before the HTTP server drains, and requests accepted during the drain
	// still need a sender. closeListenersAndStopWorkers cancels it after
	// httpServer.Shutdown; the worker then drains its buffer and is waited for
	// before Raft and the stores close.
	if a.addrVerifyHandler != nil && a.Blobs != nil && a.QueueStore != nil {
		addrVerifyCtx, addrVerifyCancel := context.WithCancel(context.Background())
		a.addrVerifyCancel = addrVerifyCancel
		a.goWorker("addr-verify-mail", func() { a.addrVerifyHandler.Run(addrVerifyCtx) })
	}

	// Share invitation mail follows the same lifecycle as the send-as
	// verification mail above: its context is not derived from ctx, and
	// closeListenersAndStopWorkers cancels it after the HTTP server stops, so
	// the worker drains what the last requests queued.
	if a.shareInviter != nil {
		shareInviteCtx, shareInviteCancel := context.WithCancel(context.Background())
		a.shareInviteCancel = shareInviteCancel
		a.goWorker("share-invite-mail", func() { a.shareInviter.Run(shareInviteCtx) })
	}

	// Bind the web port before reporting ready, so Ready() implies a dial to
	// the web address succeeds and a bind failure fails Run instead of being
	// reported after readiness.
	webLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("web listen: %w", err)
	}
	if a.webListenHook != nil {
		a.webListenHook(webLn)
	}
	// The control listener is bound the same way. A failure releases the web
	// listener, because Run's early returns do not call Shutdown.
	ctlLn, err := net.Listen("tcp", a.Config.Server.ControlAddr)
	if err != nil {
		_ = webLn.Close()
		return fmt.Errorf("control listen on %s: %w", a.Config.Server.ControlAddr, err)
	}
	// The HTTPS redirect (not in dev mode) is bound before ready too, and
	// before any server starts, so a failure only has raw listeners to close.
	var redirectLn net.Listener
	var redirectHandler http.Handler
	if a.Config.Web.HTTPSRedirect && webTLSCfg != nil && a.Config.Server.Role != "dev" {
		redirectPort := a.Config.Web.RedirectPort()
		redirectAddr := net.JoinHostPort(a.Config.Server.BindAddr, strconv.Itoa(redirectPort))
		httpsHost := net.JoinHostPort(a.Config.Server.BindAddr, strconv.Itoa(port))
		redirectHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			target := "https://" + httpsHost + r.RequestURI
			http.Redirect(w, r, target, http.StatusMovedPermanently) // #nosec G710 -- target host is server config, path/query preserve same request URI
		})
		redirectLn, err = net.Listen("tcp", redirectAddr)
		if err != nil {
			_ = ctlLn.Close()
			_ = webLn.Close()
			return fmt.Errorf("redirect listen on %s: %w", redirectAddr, err)
		}
	}
	a.startControlServer(ctlLn, cr)
	if redirectLn != nil {
		a.startRedirectServer(redirectLn, redirectHandler)
	}

	a.ready.Store(true)

	a.logger.Info("bongo started",
		"role", a.Config.Server.Role,
		"name", a.Config.Server.Name,
		"bind", a.Config.Server.BindAddr,
		"http_addr", addr,
	)

	// Start HTTP server in background.
	httpErrCh := make(chan error, 1)
	if webTLSCfg != nil {
		if a.Config.Server.Role == "dev" {
			a.logger.Info("web: started (HTTPS, self-signed)", "addr", addr)
		} else {
			a.logger.Info("web: started (HTTPS)", "addr", addr)
		}
		go func() {
			if err := a.httpServer.ServeTLS(webLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				httpErrCh <- err
			}
			close(httpErrCh)
		}()
	} else {
		a.logger.Info("web: started (HTTP)", "addr", addr)
		go func() {
			if err := a.httpServer.Serve(webLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				httpErrCh <- err
			}
			close(httpErrCh)
		}()
	}

	// ACME issuance needs the web listener serving (TLS-ALPN-01 on it), so it
	// starts last. Leader-only issuer plus a sync loop on every node.
	a.startACME(ctx)

	// Wait for context cancellation or HTTP error.
	select {
	case <-ctx.Done():
	case err := <-httpErrCh:
		if err != nil {
			// Serve died after ready: run the full shutdown so ready is
			// reset and the stores, Raft and listeners are released. The
			// Serve error stays first so the cause is not hidden.
			serveErr := fmt.Errorf("http server: %w", err)
			a.logger.Error("web: server stopped, shutting down", "error", err)
			return errors.Join(serveErr, a.Shutdown())
		}
	}

	a.logger.Info("shutting down")
	return a.Shutdown()
}

// createDevUser creates the admin@localhost test user in dev mode.
func (a *Agent) createDevUser() error {
	userID, err := auth.CreateUser(a, a.Metadata, "admin@localhost", "Admin", "admin", true)
	if err != nil {
		return err
	}

	a.logger.Info("dev mode: test user created",
		"email", "admin@localhost",
		"password", "admin",
		"user_id", userID,
		"is_admin", true,
	)

	// Create default IMAP mailboxes for the dev user.
	if a.Mailboxes != nil {
		if err := a.Mailboxes.EnsureDefaultMailboxes(userID); err != nil {
			a.logger.Warn("dev mode: failed to create default mailboxes", "error", err)
		}
	}

	return nil
}

const (
	// usageRecomputeInterval is how often the per-domain storage usage is
	// recomputed. Eventual consistency is acceptable here.
	usageRecomputeInterval = 10 * time.Minute
)

// These are variables only so the soak build (build tag soakhooks) can
// shorten them; a release build never sets the tag, so they keep these values.
var (
	// orphanGCInterval is how often the orphaned-mail sweep runs.
	orphanGCInterval = 15 * time.Minute
	// orphanGCMinAge is the minimum MailMeta age before it is eligible for
	// reclamation, guarding against racing with in-flight delivery.
	orphanGCMinAge = time.Hour
)

// runOrphanGC periodically reclaims orphaned mail metadata: MailMeta records
// (and their derived SQLite/Bleve index rows) that no live MailboxMessage
// references, e.g. left behind by EXPUNGE. It is leader-only and conservative —
// a GUID must be seen orphaned in two consecutive passes before deletion, so a
// message briefly between MailMeta and mailbox-entry writes is never reclaimed.
func (a *Agent) runOrphanGC(ctx context.Context, interval, minAge time.Duration) {
	if a.Mailboxes == nil || a.Metadata == nil || a.Metadata.System == nil {
		// Say so rather than returning mutely: this is the branch that makes a
		// configured blob_gc silently do nothing, and it is invisible otherwise.
		a.logger.Info("orphan-gc: not started, no local metadata store on this role")
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Announce the blob-GC mode once. Every other line in this path is gated on
	// an action or an error, so an enabled sweep that correctly finds nothing is
	// indistinguishable from one that never started -- which leaves an operator
	// who has just changed blob_gc with no way to confirm the change took.
	a.logger.Info("orphan-gc: started", "interval", interval, "min_age", minAge,
		"blob_gc", a.Config.Storage.BlobGCMode())

	// Orphans seen in the previous pass (mail GUIDs as "userID/guid"; users as
	// their ID). Deletion only happens on a second consecutive sighting.
	prevMail := map[string]bool{}
	prevUsers := map[string]bool{}
	prevGhosts := map[string]bool{}
	prevBlobs := map[string]bool{}
	prevGrants := map[string]bool{}
	// "" is a sentinel BlobGCMode() never returns (it normalises everything to
	// off/dryrun/on), so blobGCPass treats tick one as a mode change too.
	// That is harmless -- prevBlobs is already empty on tick one regardless --
	// and it avoids reading Config before the loop even starts.
	prevBlobMode := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// All four sweeps share a tick, mail first and blobs last, so a
			// blob orphaned by the metadata reclaim above is evaluated by the
			// blob sweep in the same pass. That ordering was suspected during
			// the 2026-08-30 investigation and cleared: it is safe, and
			// separating the ticks would add scheduling complexity for no
			// correctness gain. A freshly orphaned blob is protected three
			// times over -- it must survive the minAge cutoff, be a candidate
			// on two consecutive passes, and pass a fresh reference check
			// immediately before deletion. Do not split these onto separate
			// timers without a reason this list does not already cover.
			prevMail = a.sweepOrphanedMail(prevMail, minAge)
			if ctx.Err() != nil {
				return
			}
			prevUsers = a.sweepOrphanedUsers(prevUsers)
			prevGhosts = a.sweepGhostUserTrees(prevGhosts)
			if ctx.Err() != nil {
				return
			}
			prevBlobs, prevBlobMode = a.blobGCPass(ctx, prevBlobs, prevBlobMode, minAge)
			if ctx.Err() != nil {
				return
			}
			a.sweepSendLogs(time.Now(), store.SendLogTTL)
			a.sweepVacationSent(time.Now(), store.VacationSentTTL)
			a.sweepReminderSent(time.Now(), store.ReminderSentTTL)
			a.sweepDeviceLinks(time.Now(), store.AppPasswordTicketSweepGrace)
			prevGrants = a.sweepOrphanedGrants(prevGrants)
		}
	}
}

// blobGCPass runs one blob-GC tick: reads the currently configured mode,
// discards the candidate set if the mode differs from the previous pass (see
// blobGCCandidatesAcrossModeChange), and runs the sweep unless GC is off.
// Returns the candidate set and mode to carry into the next pass.
//
// Split out of runOrphanGC's loop body, like sweepOrphanedUsers and the other
// sweeps before it, so the mode-change reset is exercised by calling this
// directly and threading state across calls -- the same way those sweeps are
// tested -- rather than only by driving the real ticker.
func (a *Agent) blobGCPass(ctx context.Context, prev map[string]bool, prevMode string, minAge time.Duration) (current map[string]bool, mode string) {
	mode = a.Config.Storage.BlobGCMode()
	prev = blobGCCandidatesAcrossModeChange(prev, mode, prevMode)
	if mode == "off" {
		return prev, mode
	}
	// Blob GC is opt-in: off by default, with a dry-run mode to validate
	// before it ever deletes.
	return a.sweepOrphanedBlobs(ctx, prev, minAge, mode == "dryrun"), mode
}

// blobGCCandidatesAcrossModeChange discards the candidate set carried from
// the previous pass when the configured blob_gc mode has changed since then,
// so the two-pass grace means two consecutive confirmations under the SAME
// mode, not one confirmation each under two different ones.
//
// This is defence-in-depth, not a fix for a live bug: BlobGCMode() is read
// from Config, which is assigned once in NewAgent and never mutated outside
// tests, and the SIGHUP config reload deliberately treats storage.blob_gc as
// restart-only (config.Diff classifies it so). The mode is therefore constant
// for the life of a process, and a restart already gives runOrphanGC a fresh
// empty prevBlobs, so this guard cannot currently fire. It exists so that if
// blob_gc ever becomes reloadable, a candidate confirmed under one mode (e.g.
// dryrun) is not deleted on the first pass under a newly-enabled one with no
// fresh confirmation.
func blobGCCandidatesAcrossModeChange(prev map[string]bool, mode, prevMode string) map[string]bool {
	if mode != prevMode {
		return map[string]bool{}
	}
	return prev
}

// collectReferencedBlobs returns the set of blob hashes still referenced by
// live state: every MailMeta (raw_message + attachments, across all users and
// mailboxes), every queued OutboundMessage, and every envelope still sitting in
// the on-disk spool.
//
// The spool is easy to forget because it is the one reference source that is
// NOT in Pebble. A QueueEnvelope in incoming/, deferred processing, quarantine/
// or error/ names a BlobHash and has no Pebble key at all, so a reference set
// built only from Pebble treats those bodies as garbage. With blob_gc enabled
// and the default one-hour grace, anything held in the spool longer than that
// -- which is the normal state for quarantined mail awaiting admin review --
// had its body reclaimed while the envelope survived, leaving an entry that
// renders as an empty message.
//
// spool may be nil on roles that do not run a pipeline; the Pebble half of the
// scan still applies.
func collectReferencedBlobs(ctx context.Context, ps *store.PebbleStore, spool *pipeline.SpoolStore) (map[string]bool, error) {
	ref := map[string]bool{}
	scanned := 0
	// A cancelled scan is an error, never a smaller set: an incomplete
	// reference set would make the sweep reclaim blobs that are still used.
	cancelled := func() error {
		scanned++
		if scanned%referenceScanCtxEvery != 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("collecting references cancelled: %w", err)
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("collecting references cancelled: %w", err)
	}

	mailIter, err := ps.PrefixScan([]byte("/user/"))
	if err != nil {
		return nil, fmt.Errorf("scanning mail: %w", err)
	}
	for mailIter.Next() {
		if err := cancelled(); err != nil {
			_ = mailIter.Close() // best-effort: we are already returning an error
			return nil, err
		}
		key := mailIter.Key()
		if _, _, ok := store.ParseMailMetaKey(key); !ok {
			continue
		}
		// Value()'s error is not swallowed here: pebbleIterator.Value() calls
		// Pebble's ValueAndErr, which records any error on the iterator itself
		// (pebble@v1.1.5/iterator.go:2199-2208) rather than only returning it
		// here. mailIter.Close() below re-surfaces that same error, and this
		// function returns it -- so a Value() failure still aborts the pass,
		// it just does so via the Close() check rather than at this line. Do
		// not "fix" this by returning here; the two checks are redundant by
		// design, not a gap.
		val, err := mailIter.Value()
		if err != nil {
			continue
		}
		var meta bongov1.MailMeta
		if err := proto.Unmarshal(val, &meta); err != nil {
			_ = mailIter.Close() // best-effort: we are already returning an error
			return nil, fmt.Errorf("unmarshaling mail meta at %q: %w", key, err)
		}
		for _, h := range store.MailMetaBlobHashes(&meta) {
			ref[h] = true
		}
	}
	if err := mailIter.Close(); err != nil {
		return nil, fmt.Errorf("closing mail iterator: %w", err)
	}

	for _, prefix := range []string{"/queue/pending/", "/queue/bounced/"} {
		qIter, err := ps.PrefixScan([]byte(prefix))
		if err != nil {
			return nil, fmt.Errorf("scanning %s: %w", prefix, err)
		}
		for qIter.Next() {
			if err := cancelled(); err != nil {
				_ = qIter.Close() // best-effort: we are already returning an error
				return nil, err
			}
			key := qIter.Key()
			val, err := qIter.Value()
			if err != nil {
				continue
			}
			var msg bongov1.OutboundMessage
			if err := proto.Unmarshal(val, &msg); err != nil {
				_ = qIter.Close() // best-effort: we are already returning an error
				return nil, fmt.Errorf("unmarshaling queue entry at %q: %w", key, err)
			}
			if msg.BlobHash != "" {
				ref[msg.BlobHash] = true
			}
			// Attachment-dedup splits an outbound message in two: BlobHash
			// points at a skeleton and the attachment bodies live in separate
			// blobs, which the queue worker reassembles before relaying
			// (queue/worker.go). Counting only BlobHash therefore leaves every
			// attachment of every queued message unreferenced, so the GC
			// reclaims them and the message relays with its attachments
			// missing -- outbound mail damaged in flight, with the queue entry
			// still looking healthy.
			for _, att := range msg.Attachments {
				if att.Hash != "" {
					ref[att.Hash] = true
				}
			}
		}
		if err := qIter.Close(); err != nil {
			return nil, fmt.Errorf("closing queue iterator: %w", err)
		}
	}

	// On-disk spool. The one reference source with no Pebble key at all, so a
	// set built only from Pebble treats those bodies as garbage. See
	// collectSpoolBlobs.
	//
	// The nil check stays on the concrete type: a nil *SpoolStore assigned to
	// an interface parameter yields a NON-nil interface, so passing it through
	// would turn "no spool on this role" into a nil dereference.
	if spool != nil {
		if err := collectSpoolBlobs(ctx, spool, ref); err != nil {
			return nil, err
		}
	}

	return ref, nil
}

// spoolLister is the part of pipeline.SpoolStore the reference scan needs,
// declared at the consumer. It exists so the two-pass behaviour in
// collectSpoolBlobs can be driven by a lister that moves an envelope between
// passes -- the race that behaviour closes cannot otherwise be reproduced
// deterministically, and an untestable guard is one nobody can tell has been
// removed.
type spoolLister interface {
	List(dir string) ([]*bongov1.QueueEnvelope, error)
}

// spoolScanDirs are the spool directories that can hold an envelope, in
// pipeline order. Every one counts: quarantine/ most obviously, but a deferred
// message in incoming/ or a parked one in error/ is just as reclaimable and
// just as wrong to reclaim. deliver/ stays although this binary never writes
// to it: an older binary did, and the startup sweep is not the GC's guarantee.
var spoolScanDirs = []string{"incoming", "processing", "deliver", "quarantine", "error"}

// referenceScanCtxEvery is how many Pebble keys the reference scan reads
// between checks of its context.
const referenceScanCtxEvery = 1024

// spoolScanPasses is 2 deliberately. See collectSpoolBlobs.
const spoolScanPasses = 2

// collectSpoolBlobs adds every blob named by an envelope in the on-disk spool
// to ref.
//
// It reads every directory twice and unions the results, because a single
// ordered pass has a blind spot. An envelope moves between directories by
// rename, which is atomic -- it is in exactly one directory at every instant
// -- so a move that crosses the scan's own position is invisible to it.
// Reading in pipeline order makes a FORWARD move safe: incoming -> processing
// is caught either in incoming before the move or in processing after it. A
// BACKWARD move is not. An admin releasing a message from quarantine moves it
// to incoming, and if that lands after incoming was read and before quarantine
// is, the envelope appears in neither listing and its body looks unreferenced
// -- with the message itself still very much alive.
//
// No single ordering fixes this; reversing it just exposes forward moves
// instead. A second pass does, because the envelope has come to rest by then.
// Re-reading five directories is cheap next to the cost of being wrong.
//
// A read failure in either pass aborts the scan rather than under-reporting: a
// reference set that silently lost the spool is indistinguishable from a spool
// that is genuinely empty, and the difference is whether the sweep deletes
// live mail.
//
// An envelope that vanishes between List's directory read and its file read is
// not a read failure: SpoolStore.List skips it, as it would one gone before the
// directory read. Aborting on it stopped the GC on most passes under load. The
// skip loses no reference: a renamed envelope is at rest in another directory by
// the second pass, and a removed one is finished, its body referenced from
// Pebble mail if it was delivered. A reference missed in a single scan is not
// enough to delete anyway: planBlobSweep needs the blob unreferenced on two
// consecutive passes and older than orphanGCMinAge, and deleteSweptBlobs
// re-checks every candidate against a fresh scan just before deleting.
//
// KNOWN GAP, deliberately not fixed here: this reads only the NODE-LOCAL
// spool, and the spool is not replicated. Blob GC is leader-only, so on a
// multi-node cluster the leader would build a reference set blind to every
// other node's in-flight mail and could reclaim a body another node is still
// holding. The current deployment is single-node, where leader and spool are
// the same machine, so the gap is not live. Closing it needs a design decision
// -- replicate spool state, restrict GC to blobs the leader can account for,
// or gate GC on single-node -- not a patch, and it belongs with the wider
// multi-node work in backlog B7.
func collectSpoolBlobs(ctx context.Context, spool spoolLister, ref map[string]bool) error {
	for pass := range spoolScanPasses {
		for _, dir := range spoolScanDirs {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("scanning spool cancelled: %w", err)
			}
			envs, err := spool.List(dir)
			if err != nil {
				return fmt.Errorf("scanning spool %s (pass %d of %d): %w",
					dir, pass+1, spoolScanPasses, err)
			}
			for _, env := range envs {
				if env.GetBlobHash() != "" {
					ref[env.GetBlobHash()] = true
				}
			}
		}
	}
	return nil
}

// logSweepCandidate records one blob the sweep is about to reclaim, with the
// size and mtime that let an operator judge it.
//
// This is what the 2026-08-30 incident lacked. The only line it left was
// "swept orphaned blobs candidates:17 deleted:17", so the seventeen hashes
// were unrecoverable after the fact and attributing the two lost bodies meant
// decoding spool envelopes. Per-blob detail existed but only at Debug, which
// the default configuration drops.
//
// It logs at Info in BOTH modes, not only dryrun. A deleting pass is the one
// whose record you cannot reconstruct afterwards -- the blob is gone -- so it
// is the pass that most needs the hashes written down. Size and mtime are
// there because a hash alone does not tell a reviewer whether a candidate is a
// few hundred bytes of debris or a message body, and mtime says how long it
// sat unreferenced.
//
// A failed stat never suppresses the line: an unreadable candidate is more
// interesting than a readable one, not less. Size and mtime are reported as
// -1 and the zero time, with the error alongside.
func (a *Agent) logSweepCandidate(hash string, dryRun bool) {
	var size int64 = -1
	var mtime time.Time
	var statErr error
	// The bytes on disk, which is what a deletion reclaims; Size would give
	// the raw message size of a compressed blob.
	if _, s, err := a.Blobs.Stat(hash); err == nil {
		size = s
	} else {
		statErr = err
	}
	if mt, err := a.Blobs.ModTime(hash); err == nil {
		mtime = mt
	} else if statErr == nil {
		statErr = err
	}

	attrs := []any{
		"hash", hash,
		"size_bytes", size,
		"mtime", mtime.UTC().Format(time.RFC3339),
		"dry_run", dryRun,
	}
	if statErr != nil {
		attrs = append(attrs, "stat_error", statErr)
	}
	a.logger.Info("blob-gc: reclaiming unreferenced blob", attrs...)
}

// logBlobSweepPass records that a sweep ran, at Debug so a quiet sweep stays
// quiet at Info. A pass that reclaims nothing is the expected steady state, and
// every other line in this path is gated on an action or an error, so without
// this there is no way to confirm the sweep is running at all.
//
// Split out for the same reason as deleteSweptBlobs: it makes the contract
// testable without standing up a Raft leader.
func (a *Agent) logBlobSweepPass(stored int, referenced, current map[string]bool, deleted int, dryRun bool) {
	a.logger.Debug("blob-gc: pass complete", "stored", stored, "referenced", len(referenced),
		"candidates", len(current), "deleted", deleted, "dry_run", dryRun)
}

// planBlobSweep decides which blobs to reclaim this pass. blobMTimes maps each
// stored blob hash to its file mod time. A blob is a candidate when it is
// unreferenced and older than cutoff; it is returned in toDelete only if it was
// also a candidate in the previous pass (prev) — a one-interval grace so a blob
// written just before its referencing metadata is never reclaimed. current is
// the candidate set to carry into the next pass.
//
// The GC itself does not build blobMTimes: it streams the store and applies
// planBlobCandidate per blob. This map form stays for tests and tools.
func planBlobSweep(referenced map[string]bool, blobMTimes map[string]time.Time, prev map[string]bool, cutoff time.Time) (current map[string]bool, toDelete []string) {
	current = map[string]bool{}
	for h, mt := range blobMTimes {
		toDelete = planBlobCandidate(h, mt, referenced, prev, cutoff, current, toDelete)
	}
	return current, toDelete
}

// planBlobCandidate is planBlobSweep for one blob. A hash seen twice in one
// pass (a walk can meet a blob at its old and new path while it moves) is
// listed for deletion once.
func planBlobCandidate(h string, mt time.Time, referenced, prev map[string]bool, cutoff time.Time, current map[string]bool, toDelete []string) []string {
	if referenced[h] || mt.After(cutoff) {
		return toDelete
	}
	if prev[h] && !current[h] {
		toDelete = append(toDelete, h)
	}
	current[h] = true
	return toDelete
}

// reconfirmSweep re-checks each deletion candidate against a freshly collected
// reference set, splitting toDelete into survivors (still safe to delete) and
// spared (referenced since the original scan). Order is preserved in both
// slices so the sweep log stays deterministic.
//
// This is the barrier for a reference that reappears after the original scan:
// a year-old blob that becomes referenced again during the scan is
// simultaneously absent from the reference snapshot, older than the cutoff,
// and a two-pass candidate -- exactly the combination that deleted a live mail
// body on 2026-08-30. Re-checking immediately before delete closes that
// window regardless of how the reference reappeared. A dedup write whose
// MailMeta is not yet committed has no reference to find; that case is
// covered by the mtime refresh in BlobStore.Put and the mtime re-check in
// deleteSweptBlobs.
func reconfirmSweep(toDelete []string, fresh map[string]bool) (survivors, spared []string) {
	for _, h := range toDelete {
		if fresh[h] {
			spared = append(spared, h)
			continue
		}
		survivors = append(survivors, h)
	}
	return survivors, spared
}

// revalidateSweepCandidates re-scans references and applies reconfirmSweep,
// but only when there is something to lose: an empty toDelete returns
// immediately without touching Pebble or the spool, so a quiet steady-state
// pass costs nothing extra. A failed re-scan returns an error and no
// survivors -- under-counting references is exactly the failure mode that
// loses mail, so the caller must delete nothing rather than fall back to the
// (necessarily stale) candidate list.
//
// Split out of deleteSweptBlobs, like collectReferencedBlobs itself, so the
// re-validation barrier is testable against a real PebbleStore/SpoolStore
// without standing up a Raft leader.
func revalidateSweepCandidates(ctx context.Context, ps *store.PebbleStore, spool *pipeline.SpoolStore, toDelete []string) (survivors, spared []string, err error) {
	if len(toDelete) == 0 {
		return nil, nil, nil
	}
	fresh, err := collectReferencedBlobs(ctx, ps, spool)
	if err != nil {
		return nil, nil, fmt.Errorf("re-validating sweep candidates: %w", err)
	}
	survivors, spared = reconfirmSweep(toDelete, fresh)
	return survivors, spared, nil
}

// deleteSweptBlobs re-validates every candidate against a FRESH reference scan
// and then reclaims (or in dryrun, only logs) whatever survives, returning how
// many were actually removed and which candidates were spared by
// re-validation. This is the barrier for a blob that is re-referenced during
// the sweep: it is absent from the ORIGINAL reference scan, older than the
// cutoff, and a two-pass candidate -- exactly the combination that deleted a
// live mail body on 2026-08-30.
//
// Re-validation only sees committed references. A writer that dedups against
// an existing blob (BlobStore.Put refreshes its mtime) has not committed its
// MailMeta yet, so each survivor is also re-checked against cutoff, the same
// cutoff the plan used: a blob touched since the plan is spared. The check and
// the removal are atomic with respect to the touch (DeleteIfNotModifiedSince),
// so a touch cannot slip in between them.
//
// The re-validation lives HERE, inside the only function that calls
// Blobs.Delete, rather than at the sweepOrphanedBlobs call site. A call-site
// check is a barrier someone can forget to wire up (and a refactor can
// silently drop); a check inside the delete path itself cannot be bypassed by
// any caller, present or future. Folding it in also matches the acceptance
// criterion literally: re-validate each candidate "immediately before
// deleting" it.
//
// dryRun gates ONLY the Blobs.DeleteIfNotModifiedSince call below -- re-validation and the
// spared list are computed either way. The dryrun candidate list is what an
// operator reviews to decide whether to trust the sweep before re-enabling
// deletion (task 14.9); a list that skipped re-validation would over-report
// exactly what it exists to let the operator verify.
//
// An empty toDelete returns immediately without touching Pebble or the spool
// (via revalidateSweepCandidates), so a quiet steady-state pass costs nothing
// extra. A failed re-scan returns an error and deletes nothing -- under-
// counting references is exactly the failure mode that loses mail, so this
// must not fall back to the (necessarily stale) candidate list it was handed.
//
// Split out of sweepOrphanedBlobs so the dryrun contract -- and now the
// re-validation barrier -- can be tested without standing up a Raft leader.
// The dryrun contract is load-bearing beyond the obvious: dryrun is what the
// docs tell operators to run first, and it is what this deployment falls back
// to when the GC has to be made safe in a hurry. If it ever deleted, the one
// control people reach for when they do not trust the sweep would be the
// destructive one -- and the summary line would still say dry_run=true.
func (a *Agent) deleteSweptBlobs(ctx context.Context, toDelete []string, cutoff time.Time, dryRun bool) (deleted int, spared []string, err error) {
	survivors, spared, err := revalidateSweepCandidates(ctx, a.Store, a.Spool, toDelete)
	if err != nil {
		return 0, nil, fmt.Errorf("re-validating before delete: %w", err)
	}
	for _, h := range survivors {
		// Stopping partway is safe: every survivor was re-validated, and the
		// rest are only candidates again on a later pass.
		if err := ctx.Err(); err != nil {
			return deleted, spared, nil
		}
		if dryRun {
			// Mirror the real pass: a blob touched since the plan is spared.
			if mt, err := a.Blobs.ModTime(h); err == nil && mt.After(cutoff) {
				spared = append(spared, h)
				continue
			}
			a.logSweepCandidate(h, dryRun)
			continue
		}
		a.logSweepCandidate(h, dryRun)
		ok, err := a.Blobs.DeleteIfNotModifiedSince(h, cutoff)
		if err != nil {
			a.logger.Warn("blob-gc: deleting orphaned blob failed", "hash", h, "error", err)
			continue
		}
		if !ok {
			spared = append(spared, h)
			continue
		}
		deleted++
		observability.BlobGCDeleted.Inc()
	}
	return deleted, spared, nil
}

// sweepOrphanedBlobs runs one blob-GC pass: collect referenced blobs, list the
// blob store, and reclaim blobs unreferenced for two consecutive passes and older
// than minAge. deleteSweptBlobs re-checks candidates against a fresh reference
// scan immediately before deleting (or, in dryrun, before reporting them), so a
// reference created during the pass cannot be missed. Leader-only.
func (a *Agent) sweepOrphanedBlobs(ctx context.Context, prev map[string]bool, minAge time.Duration, dryRun bool) map[string]bool {
	if a.Raft == nil || !a.IsLeader() || a.Blobs == nil || a.Store == nil {
		return map[string]bool{}
	}
	start := time.Now()
	referenced, err := collectReferencedBlobs(ctx, a.Store, a.Spool)
	if err != nil {
		if ctx.Err() != nil {
			return map[string]bool{} // shutting down: nothing was swept
		}
		a.logger.Warn("blob-gc: collecting references failed", "error", err)
		// Discard the candidate set rather than carrying it forward, matching
		// the non-leader early-return above. The two failure modes are not
		// symmetric: an empty set costs at most one extra grace interval
		// before a real orphan is reclaimed, while a carried-forward set lets
		// "unreferenced for two consecutive passes" be satisfied by evidence
		// from an arbitrary run of failed passes ago, with no recent
		// confirmation -- and on a path with no undo (blobs are
		// content-addressed and shared across users; GC is the only
		// deleter), a delayed deletion is recoverable and an unconfirmed one
		// is not.
		return map[string]bool{}
	}
	// Stream the store one directory batch at a time and decide per blob:
	// memory holds the reference set and the orphan candidates, never every
	// stored hash. The same walk gives the gauges and re-seeds Stats.
	cutoff := time.Now().Add(-minAge)
	current := map[string]bool{}
	var toDelete []string
	var stored int
	var totalBytes int64
	if err := a.Blobs.Walk(ctx, func(b store.BlobInfo) error {
		stored++
		totalBytes += b.Size
		toDelete = planBlobCandidate(b.Hash, b.ModTime, referenced, prev, cutoff, current, toDelete)
		if a.blobGCWalkVisit != nil {
			a.blobGCWalkVisit(b)
		}
		return nil
	}); err != nil {
		if ctx.Err() != nil {
			return map[string]bool{} // shutting down: nothing was swept
		}
		a.logger.Warn("blob-gc: listing blobs failed", "error", err)
		// Same reasoning as the collectReferencedBlobs failure above.
		return map[string]bool{}
	}
	// A walk cut short by shutdown may return nil, so check explicitly: its
	// partial candidate set must never reach the delete step.
	if ctx.Err() != nil {
		return map[string]bool{}
	}
	// The gauges describe the store as walked, before this pass deletes
	// anything.
	a.Blobs.SeedStats(stored, totalBytes)
	observability.BlobCount.Set(float64(stored))
	observability.BlobBytes.Set(float64(totalBytes))
	observability.BlobGCReferenced.Set(float64(len(referenced)))
	// Observed only from here: a pass that failed to mark or list did no
	// sweep, and its short duration would skew the histogram.
	defer func() { observability.BlobGCPassSeconds.Observe(time.Since(start).Seconds()) }()
	candidates := len(toDelete)

	if a.blobSweepBeforeDelete != nil {
		a.blobSweepBeforeDelete()
	}
	if ctx.Err() != nil {
		return map[string]bool{}
	}
	deleted, spared, err := a.deleteSweptBlobs(ctx, toDelete, cutoff, dryRun)
	if ctx.Err() != nil {
		// A shutdown, not a scan problem: nothing more is deleted.
		return map[string]bool{}
	}
	if err != nil {
		a.logger.Warn("blob-gc: re-validation scan failed, deleting nothing this pass",
			"error", err, "candidates", candidates)
	} else if len(spared) > 0 {
		a.logger.Info("blob-gc: spared by re-validation (new reference or mtime refresh)",
			"hashes", spared, "count", len(spared))
	}

	if candidates > 0 {
		a.logger.Info("blob-gc: swept orphaned blobs", "candidates", candidates, "deleted", deleted, "dry_run", dryRun)
	}
	a.logBlobSweepPass(stored, referenced, current, deleted, dryRun)
	return current
}

// sweepOrphanedUsers runs one pass reconciling the SQLite users index against
// Pebble: a users row whose /user/{id}/profile is missing is an orphan (it would
// list in the admin UI but 404 on click, and cannot authenticate). Such a row is
// deleted — along with any aliases that targeted it — but only on a second
// consecutive sighting, so a user still mid-creation (row written before profile)
// is never removed. Returns the IDs seen orphaned this pass. Leader-only.
func (a *Agent) sweepOrphanedUsers(prev map[string]bool) map[string]bool {
	if a.Raft == nil || !a.IsLeader() || a.Store == nil {
		return map[string]bool{}
	}

	userIDs, err := a.Metadata.System.ListUserIDs()
	if err != nil {
		a.logger.Warn("orphan-gc: listing users failed", "error", err)
		return prev
	}

	current := map[string]bool{}
	deleted := 0
	for _, userID := range userIDs {
		// A present profile means the user is real — never a candidate.
		if _, err := a.Store.Get([]byte("/user/" + userID + "/profile")); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			a.logger.Warn("orphan-gc: profile check failed", "user", userID, "error", err)
			continue
		}

		current[userID] = true
		if !prev[userID] {
			continue // first sighting — wait one more interval before deleting
		}

		db := a.Metadata.System.DB()
		if _, err := db.Exec("DELETE FROM users WHERE id = ?", userID); err != nil {
			a.logger.Warn("orphan-gc: deleting orphaned user row failed", "user", userID, "error", err)
			continue
		}
		// Aliases pointing at a now-gone user are undeliverable; drop them too.
		aliasesDeleted := int64(0)
		if res, err := db.Exec("DELETE FROM aliases WHERE target_user_id = ?", userID); err != nil {
			a.logger.Warn("orphan-gc: deleting aliases for orphaned user failed", "user", userID, "error", err)
		} else if n, err := res.RowsAffected(); err == nil {
			aliasesDeleted = n
		}
		a.logger.Info("orphan-gc: user row reclaimed", "user", userID, "aliases_deleted", aliasesDeleted)
		deleted++
	}
	if deleted > 0 {
		a.logger.Info("orphan-gc: reclaimed orphaned user rows", "count", deleted)
	}
	return current
}

// sweepGhostUserTrees reclaims /user/{id}/ key trees whose owner does not
// exist -- no profile AND no users row.
//
// sweepOrphanedUsers cannot see these. It iterates ListUserIDs(), i.e. the
// users table, so it only catches the opposite orphan: a row whose profile is
// gone. A tree with no row at all is invisible to it, and that is exactly what
// deleting an account produced while a stale address-index record still routed
// mail to the dead ID -- delivery kept writing fresh keys under a user nothing
// lists. Those keys also pin blobs, because collectReferencedBlobs counts every
// /user/*/mail/* entry as a live reference, so blob GC can never reclaim them
// either.
//
// Two consecutive sightings before deleting, matching the other sweeps: one
// pass proves nothing if a user is mid-creation, with the profile write not yet
// applied while mailbox keys already exist.
//
// Leader-only. Deletes go through Raft; the per-user metadata database and
// search index are removed afterwards, and a failure there is logged rather
// than fatal -- the next pass retries, since both deletes are idempotent.
func (a *Agent) sweepGhostUserTrees(prev map[string]bool) map[string]bool {
	if a.Raft == nil || !a.IsLeader() || a.Store == nil || a.Metadata == nil || a.Metadata.System == nil {
		return map[string]bool{}
	}

	// Every user ID appearing under /user/, from the key structure alone.
	iter, err := a.Store.PrefixScan([]byte("/user/"))
	if err != nil {
		a.logger.Warn("orphan-gc: scanning user trees failed", "error", err)
		return prev
	}
	treeIDs := map[string]bool{}
	for iter.Next() {
		parts := strings.Split(string(iter.Key()), "/")
		if len(parts) >= 3 && parts[2] != "" {
			treeIDs[parts[2]] = true
		}
	}
	if err := iter.Close(); err != nil {
		a.logger.Warn("orphan-gc: closing user tree iterator", "error", err)
		return prev
	}

	rows, err := a.Metadata.System.ListUserIDs()
	if err != nil {
		a.logger.Warn("orphan-gc: listing users failed", "error", err)
		return prev
	}
	hasRow := make(map[string]bool, len(rows))
	for _, id := range rows {
		hasRow[id] = true
	}

	current := map[string]bool{}
	for userID := range treeIDs {
		if hasRow[userID] {
			continue
		}
		if _, err := a.Store.Get([]byte("/user/" + userID + "/profile")); err == nil {
			continue // a profile exists: real user, just missing its row (sweepOrphanedUsers' job)
		} else if !errors.Is(err, store.ErrNotFound) {
			a.logger.Warn("orphan-gc: ghost profile check failed", "user", userID, "error", err)
			continue
		}

		current[userID] = true
		if !prev[userID] {
			a.logger.Warn("orphan-gc: ghost user tree seen; will reclaim next pass if still orphaned",
				"user", userID)
			continue
		}
		a.reclaimGhostUserTree(userID)
	}
	return current
}

// reclaimGhostUserTree deletes one confirmed ghost's Pebble keys, metadata
// database and search index.
func (a *Agent) reclaimGhostUserTree(userID string) {
	iter, err := a.Store.PrefixScan([]byte("/user/" + userID + "/"))
	if err != nil {
		a.logger.Warn("orphan-gc: scanning ghost tree failed", "user", userID, "error", err)
		return
	}
	var keys [][]byte
	for iter.Next() {
		k := make([]byte, len(iter.Key()))
		copy(k, iter.Key())
		keys = append(keys, k)
	}
	if err := iter.Close(); err != nil {
		a.logger.Warn("orphan-gc: closing ghost tree iterator", "user", userID, "error", err)
		return
	}

	deleted := 0
	for _, k := range keys {
		if err := a.ApplyCommand(&bongov1.RaftCommand{Op: bongov1.Op_OP_DELETE, Key: k}, 5*time.Second); err != nil {
			a.logger.Warn("orphan-gc: deleting ghost key failed", "user", userID, "key", string(k), "error", err)
			continue
		}
		deleted++
	}

	if err := a.Metadata.DeleteUser(userID); err != nil {
		a.logger.Warn("orphan-gc: removing ghost metadata index failed", "user", userID, "error", err)
	}
	if a.Search != nil {
		if err := a.Search.DeleteUser(userID); err != nil {
			a.logger.Warn("orphan-gc: removing ghost search index failed", "user", userID, "error", err)
		}
	}

	a.logger.Warn("orphan-gc: reclaimed ghost user tree",
		"user", userID, "keys_deleted", deleted, "keys_found", len(keys))
}

// sweepSendLogs deletes web-compose send log entries (store.SendLogKey) older
// than ttl, through Raft, and returns how many it removed. The entries only
// need to outlive a retry, so age alone decides; there is no reference to
// check. Leader-only. A user whose tree is already gone is covered by the ghost
// tree sweep.
func (a *Agent) sweepSendLogs(now time.Time, ttl time.Duration) int {
	return a.sweepAgedUserKeys(now, ttl, "send log", store.SendLogPrefix,
		func(v []byte) (time.Time, error) {
			at, _, err := store.DecodeSendLogRecord(v)
			return at, err
		})
}

// sweepVacationSent deletes vacation reply tracking records
// (store.VacationSentKey) older than ttl and returns how many it removed. A
// record older than the longest reply interval can no longer suppress
// anything. Leader-only. Disabling vacation deletes a user's records at once;
// this reclaims the rest, including any the disable could not delete.
func (a *Agent) sweepVacationSent(now time.Time, ttl time.Duration) int {
	return a.sweepAgedUserKeys(now, ttl, "vacation tracking", store.VacationSentPrefix, store.DecodeVacationSent)
}

// sweepReminderSent deletes email reminder records (store.ReminderSentKey)
// older than ttl and returns how many it removed. Leader-only.
func (a *Agent) sweepReminderSent(now time.Time, ttl time.Duration) int {
	return a.sweepAgedUserKeys(now, ttl, "reminder sent", store.ReminderSentPrefix, store.DecodeReminderSent)
}

// sweepDeviceLinks deletes device link records (store.DeviceLinkPrefix) more
// than ttl past their expiry and returns how many it removed. The grace keeps a
// used or expired state readable by a desktop tab that was in the background.
// Leader-only. A delete racing a consume is safe: an absent record is refused.
func (a *Agent) sweepDeviceLinks(now time.Time, ttl time.Duration) int {
	return a.sweepAgedUserKeys(now, ttl, "device link", store.DeviceLinkPrefix, store.DecodeDeviceLinkExpiry)
}

// sweepAgedUserKeys deletes, through Raft, every key under each user's prefix
// whose record is older than ttl, and returns how many it removed. A record
// that does not decode is treated as expired: it would otherwise never be
// reclaimed. Leader-only; age alone decides, there is no reference to check.
func (a *Agent) sweepAgedUserKeys(now time.Time, ttl time.Duration, label string,
	prefix func(userID string) []byte, decode func([]byte) (time.Time, error)) int {
	if a.Raft == nil || !a.IsLeader() {
		return 0
	}
	userIDs, err := a.Metadata.System.ListUserIDs()
	if err != nil {
		a.logger.Warn("orphan-gc: listing users for sweep failed", "sweep", label, "error", err)
		return 0
	}
	cutoff := now.Add(-ttl)
	deleted := 0
	for _, userID := range userIDs {
		iter, err := a.Store.PrefixScan(prefix(userID))
		if err != nil {
			a.logger.Warn("orphan-gc: scan failed", "sweep", label, "user", userID, "error", err)
			continue
		}
		var expired [][]byte
		for iter.Next() {
			val, err := iter.Value()
			if err != nil {
				continue
			}
			at, err := decode(val)
			if err != nil || at.Before(cutoff) {
				expired = append(expired, append([]byte(nil), iter.Key()...))
			}
		}
		if err := iter.Close(); err != nil {
			a.logger.Warn("orphan-gc: closing iterator failed", "sweep", label, "user", userID, "error", err)
			continue
		}
		for _, k := range expired {
			if err := a.ApplyCommand(&bongov1.RaftCommand{Op: bongov1.Op_OP_DELETE, Key: k}, 5*time.Second); err != nil {
				a.logger.Warn("orphan-gc: delete failed", "sweep", label, "user", userID, "error", err)
				continue
			}
			deleted++
		}
	}
	if deleted > 0 {
		a.logger.Info("orphan-gc: reclaimed entries", "sweep", label, "count", deleted)
	}
	return deleted
}

// sweepOrphanedMail runs one orphan-reclamation pass and returns the set of
// GUIDs seen orphaned this pass (for the caller's next-pass comparison). Only
// GUIDs orphaned in both the previous and current pass are deleted. Leader-only.
func (a *Agent) sweepOrphanedMail(prev map[string]bool, minAge time.Duration) map[string]bool {
	if a.Raft == nil || !a.IsLeader() {
		return map[string]bool{}
	}

	userIDs, err := a.Metadata.System.ListUserIDs()
	if err != nil {
		a.logger.Warn("orphan-gc: listing users failed", "error", err)
		return prev
	}

	current := map[string]bool{}
	deleted := 0
	for _, userID := range userIDs {
		orphans, err := a.Mailboxes.OrphanedMailGUIDs(userID, minAge)
		if err != nil {
			a.logger.Warn("orphan-gc: detecting orphans failed", "user", userID, "error", err)
			continue
		}
		for _, guid := range orphans {
			mark := userID + "/" + guid
			current[mark] = true
			if !prev[mark] {
				continue // first sighting — wait one more interval before deleting
			}
			key := []byte(fmt.Sprintf("/user/%s/mail/%s", userID, guid))
			cmd := &bongov1.RaftCommand{Op: bongov1.Op_OP_DELETE, Key: key}
			if err := a.ApplyCommand(cmd, 5*time.Second); err != nil {
				a.logger.Warn("orphan-gc: deleting mail meta failed", "user", userID, "guid", guid, "error", err)
				continue
			}
			a.logger.Info("orphan-gc: mail meta reclaimed", "user", userID, "guid", guid, "key", string(key))
			deleted++
		}
	}
	if deleted > 0 {
		a.logger.Info("orphan-gc: reclaimed orphaned mail metadata", "count", deleted)
	}
	return current
}

// runUsageRecompute periodically recomputes per-domain aggregate storage usage
// and writes it via Raft to /system/domain/{d}/usage. Leader-only (mirrors the
// orphan-GC scheduling pattern). Idempotent: always overwrites the stored value.
//
// Usage is eventually consistent: the recompute job runs on a ~10-minute ticker
// so short-lived spikes may not be reflected immediately. That is accepted.
func (a *Agent) runUsageRecompute(ctx context.Context, interval time.Duration) {
	if a.DomainQuota == nil || a.Store == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.recomputeDomainUsage()
		}
	}
}

// recomputeDomainUsage is one pass of the usage-recompute job. It scans all
// user records in Pebble, sums stored sizes per primary domain and per user,
// and writes the results via Raft. Leader-only; exits immediately on non-leader nodes.
func (a *Agent) recomputeDomainUsage() {
	if a.Raft == nil || !a.IsLeader() || a.Store == nil || a.DomainQuota == nil {
		return
	}
	computeAndWriteUsage(a.Store, a.DomainQuota, a, a.logger)
}

// computeAndWriteUsage scans the /user/{id}/mail/{guid} MailMeta keys in
// pebble and sums raw_message.size per primary domain (derived from the owner's
// /user/{id}/profile). It also adds the stored (marshalled) size of each
// /user/{id}/event/{guid}, /user/{id}/contact/{guid} and /user/{id}/task/{guid} record: those live
// inline in Pebble rather than as blobs, and web, CalDAV and CardDAV writes are
// quota-gated, so they must count. Stored size, not ical_raw/vcard_raw, because
// web-form records have no raw field. The per-domain totals are written via
// quotaStore.SetUsage.
//
// The same scan sums each user's bytes with exactly the same filters, so the
// users of a domain add up to its total, and writes /user/{id}/usage for every
// user with a profile (0 for a user with no data) through applier as one
// composite command per pass (chunked only beyond store.MaxUserUsageEntries).
// A user whose domain is empty still gets a per-user figure; only the domain
// map skips them. The per-user write is best-effort: a failure is logged and
// the next pass retries, and the FSM drops entries for users deleted since the
// scan.
//
// IMAP COPY/MOVE add a MailboxMessage, not a MailMeta, so they are not counted.
//
// Extracted from recomputeDomainUsage so it can be called directly in tests
// without needing a live Raft cluster.
//
// Only raw_message.size is summed — attachments are extracted blobs embedded in
// the raw message and summing both would double-count.
func computeAndWriteUsage(pebble *store.PebbleStore, quotaStore *store.DomainQuotaStore, applier store.RaftApplier, logger *slog.Logger) {
	iter, err := pebble.PrefixScan([]byte("/user/"))
	if err != nil {
		logger.Warn("usage-recompute: scan failed", "error", err)
		return
	}

	// domainBytes accumulates bytes per lowercased primary domain.
	domainBytes := make(map[string]int64)
	// profileCache caches the primary domain per userID to avoid re-reading the
	// profile for every mail key of the same user.
	profileCache := make(map[string]string)
	// userBytes accumulates bytes per user, seeded with 0 for every profile so
	// a user with no data gets an explicit 0.
	userBytes := make(map[string]int64)

	for iter.Next() {
		key := string(iter.Key())
		// We only care about mail, event, contact and task records. The schedule
		// inbox (schedinbox) is left out on purpose: its items copy iTIP parts of
		// mail that is already counted, and Place never adds to usage.
		rest := strings.TrimPrefix(key, "/user/")
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) == 2 && parts[1] == "profile" {
			if _, ok := userBytes[parts[0]]; !ok {
				userBytes[parts[0]] = 0
			}
			continue
		}
		if len(parts) != 3 {
			continue
		}
		kind := parts[1]
		if kind != "mail" && kind != "event" && kind != "contact" && kind != "task" {
			continue
		}
		userID := parts[0]

		// Size of this record: mail counts the raw message only (NOT attachments,
		// which are embedded in the raw message; summing both would double-count).
		// Events, contacts and tasks live inline in Pebble and carry no blobs, so
		// their stored size is the marshalled record. Counting the raw iCal/vCard
		// alone would score a web-form record (no raw) as zero.
		val, vErr := iter.Value()
		if vErr != nil {
			continue
		}
		var size int64
		if kind == "mail" {
			var meta bongov1.MailMeta
			if uErr := proto.Unmarshal(val, &meta); uErr != nil {
				continue
			}
			if meta.RawMessage != nil {
				size = meta.RawMessage.Size
			}
		} else {
			size = int64(len(val))
		}

		// Per-user figure first: it does not depend on the domain.
		userBytes[userID] += size

		// Derive the primary domain from the profile. Use cached value if available.
		domain, ok := profileCache[userID]
		if !ok {
			profileData, pErr := pebble.Get([]byte("/user/" + userID + "/profile"))
			if pErr != nil {
				profileCache[userID] = "" // mark as unknown so we don't retry
				continue
			}
			var profile bongov1.UserProfile
			if uErr := proto.Unmarshal(profileData, &profile); uErr != nil {
				profileCache[userID] = ""
				continue
			}
			domain = strings.ToLower(store.DomainFromEmail(profile.Email))
			profileCache[userID] = domain
		}
		if domain == "" {
			continue
		}
		domainBytes[domain] += size
	}
	iter.Close()

	// Write usage for EVERY managed domain — including those that dropped to zero
	// mail since the last run — so a cleared domain's usage is reset to 0 rather
	// than left stale (a stale non-zero usage would keep rejecting inbound mail
	// forever after the domain's mail was deleted).
	toWrite := make(map[string]int64, len(domainBytes))
	for d, b := range domainBytes {
		toWrite[d] = b
	}
	if mIter, mErr := pebble.PrefixScan([]byte("/system/domain/")); mErr == nil {
		for mIter.Next() {
			name := strings.TrimPrefix(string(mIter.Key()), "/system/domain/")
			if strings.Contains(name, "/") {
				continue // skip /dkim, /owner, /quota, /usage sub-keys
			}
			if _, ok := toWrite[name]; !ok {
				toWrite[name] = 0 // managed domain with no mail → reset usage to 0
			}
		}
		mIter.Close()
	} else {
		logger.Warn("usage-recompute: list managed domains failed", "error", mErr)
	}

	// Write the per-domain totals via Raft.
	written := 0
	for domain, usageBytes := range toWrite {
		if err := quotaStore.SetUsage(domain, usageBytes); err != nil {
			logger.Warn("usage-recompute: set usage failed", "domain", domain, "error", err)
		} else {
			written++
		}
	}
	if written > 0 {
		logger.Info("usage-recompute: updated domain usage", "domains", written)
	}

	cmds, err := store.BuildUserUsageCommands(userBytes)
	if err != nil {
		logger.Warn("usage-recompute: building user usage failed", "error", err)
		return
	}
	for i, cmd := range cmds {
		if err := applier.ApplyCommand(cmd, 5*time.Second); err != nil {
			logger.Warn("usage-recompute: set user usage failed; next pass retries", "chunk", i, "chunks", len(cmds), "error", err)
			return
		}
	}
	if len(cmds) > 0 {
		logger.Info("usage-recompute: updated user usage", "users", len(userBytes), "commands", len(cmds))
	}
}

// ensureConfiguredDomain seeds the server's configured mail domain into the
// managed-domain system on startup, so it is a first-class domain everywhere
// (admin UI, client autoconfiguration, alias/user forms) without an operator
// having to add it by hand. It is idempotent — a domain that already exists is
// left untouched, never overwriting operator state — and leader-only, since the
// write goes through Raft. The domain is taken from the DKIM domain, falling
// back to the registered domain of the mail hostname.
func (a *Agent) ensureConfiguredDomain() {
	if a.Raft == nil || !a.IsLeader() {
		return
	}

	domain := strings.ToLower(strings.TrimSpace(a.Config.SMTP.DKIM.Domain))
	if domain == "" {
		if h := strings.ToLower(strings.TrimSpace(a.Config.SMTP.Hostname)); h != "" {
			if reg, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
				domain = strings.ToLower(reg)
			}
		}
	}
	if domain == "" {
		return
	}

	key := []byte(fmt.Sprintf("/system/domain/%s", domain))

	// Idempotent: if the domain already exists, only make sure the derived SQLite
	// index has it, then stop — never overwrite an operator's enabled/disabled state.
	if a.Store != nil {
		if _, err := a.Store.Get(key); err == nil {
			a.indexConfiguredDomain(domain)
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			a.logger.Warn("startup: could not check configured domain", "domain", domain, "error", err)
			return
		}
	}

	a.seedConfiguredDomain(domain, a)
}

// seedConfiguredDomain writes the domain key for a configured domain whose key
// is absent. Config and grants left by a delete from before the cascade
// existed must not be inherited, so it purges first and does not create the
// key if the purge fails (the next boot retries).
func (a *Agent) seedConfiguredDomain(domain string, applier store.RaftApplier) {
	if a.Store != nil {
		if err := store.PurgeDomainConfig(a.Store, applier, domain); err != nil {
			a.logger.Warn("startup: failed to clear stale config for configured domain", "domain", domain, "error", err)
			return
		}
	}
	cmd := &bongov1.RaftCommand{Op: bongov1.Op_OP_PUT, Key: []byte("/system/domain/" + domain), Value: []byte("enabled")}
	if err := applier.ApplyCommand(cmd, 5*time.Second); err != nil {
		a.logger.Warn("startup: failed to seed configured mail domain", "domain", domain, "error", err)
		return
	}
	a.indexConfiguredDomain(domain)
	a.logger.Info("startup: seeded configured mail domain as managed", "domain", domain)
}

// indexConfiguredDomain best-effort inserts a domain into the derived SQLite
// index used by the admin UI. INSERT OR IGNORE preserves any existing row (and
// its enabled flag) rather than resetting it.
func (a *Agent) indexConfiguredDomain(domain string) {
	if a.Metadata == nil || a.Metadata.System == nil {
		return
	}
	if _, err := a.Metadata.System.DB().Exec(
		"INSERT OR IGNORE INTO domains (name, enabled, created_at) VALUES (?, 1, ?)",
		domain, time.Now().Unix(),
	); err != nil {
		a.logger.Warn("startup: failed to index configured domain", "domain", domain, "error", err)
	}
}

// newRecipientResolver builds a resolver wired with smtp.postmaster_account.
func (a *Agent) newRecipientResolver(sys *store.SystemIndex) *store.RecipientResolver {
	r := store.NewRecipientResolver(a.AddressStore, a.Store, sys)
	if a.Config != nil {
		r.SetPostmasterAccount(a.Config.SMTP.PostmasterAccount)
	}
	return r
}

// newBounceGenerator builds the bounce generator Run shares with the queue
// worker, with the postmaster copy configured before it is shared.
func (a *Agent) newBounceGenerator(d mail.Deliverer) *mail.BounceGenerator {
	domain := mail.ResolveServerDomain(a.Config.SMTP.DKIM.Domain, a.Config.SMTP.Hostname)
	g := mail.NewBounceGenerator(d, a.Blobs, a.logger, domain, a.DKIMRegistry)
	a.configureBouncePostmasterCopy(g)
	a.configureBounceExternalRelay(g)
	return g
}

// configureBounceExternalRelay lets g relay reports to senders outside the
// hosted domains through the outbound queue. Without a queue (an edge node)
// nothing is enabled and such reports are dropped.
//
// The two limiters are new instances with the SRS bounce limits, built whether
// or not SRS is configured, so reports and SRS-reversed bounces never share a
// bucket. 0 disables a cap, as for SRS. They are per node and in memory, so a
// cluster allows up to its node count times the global cap.
func (a *Agent) configureBounceExternalRelay(g *mail.BounceGenerator) {
	if a.QueueStore == nil || a.Store == nil {
		return
	}
	resolver := a.newRecipientResolver(nil)
	g.SetExternalRelay(a.QueueStore,
		func(addr string) bool { return a.bounceSenderIsLocal(resolver, addr) },
		mail.NewRateLimiter(a.Config.SMTP.SRSBouncesPerAddressPerHour),
		mail.NewRateLimiter(a.Config.SMTP.SRSBouncesPerHour))
}

// bounceSenderIsLocal reports whether a report to addr belongs in the local
// inbound pipeline: the domain is hosted (even if disabled, since it is ours),
// the address is a known identity, or it resolves to a local user (a send-as
// identity on an external domain). A store error counts as local, so
// uncertainty never turns into mail leaving the server.
func (a *Agent) bounceSenderIsLocal(resolver *store.RecipientResolver, addr string) bool {
	addr = strings.ToLower(strings.TrimSpace(addr))
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return true
	}
	if hosted, err := store.DomainHosted(a.Store, strings.TrimSuffix(addr[at+1:], ".")); err != nil || hosted {
		return true
	}
	if a.AddressStore != nil {
		if _, found, err := a.AddressStore.Get(addr); err != nil || found {
			return true
		}
	}
	_, err := resolver.ResolveRecipient(addr)
	return err == nil
}

// configureBouncePostmasterCopy applies queue.bounce_copy_postmaster to g. The
// hosted check is read-only. A disabled domain counts as not hosted: it
// receives no mail, so postmaster@ there would be dropped; the copy goes to
// smtp.postmaster_account instead. An alias domain whose alias_of target is
// disabled counts only if postmaster@ the alias still resolves (its own live
// owner). A store error also counts as not hosted.
func (a *Agent) configureBouncePostmasterCopy(g *mail.BounceGenerator) {
	if !a.Config.Queue.BounceCopyToPostmaster() {
		return
	}
	g.SetPostmasterCopy(true, a.bounceCopyHostedDomain, a.newRecipientResolver(nil).PostmasterAccount())
}

// bounceCopyHostedDomain reports whether a bounce copy may go to postmaster@
// domain: the domain is hosted here and not disabled. An alias domain whose
// alias_of target is disabled counts only while postmaster@ the alias still
// has a live target (its own owner), as the recipient resolver decides.
func (a *Agent) bounceCopyHostedDomain(domain string) bool {
	if a.Store == nil {
		return false
	}
	ok, err := store.DomainHosted(a.Store, domain)
	if err != nil || !ok {
		return false
	}
	disabled, err := store.DomainDisabled(a.Store, domain)
	if err != nil || disabled {
		return false
	}
	target, isAlias, err := store.DomainAliasOf(a.Store, domain)
	if err != nil {
		return false
	}
	if !isAlias {
		return true
	}
	targetOff, err := store.DomainDisabled(a.Store, target)
	if err != nil {
		return false
	}
	if !targetOff {
		return true
	}
	return a.newRecipientResolver(nil).HasPostmasterTarget(domain)
}

// maxReportedDomains bounds the domain list in the postmaster warning.
const maxReportedDomains = 20

// reportPostmasterTargets warns once about hosted, enabled domains on which
// postmaster@ or abuse@ resolves to nobody, and about a configured
// smtp.postmaster_account that matches no account yet. Read-only, non-fatal,
// safe on any node.
func (a *Agent) reportPostmasterTargets() {
	if a.Store == nil {
		return
	}
	var sys *store.SystemIndex
	if a.Metadata != nil {
		sys = a.Metadata.System
	}
	logPostmasterReport(a.newRecipientResolver(sys), a.logger)
}

// logPostmasterReport writes the warnings described on reportPostmasterTargets.
func logPostmasterReport(r *store.RecipientResolver, logger *slog.Logger) {
	if acct := r.PostmasterAccount(); acct != "" {
		if _, err := r.ResolveAccount(acct); err != nil {
			logger.Warn("startup: smtp.postmaster_account matches no enabled account",
				"account", acct,
				"note", "accounts may be created after startup; postmaster@ and abuse@ use the domain owner until then")
		}
	}
	missing, err := r.DomainsWithoutPostmaster()
	if err != nil {
		logger.Warn("startup: postmaster target report failed", "error", err)
		return
	}
	if len(missing) == 0 {
		return
	}
	shown := missing
	if len(shown) > maxReportedDomains {
		shown = shown[:maxReportedDomains]
	}
	logger.Warn("startup: domains where postmaster@ or abuse@ does not resolve; mail to them is refused",
		"count", len(missing),
		"domains", shown,
		"fix", "set smtp.postmaster_account, or give each domain an owner or explicit postmaster@ and abuse@ addresses")
}

// reportMixedCaseAddresses logs any alias or account address stored with
// upper-case characters. Read-only and safe on every role: it needs nothing but
// Pebble, so unlike migrateAddressIndex it is NOT leader-gated — a follower or
// edge node reading a replicated key space should still surface the problem.
//
// See store.ReportMixedCaseAddresses for why these addresses are unreachable
// and why they are reported rather than rewritten.
func (a *Agent) reportMixedCaseAddresses() {
	if a.Store == nil {
		return
	}
	found, err := store.ReportMixedCaseAddresses(a.Store, a.logger)
	if err != nil {
		a.logger.Warn("startup: mixed-case address report failed", "error", err)
		return
	}
	if len(found) == 0 {
		return
	}
	for _, f := range found {
		a.logger.Warn("startup: address stored with upper-case characters is not resolvable as stored",
			"kind", f.Kind,
			"stored", f.Stored,
			"expected", f.Normalised,
			"target", f.Target,
			"impact", "mail to this address was relayed off-server instead of delivered locally",
			"fix", "recreate it in the admin UI using the lower-case form",
		)
	}
	a.logger.Warn("startup: mixed-case address report", "count", len(found))
}

// reconcileShadowedIdentities revokes, then reports, identity (send-as)
// records that are unverified or collide with another owner of the address.
//
// Leader-only revocation: a record that store.FindShadowedIdentities marks
// Revoke (another live account, or an alias held by another user, owns the
// address) is deleted through Raft, so its owner loses send-as on it. The
// pass runs once at startup on the node that is leader then; a node that
// gains leadership later does not run it until its next restart, the same
// limitation as migrateAddressIndex. Deleting is idempotent: a second run
// finds nothing to revoke.
//
// Every node reports the records that remain. The resolver only routes
// verified identities, after accounts and aliases, so admin-added addresses
// that were never granted send stopped receiving mail with the H1 fix; the
// operator repairs one with GrantSend or by re-adding it.
func (a *Agent) reconcileShadowedIdentities() {
	if a.Store == nil {
		return
	}
	var sys *store.SystemIndex
	if a.Metadata != nil {
		sys = a.Metadata.System
	}
	found, err := store.FindShadowedIdentities(a.Store, sys)
	if err != nil {
		a.logger.Warn("startup: shadowed identity report failed", "error", err)
		return
	}
	if a.IsLeader() && a.AddressStore != nil {
		revoked := 0
		for _, f := range found {
			if !f.Revoke {
				continue
			}
			// Best-effort: a failed delete is logged and retried on the next
			// startup; it must not block boot.
			deleted, dErr := a.revokeIfUnchanged(f)
			if dErr != nil {
				a.logger.Warn("startup: revoking shadowed identity failed",
					"address", f.Address, "user_id", f.UserID, "error", dErr)
				continue
			}
			if !deleted {
				continue
			}
			revoked++
			a.logger.Warn("startup: revoked identity address record held on another owner's address",
				"address", f.Address,
				"user_id", f.UserID,
				"conflict", f.Conflict,
				"conflict_owner", f.ConflictOwner,
			)
		}
		if revoked > 0 {
			a.logger.Warn("startup: shadowed identities revoked", "count", revoked)
		}
		// Report only what remains.
		kept := found[:0:0]
		for _, f := range found {
			if !f.Revoke {
				kept = append(kept, f)
			}
		}
		found = kept
	}
	for _, f := range found {
		a.logger.Warn("startup: identity address record does not route mail as the resolver now requires",
			"address", f.Address,
			"user_id", f.UserID,
			"verified", f.Verified,
			"conflict", f.Conflict,
			"conflict_owner", f.ConflictOwner,
			"fix", "GrantSend on the address or re-add it as admin; remove the record if it is a stale claim",
		)
	}
	if len(found) > 0 {
		a.logger.Warn("startup: shadowed identity report", "count", len(found))
	}
}

// revokeIfUnchanged deletes the identity record f was scanned from, but only if
// it is still an identity owned by the same user: a record rewritten since the
// scan (for example re-added by an admin as a primary) is left alone.
func (a *Agent) revokeIfUnchanged(f store.ShadowedIdentity) (bool, error) {
	rec, ok, err := a.AddressStore.Get(f.Address)
	if err != nil {
		return false, fmt.Errorf("re-reading %q: %w", f.Address, err)
	}
	if !ok || rec.Kind != "identity" || rec.UserId != f.UserID {
		return false, nil
	}
	if err := a.AddressStore.Delete(f.Address); err != nil {
		return false, fmt.Errorf("deleting %q: %w", f.Address, err)
	}
	return true, nil
}

// forwardTargetStore returns the forward-target store, creating it on first
// use. It is nil when there is no Pebble store (edge and agent roles).
func (a *Agent) forwardTargetStore() *store.ForwardTargetStore {
	if a.ForwardTargets == nil && a.Store != nil {
		a.ForwardTargets = store.NewForwardTargetStore(a.Store, a)
	}
	return a.ForwardTargets
}

// domainHosted reports whether this server hosts the domain. A failed read
// counts as not hosted, so the target is held for verification.
func (a *Agent) domainHosted(domain string) bool {
	if a.Store == nil {
		return false
	}
	ok, err := store.DomainHosted(a.Store, domain)
	return err == nil && ok
}

// hostedForwardTarget returns the test for forward targets that need no
// verification: the address's domain is hosted here and it resolves to a local
// user. Resolving alone would also match another user's verified send-as
// identity on an external domain. The deliver stage, the settings and rules
// handlers and the migration all use this one rule.
func (a *Agent) hostedForwardTarget(resolver *store.RecipientResolver) func(string) bool {
	return func(addr string) bool {
		at := strings.LastIndexByte(addr, '@')
		if at < 0 || !a.domainHosted(strings.ToLower(addr[at+1:])) {
			return false
		}
		_, err := resolver.ResolveRecipient(addr)
		return err == nil
	}
}

// migrateForwardTargets writes a grandfathered forward-target record for every
// existing external forward (account ForwardAddress and rule forward actions)
// so they keep working after forwards began requiring a verified target. A
// missing record means "not allowed", so without this every existing forward
// would stop. Leader-only, additive and run to completion once: a marker at
// /system/migration/fwdtargets stops later boots grandfathering forwards that
// were saved since (by an old-version node, restored from backup, or whose
// target stopped being hosted), which must go through verification. Failures
// are logged and do not abort startup, and leave the marker unset so a later
// boot retries.
func (a *Agent) migrateForwardTargets() {
	ft := a.forwardTargetStore()
	if ft == nil || a.Raft == nil || !a.IsLeader() {
		return
	}
	var sys *store.SystemIndex
	if a.Metadata != nil {
		sys = a.Metadata.System
	}
	if done, err := ft.MigrationDone(); err != nil {
		a.logger.Warn("startup: forward target migration marker unreadable", "error", err)
		return
	} else if done {
		return
	}
	resolver := a.newRecipientResolver(sys)
	n, err := ft.MigrateForwardTargets(a.hostedForwardTarget(resolver))
	if err != nil {
		a.logger.Warn("startup: forward target migration failed", "written", n, "error", err)
		return
	}
	if n > 0 {
		a.logger.Info("startup: grandfathered existing forward targets", "count", n)
	}
	if err := ft.MarkMigrationDone(); err != nil {
		a.logger.Warn("startup: forward target migration marker not written", "error", err)
	}
}

// rulesFirstMatchInterval is how often a node that has not yet seen the
// first-match marker checks whether it is leader and the migration is due.
// A variable so tests can shorten it.
var rulesFirstMatchInterval = 30 * time.Second

// migrateRulesFirstMatchPass sets stop_processing on every rule written before
// several actions per rule existed, so a message still fires only the first
// matching rule as it did. Each rule is one idempotent PUT and the marker at
// /system/migrations/rules-first-match-v1 is written last, so a failure is
// logged, leaves the marker unset and is retried by the next pass.
//
// It writes only when isLeader reports true, checked before anything is read
// or applied. It reports whether the work is finished: the marker is present
// (written by this pass or already replicated). It returns false on a
// follower, on any error, and when leadership is lost part-way; the caller
// retries. Startup does not fail on it.
func (a *Agent) migrateRulesFirstMatchPass(isLeader func() bool) (done bool) {
	if a.Rules == nil || !isLeader() {
		return false
	}
	if marked, err := a.Rules.FirstMatchMigrationDone(); err != nil {
		a.logger.Warn("rules-migration: first-match marker unreadable", "error", err)
		return false
	} else if marked {
		return true
	}
	n, err := a.Rules.MigrateFirstMatch()
	if err != nil {
		a.logger.Warn("rules-migration: first-match migration failed", "migrated", n, "error", err)
		return false
	}
	if n > 0 {
		a.logger.Info("rules-migration: set stop_processing on existing rules", "count", n)
	}
	if err := a.Rules.MarkFirstMatchMigrationDone(); err != nil {
		a.logger.Warn("rules-migration: first-match marker not written", "error", err)
		return false
	}
	return true
}

// runRulesFirstMatchMigration retries migrateRulesFirstMatchPass on every tick
// until it reports done or ctx ends, so a node that becomes leader after boot
// still runs the migration. Followers poll until the marker replicates to
// them, then stop.
func (a *Agent) runRulesFirstMatchMigration(ctx context.Context, interval time.Duration, isLeader func() bool) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if a.migrateRulesFirstMatchPass(isLeader) {
				return
			}
		}
	}
}

// calendarGrantsInterval is how often a node that has not yet seen the
// calendar-grants marker checks whether it is leader and the migration is due.
// A variable so tests can shorten it.
var calendarGrantsInterval = 30 * time.Second

// migrateCalendarGrantsPass turns legacy Calendar.shared_with entries into
// accepted freebusy grants. The marker at /system/migrations/calendar-grants-v1
// is written last, only after a run with no errors, so a failure is logged,
// leaves the marker unset and is retried by the next pass.
//
// It writes only when isLeader reports true, checked before anything is read
// or applied. It reports whether the work is finished: the marker is present.
// It returns false on a follower and on any error; the caller retries.
// Startup does not fail on it. The grants travel in /__acl__/ commands, so
// every node must run this version before the leader migrates.
func (a *Agent) migrateCalendarGrantsPass(isLeader func() bool) (done bool) {
	if a.Store == nil || a.ACL == nil || !isLeader() {
		return false
	}
	if marked, err := a.ACL.MigrationDone(); err != nil {
		a.logger.Warn("calendar-grants: marker unreadable", "error", err)
		return false
	} else if marked {
		return true
	}
	n, err := a.ACL.MigrateShares(time.Now())
	if err != nil {
		a.logger.Warn("calendar-grants: migration incomplete", "granted", n, "error", err)
		return false
	}
	if n > 0 {
		a.logger.Info("calendar-grants: converted shared_with entries to grants", "count", n)
	}
	if err := a.ACL.MarkMigrationDone(); err != nil {
		a.logger.Warn("calendar-grants: marker not written", "error", err)
		return false
	}
	return true
}

// runCalendarGrantsMigration retries migrateCalendarGrantsPass on every tick
// until it reports done or ctx ends.
func (a *Agent) runCalendarGrantsMigration(ctx context.Context, interval time.Duration, isLeader func() bool) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if a.migrateCalendarGrantsPass(isLeader) {
				return
			}
		}
	}
}

// sweepOrphanedGrants removes grants of every kind whose owner profile,
// resource or grantee profile is gone. It is the backstop for the best-effort
// revokes on user and mailbox delete, which can fail, and for the window
// between a calendar's revoke and its delete. A mailbox is probed through its
// id lookup key. Address-book resources are not probed yet. A g: grant is
// orphaned when its group record is gone.
//
// A grant must be seen orphaned on two consecutive passes, and only
// store.ErrNotFound counts as gone: any other read error keeps the grant. The
// deletes are revoke commands. Leader-only. It returns the grants seen
// orphaned this pass, to be passed in as prev on the next.
func (a *Agent) sweepOrphanedGrants(prev map[string]bool) map[string]bool {
	if a.Raft == nil || !a.IsLeader() || a.ACL == nil {
		return map[string]bool{}
	}
	refs, err := a.ACL.ListGrantRefs()
	if err != nil {
		a.logger.Warn("orphan-gc: listing grants failed", "error", err)
		return prev
	}
	current := map[string]bool{}
	removed := 0
	for _, ref := range refs {
		orphaned, err := a.ACL.GrantOrphaned(ref)
		if err != nil {
			a.logger.Warn("orphan-gc: grant check failed", "owner", ref.Owner, "resource", ref.Resource, "error", err)
			continue
		}
		if !orphaned {
			continue
		}
		id := string(store.ACLKey(ref.Kind, ref.Owner, ref.Resource, ref.Principal))
		current[id] = true
		if !prev[id] {
			continue // first sighting: wait one more interval
		}
		if err := a.ACL.RevokeRef(ref); err != nil {
			a.logger.Warn("orphan-gc: revoking orphaned grant failed", "owner", ref.Owner, "resource", ref.Resource, "error", err)
			continue
		}
		removed++
	}
	if removed > 0 {
		a.logger.Info("orphan-gc: reclaimed orphaned grants", "count", removed)
	}
	return current
}

// reportGrandfatheredForwards lists forwards that work only because they
// predate verification, so the operator can decide whether to keep them.
// Read-only.
func (a *Agent) reportGrandfatheredForwards() {
	ft := a.forwardTargetStore()
	if ft == nil {
		return
	}
	found, err := ft.ListGrandfathered()
	if err != nil {
		a.logger.Warn("startup: grandfathered forward report failed", "error", err)
		return
	}
	for _, f := range found {
		a.logger.Warn("startup: external forward predates verification and is still active",
			"user_id", f.UserID,
			"forward_to", f.Address,
			"fix", "ask the user to re-enter the address to verify it, or remove the fwdtarget record to stop the forward",
		)
	}
	if len(found) > 0 {
		a.logger.Warn("startup: grandfathered forward report", "count", len(found))
	}
}

// migrateAddressIndex populates the global address index (AddressStore) from
// existing Pebble user profiles and /system/alias/ entries. It mirrors the
// shape of ensureConfiguredDomain: leader-only, idempotent, additive, and
// best-effort (failures are logged; they never abort startup).
//
// Leadership changes after boot will NOT re-trigger this migration — the same
// known limitation as ensureConfiguredDomain. A second boot on a new leader
// will re-run it, which is safe because store.PopulateAddressIndex is idempotent.
func (a *Agent) migrateAddressIndex() {
	if a.Raft == nil || !a.IsLeader() || a.AddressStore == nil {
		return
	}

	var sys *store.SystemIndex
	if a.Metadata != nil {
		sys = a.Metadata.System
	}

	if err := store.PopulateAddressIndex(a.Store, a.AddressStore, sys, a.logger); err != nil {
		a.logger.Warn("startup: address index migration failed", "error", err)
		return
	}
	a.logger.Info("startup: address index migration complete")
}

// pruneLegacyCalendarShares removes calendar SharedWith entries that are not
// the ID of an existing profile, through Raft, logging the calendar
// and the number removed. Leader-only: a follower applies nothing.
//
// It rewrites whole calendar records, so it runs during startup before this
// node's web and DAV listeners accept requests. Other nodes of a cluster may
// already be serving, so a share or rename made there in that window can be
// overwritten (the same read-modify-write class as CalendarStore.Update). Leadership gained after boot does not re-run it,
// the same known limitation as migrateAddressIndex. It is idempotent, so no
// marker key is kept. Failures are logged and never block boot.
func (a *Agent) pruneLegacyCalendarShares() {
	if a.Store == nil || !a.IsLeader() {
		return
	}
	pruned, err := store.PruneCalendarShares(a.Store, a)
	for _, p := range pruned {
		a.logger.Info("startup: removed legacy calendar share entries",
			"user", p.UserID, "calendar", p.CalendarID, "removed", p.Removed)
	}
	if err != nil {
		a.logger.Warn("startup: calendar share cleanup incomplete", "error", err)
	}
}

// The three methods below implement store.MailboxNotifier, which the Raft FSM
// calls after applying a committed entry. They publish into the process-wide
// hub that IMAP IDLE sessions and the web SSE stream subscribe to.

// NotifyNewMail announces a message that has arrived in a mailbox.
func (a *Agent) NotifyNewMail(userID, mailbox string, uid, existsCount uint32) {
	a.notify(userID, mailbox, bongoimap.Notification{
		Type:        bongoimap.NotifNewMail,
		UID:         uid,
		ExistsCount: existsCount,
	})
}

// NotifyFlagChange announces a message whose flags have changed.
func (a *Agent) NotifyFlagChange(userID, mailbox string, uid, flags uint32) {
	a.notify(userID, mailbox, bongoimap.Notification{
		Type:  bongoimap.NotifFlagChange,
		UID:   uid,
		Flags: flags,
	})
}

// NotifyExpunge announces a message that has left a mailbox. It carries no
// sequence number; see store.MailboxNotifier for why.
func (a *Agent) NotifyExpunge(userID, mailbox string, uid uint32) {
	a.notify(userID, mailbox, bongoimap.Notification{
		Type: bongoimap.NotifExpunge,
		UID:  uid,
	})
}

func (a *Agent) notify(userID, mailbox string, notif bongoimap.Notification) {
	if a.Notifier == nil {
		return
	}
	a.Notifier.Notify(userID, mailbox, notif)
}

// joinTarget returns the scheme and address to reach m's join endpoint. With
// peer TLS it is the https peer listener, and a member that advertises none
// (an older node) is unreachable rather than tried over plaintext. Without it
// the join goes to the public web address over http, as before. That web port
// no longer serves /internal/cluster/join (it answers 404), so this fallback
// is dead and should be removed; a peerless node advertises no PeerAddr and
// nobody can join it.
func (a *Agent) joinTarget(m cluster.MemberInfo) (scheme, addr string, ok bool) {
	if a.peerTLS != nil {
		return "https", m.PeerAddr, m.PeerAddr != ""
	}
	return "http", m.HTTPAddr, m.HTTPAddr != ""
}

// newJoinRequest builds the signed cluster join request for a peer. It signs
// with the effective internal secret, so a node whose configured session
// secret is empty (dev mode generates one) still passes the peer's
// RequireInternalAuth.
func (a *Agent) newJoinRequest(m cluster.MemberInfo, id, raftAddr string) (*http.Request, error) {
	scheme, addr, ok := a.joinTarget(m)
	if !ok {
		return nil, fmt.Errorf("member %q advertises no address to join through", m.Name)
	}
	body, err := json.Marshal(map[string]string{"id": id, "addr": raftAddr})
	if err != nil {
		return nil, fmt.Errorf("marshal join request: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, scheme+"://"+addr+"/internal/cluster/join", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build join request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	security.SignInternalRequest(req, a.internalSecret)
	return req, nil
}

// sendJoin posts a join request to one peer and returns the response status.
// It uses the peer client (cluster CA, client certificate) when the node has
// peers, so a peer with a certificate from another CA fails here. Failures are
// logged with the peer name, never the secret.
func (a *Agent) sendJoin(m cluster.MemberInfo, id, raftAddr string) (int, error) {
	req, err := a.newJoinRequest(m, id, raftAddr)
	if err != nil {
		a.logger.Warn("raft auto-join: skipping peer", "peer", m.Name, "error", err)
		return 0, err
	}
	client := http.DefaultClient
	if a.peerClient != nil {
		client = a.peerClient
	}
	resp, err := client.Do(req) //nolint:gosec // internal cluster endpoint
	if err != nil {
		a.logger.Warn("raft auto-join: failed to contact peer", "peer", m.Name, "addr", req.URL.Host, "error", err)
		return 0, fmt.Errorf("contacting peer %s: %w", m.Name, err)
	}
	if err := resp.Body.Close(); err != nil {
		a.logger.Debug("raft auto-join: failed to close response body", "peer", m.Name, "error", err)
	}
	return resp.StatusCode, nil
}

// autoJoinRaft finds the Raft leader via gossip metadata and sends a join request.
func (a *Agent) autoJoinRaft() {
	if a.Gossip == nil || a.Raft == nil {
		return
	}

	// Check if we're already part of the Raft cluster.
	configFuture := a.Raft.Raft.GetConfiguration()
	if err := configFuture.Error(); err == nil {
		for _, srv := range configFuture.Configuration().Servers {
			if string(srv.ID) == a.Config.Server.Name {
				a.logger.Info("raft: already a voter, skipping auto-join")
				return
			}
		}
	}

	// Find the leader through gossip metadata.
	members := a.Gossip.Members()
	for _, m := range members {
		if m.Name == a.Config.Server.Name {
			continue
		}
		if _, _, ok := a.joinTarget(m); !ok {
			if a.peerTLS != nil {
				a.logger.Warn("raft auto-join: skipping member that advertises no peer address", "peer", m.Name)
			}
			continue
		}

		status, err := a.sendJoin(m, a.Config.Server.Name, string(a.Raft.Transport.LocalAddr()))
		if err != nil {
			continue
		}
		if status == http.StatusOK {
			a.logger.Info("raft: auto-joined cluster via peer", "peer", m.Name)
			return
		}

		// If not leader, try the next peer.
		a.logger.Debug("raft auto-join: peer is not leader", "peer", m.Name, "status", status)
	}

	a.logger.Warn("raft auto-join: could not find leader to join")
}

// runAgent handles the "agent" role startup: connects to a server via gRPC,
// registers, starts a health HTTP endpoint, and blocks until cancelled.
func (a *Agent) runAgent(ctx context.Context) error {
	a.logger.Info("starting in agent mode",
		"agents", a.Config.Server.Agents,
		"server", a.Config.AgentServer.ServerAddress,
	)

	// Set up minimal HTTP router with health endpoints only.
	r := chi.NewRouter()
	r.Use(middleware.SecurityHeaders())
	health := handlers.NewHealthHandler(a)
	r.Get("/health/live", health.Live)
	r.Get("/health/ready", health.Ready)

	port := a.Config.Web.Port
	addr := net.JoinHostPort(a.Config.Server.BindAddr, strconv.Itoa(port))
	a.httpServer = newHTTPServer(addr, r, a.logger)

	// Separate processor roles (antispam, antivirus) from other agent roles.
	// Processor roles each start their own local gRPC server and register
	// separately so the bongo server can dial them for ProcessMessage RPCs.
	var nonProcessorRoles []string
	for _, agentType := range a.Config.Server.Agents {
		switch agentType {
		case "antispam", "antivirus":
			if err := a.startProcessorAgent(ctx, agentType); err != nil {
				if ctx.Err() != nil {
					return a.shutdownDuringStartup()
				}
				return fmt.Errorf("agent: %s startup: %w", agentType, err)
			}
		default:
			nonProcessorRoles = append(nonProcessorRoles, agentType)
		}
	}

	// Register non-processor roles (smtp, imap, etc.) with the server using
	// the HTTP health-check address as the listen address.
	if len(nonProcessorRoles) > 0 {
		client, err := a.newAgentClient(a.Config.Server.Name, nonProcessorRoles, addr)
		if err != nil {
			return err
		}
		if err := client.Start(ctx); err != nil {
			if ctx.Err() != nil {
				return a.shutdownDuringStartup()
			}
			return fmt.Errorf("agent grpc client: %w", err)
		}
		a.agentClients = append(a.agentClients, client)

		// AgentGRPC holds the primary client for backward compatibility.
		a.AgentGRPC = client
	} else if len(a.agentClients) > 0 {
		// All roles are processor roles; expose the first client as AgentGRPC.
		a.AgentGRPC = a.agentClients[0]
	}

	// Start non-processor agent services.
	for _, agentType := range nonProcessorRoles {
		switch agentType {
		case "smtp":
			if err := a.startSMTPAgent(); err != nil {
				return fmt.Errorf("agent: smtp startup: %w", err)
			}
		case "imap":
			a.logger.Info("agent: agent type imap not yet implemented")
		case "pop3":
			a.logger.Info("agent: agent type pop3 not yet implemented")
		case "caldav":
			a.logger.Info("agent: agent type caldav not yet implemented")
		}
	}

	// Bind before reporting ready; see Run.
	webLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("web listen: %w", err)
	}
	if a.webListenHook != nil {
		a.webListenHook(webLn)
	}

	a.ready.Store(true)

	a.logger.Info("bongo agent started",
		"name", a.Config.Server.Name,
		"bind", a.Config.Server.BindAddr,
		"http_addr", addr,
		"agents", a.Config.Server.Agents,
	)

	// Start HTTP server in background.
	httpErrCh := make(chan error, 1)
	go func() {
		if err := a.httpServer.Serve(webLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErrCh <- err
		}
		close(httpErrCh)
	}()

	// Wait for context cancellation or HTTP error.
	select {
	case <-ctx.Done():
	case err := <-httpErrCh:
		if err != nil {
			serveErr := fmt.Errorf("http server: %w", err)
			a.logger.Error("web: server stopped, shutting down", "error", err)
			return errors.Join(serveErr, a.shutdownAgent())
		}
	}

	a.logger.Info("agent shutting down")
	return a.shutdownAgent()
}

// startSMTPAgent creates an AgentDeliveryPipeline backed by the gRPC client and
// starts the SMTP MX and submission listeners. The SMTP server accepts inbound
// mail and forwards each message to the server via DepositMessage RPC.
func (a *Agent) startSMTPAgent() error {
	grpcClient := a.AgentGRPC.Client()
	if grpcClient == nil {
		return fmt.Errorf("grpc client not connected")
	}

	pipeline := bongosmtp.NewAgentDeliveryPipeline(grpcClient, a.logger)

	backend, err := a.newAgentSMTPBackend(pipeline)
	if err != nil {
		return err
	}

	isDev := false // agents are never in dev mode
	a.installProxyTrust()
	a.SMTP = a.newSMTPServer(backend, isDev)
	if err := a.SMTP.Listen(); err != nil {
		return fmt.Errorf("smtp listen: %w", err)
	}
	go func() {
		if err := a.SMTP.Serve(); err != nil {
			a.logger.Error("smtp agent server error", "error", err)
		}
	}()
	a.logger.Info("smtp agent: started", "mx", a.SMTP.MXAddr(), "submission", a.SMTP.SubmissionAddr(), "submissions", a.SMTP.SubmissionsAddr())
	return nil
}

// startProcessorAgent builds a pipeline.Processor for the given role (antispam
// or antivirus), starts a local gRPC server to receive ProcessMessage RPCs, and
// registers with the bongo server advertising that gRPC address.
func (a *Agent) startProcessorAgent(ctx context.Context, role string) error {
	var proc pipeline.Processor

	switch role {
	case "antispam":
		proc = a.buildAgentAntispamProcessor()
	case "antivirus":
		// Routed through the same builder as the server-role pipeline stage
		// (agent.go's Pipeline.Stages loop, buildAntivirusProcessor) so an
		// agent-role deployment cannot silently end up with different
		// enabled/on_failure semantics than a server-role one for the same
		// config. buildAntivirusProcessor returns nil when
		// antivirus.clamav.enabled is false; unlike the server-role stage
		// loop (which just omits the stage), an agent whose entire purpose
		// is running this processor must fail to start rather than register
		// a processor role that does nothing.
		proc = buildAntivirusProcessor(a.Config, "clamav", a.logger)
		if proc == nil {
			return fmt.Errorf("agent: antivirus processor role requires antivirus.clamav.enabled = true")
		}
		a.registerClamAV(proc)
	default:
		return fmt.Errorf("unknown processor role: %s", role)
	}

	// Start a local gRPC server on a random port.
	// Bind the cluster bind host, not server.bind_addr: that is normally the
	// wildcard, which would both listen everywhere and advertise an address
	// the server cannot dial.
	bindHost, err := a.Config.ClusterBindHost()
	if err != nil {
		return fmt.Errorf("agent grpc listener needs a specific bind address (set cluster.bind_addr or server.advertise_addr): %w", err)
	}
	procSrv := agentgrpc.NewAgentProcessorServer(proc, a.agentTLSFiles(), a.logger)
	if err := procSrv.Start(net.JoinHostPort(bindHost, "0")); err != nil {
		return fmt.Errorf("start processor server: %w", err)
	}
	a.agentProcessors = append(a.agentProcessors, procSrv)

	// Register with the bongo server. Each processor role gets its own
	// registration so the server can maintain per-role agent lists.
	agentID := fmt.Sprintf("%s-%s", a.Config.Server.Name, role)
	client, err := a.newAgentClient(agentID, []string{role}, procSrv.ListenAddr())
	if err != nil {
		procSrv.Stop()
		return err
	}
	if err := client.Start(ctx); err != nil {
		procSrv.Stop()
		return fmt.Errorf("register %s agent: %w", role, err)
	}
	a.agentClients = append(a.agentClients, client)

	a.logger.Info("agent: processor started",
		"role", role,
		"grpc_addr", procSrv.ListenAddr(),
		"agent_id", agentID,
	)
	return nil
}

// startAgentRegistration starts the registration-only agent listener on the
// cluster bind host with the agent_server.tls material.
func (a *Agent) startAgentRegistration() error {
	host, err := a.Config.ClusterBindHost()
	if err != nil {
		return fmt.Errorf("agent registration: %w", err)
	}
	srv := agentgrpc.NewRegistrationServer(a.logger, agentgrpc.AgentServerConfig{
		Port:         a.Config.AgentRegistrationPort(),
		BindHost:     host,
		AgentTTL:     agentgrpc.DefaultAgentTTL,
		ReapInterval: agentgrpc.DefaultReapInterval,
		TLS:          a.agentTLSFiles(),
	})
	if err := srv.Start(); err != nil {
		return fmt.Errorf("agent registration: %w", err)
	}
	a.agentRegistration.Store(srv)
	return nil
}

// RegisteredAgents reports whether this node accepts agent registrations and
// the agents registered with it. The list is in memory and per node.
func (a *Agent) RegisteredAgents() (bool, []handlers.ServiceAgent) {
	srv := a.agentRegistration.Load()
	if srv == nil {
		return false, nil
	}
	snaps := srv.Registry().List()
	out := make([]handlers.ServiceAgent, 0, len(snaps))
	for _, s := range snaps {
		out = append(out, handlers.ServiceAgent{ID: s.ID, Roles: s.Roles, Version: s.Version, LastSeen: s.LastSeen})
	}
	return true, out
}

// agentTLSFiles returns the agent_server.tls material used by every agent
// gRPC listener and client on this node.
func (a *Agent) agentTLSFiles() agentgrpc.TLSFiles {
	return agentgrpc.TLSFiles{
		CertFile: a.Config.AgentServer.TLS.CertFile,
		KeyFile:  a.Config.AgentServer.TLS.KeyFile,
		CAFile:   a.Config.AgentServer.TLS.CAFile,
	}
}

// newAgentClient builds the registration client for the given roles. It
// fails at construction, naming the key, when the mutual TLS files are
// incomplete.
func (a *Agent) newAgentClient(agentID string, roles []string, listenAddr string) (*agentgrpc.AgentClient, error) {
	cfg := agentgrpc.DefaultAgentClientConfig()
	cfg.ServerAddr = a.Config.AgentServer.ServerAddress
	cfg.AgentID = agentID
	cfg.Roles = roles
	cfg.ListenAddr = listenAddr
	cfg.Version = version.Version
	cfg.TLS = a.agentTLSFiles()
	client, err := agentgrpc.NewAgentClient(cfg, a.logger)
	if err != nil {
		return nil, fmt.Errorf("agent grpc client: %w", err)
	}
	return client, nil
}

// shutdownAgent performs graceful shutdown for agent-role nodes.
// shutdownDuringStartup handles a cancellation that arrives while the agent
// is still registering. The RPC in flight then fails with "context
// canceled", which is a requested shutdown, not a startup failure, so
// whatever has started is stopped and no error is reported.
func (a *Agent) shutdownDuringStartup() error {
	a.logger.Info("agent shutting down during startup")
	return a.shutdownAgent()
}

func (a *Agent) shutdownAgent() error {
	var errs []error

	a.ready.Store(false)

	// Stop all gRPC registration clients (deregister heartbeats).
	for _, client := range a.agentClients {
		client.Stop()
	}
	if len(a.agentClients) > 0 {
		a.logger.Info("agent grpc clients stopped", "count", len(a.agentClients))
	}

	// Stop all processor gRPC servers.
	for _, srv := range a.agentProcessors {
		srv.Stop()
	}
	if len(a.agentProcessors) > 0 {
		a.logger.Info("agent processor servers stopped", "count", len(a.agentProcessors))
	}

	// SMTP server (agent mode).
	if a.SMTP != nil {
		if err := a.SMTP.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing smtp server: %w", err))
		} else {
			a.logger.Info("smtp server closed")
		}
	}

	// HTTP server (graceful drain).
	if a.httpServer != nil {
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer drainCancel()
		if err := a.httpServer.Shutdown(drainCtx); err != nil {
			errs = append(errs, fmt.Errorf("shutting down http server: %w", err))
		} else {
			a.logger.Info("http server shut down gracefully")
		}
	}

	// The certificate reload worker is the only bgWG worker in this role.
	if a.certsCancel != nil {
		a.certsCancel()
	}
	if a.acmeCancel != nil {
		a.acmeCancel()
	}
	if err := a.waitForWorkers(); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return fmt.Errorf("agent shutdown errors: %v", errs)
	}
	a.logger.Info("bongo agent stopped")
	return nil
}

// webTLSConfig resolves the web listener's TLS config: nil with plain_http,
// a reloadable holder (registered for SIGHUP and the poll) when files are
// configured, a throwaway self-signed certificate in dev, else nil.
func (a *Agent) webTLSConfig() (*tls.Config, error) {
	if a.Config.Web.PlainHTTP {
		a.logger.Warn("web: running in plain HTTP mode (no TLS) -- use only behind a TLS-terminating reverse proxy")
		return nil, nil
	}
	if cfg := a.acmeWebTLS(); cfg != nil {
		return cfg, nil
	}
	if a.Config.Web.TLS.CertFile != "" && a.Config.Web.TLS.KeyFile != "" {
		holder, err := security.LoadCertHolder("web", a.Config.Web.TLS.CertFile, a.Config.Web.TLS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading web TLS key pair: %w", err)
		}
		a.certs.register(holder)
		return holder.TLSConfig(), nil
	}
	if a.Config.Server.Role == "dev" {
		generatedTLS, err := security.LoadOrGenerate("", "", []string{"localhost", "127.0.0.1"})
		if err != nil {
			return nil, fmt.Errorf("generating web self-signed cert: %w", err)
		}
		return generatedTLS, nil
	}
	return nil, nil
}

// mailListenerTLS resolves the TLS config for a mail protocol listener (IMAP, POP3).
// It implements role-aware behaviour across four cases:
//
//  1. dev role: quiet ephemeral self-signed (expected for local development).
//  2. server/edge, no cert path configured: loud WARN + self-signed fallback.
//  3. server/edge, cert path configured but file absent (first-boot): loud WARN +
//     self-signed fallback; the holder keeps the paths, so the file is loaded
//     when it appears (SIGHUP or the 60-second poll).
//  4. server/edge, cert file exists but fails to load (corrupt/mismatch): hard error returned to caller.
//
// IMAP and POP3 share one holder per agent (same cluster.tls files): the first
// call builds it, later calls return a config from the same holder. The
// returned config serves through GetCertificate, so a reload reaches new
// handshakes on implicit TLS and on STARTTLS/STLS alike.
//
// Callers must fail startup on a non-nil error.
func (a *Agent) mailListenerTLS(proto, certFile, keyFile string, hosts []string) (*tls.Config, error) {
	if st := a.acme(); st != nil {
		a.mailCert = st.mail
		return st.mail.TLSConfig(), nil
	}
	if a.mailCert != nil {
		return a.mailCert.TLSConfig(), nil
	}
	selfSigned := func() (*tls.Certificate, error) {
		cfg, err := security.SelfSignedTLSConfig(hosts)
		if err != nil {
			return nil, fmt.Errorf("%s: generating self-signed TLS cert: %w", proto, err)
		}
		return &cfg.Certificates[0], nil
	}

	if a.Config.Server.Role == "dev" {
		cert, err := selfSigned()
		if err != nil {
			return nil, err
		}
		a.mailCert = security.NewStaticCertHolder(proto, cert)
		return a.mailCert.TLSConfig(), nil
	}

	if certFile == "" || keyFile == "" {
		a.logger.Warn(proto + ": no TLS certificate configured, serving a self-signed certificate that clients will NOT trust; configure a real certificate and restart")
		cert, err := selfSigned()
		if err != nil {
			return nil, err
		}
		a.mailCert = security.NewStaticCertHolder(proto, cert)
		return a.mailCert.TLSConfig(), nil
	}

	if _, err := os.Stat(certFile); os.IsNotExist(err) {
		a.logger.Warn(proto+": TLS certificate not found, serving a self-signed certificate that clients will NOT trust until the file appears (it is loaded on SIGHUP or within a minute)",
			"cert_file", certFile)
		cert, err := selfSigned()
		if err != nil {
			return nil, err
		}
		a.mailCert = security.NewFallbackCertHolder(proto, certFile, keyFile, cert)
		a.certs.register(a.mailCert)
		return a.mailCert.TLSConfig(), nil
	}

	// File exists (or stat failed for another reason such as permission denied) —
	// attempt a strict load. Any error here is a real misconfiguration.
	holder, err := security.LoadCertHolder(proto, certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("%s: TLS certificate exists but failed to load (corrupt or key mismatch): %w", proto, err)
	}
	a.mailCert = holder
	a.certs.register(holder)
	return holder.TLSConfig(), nil
}

// defaultShutdownGrace bounds how long Shutdown waits for in-flight pipeline
// messages and store-touching background workers before giving up.
const defaultShutdownGrace = 30 * time.Second

// startPipelineRunner runs the pipeline runner on its own goroutine and
// records pipelineDone, which is closed once Runner.Run has returned.
func (a *Agent) startPipelineRunner(ctx context.Context) {
	done := make(chan struct{})
	a.pipelineDone = done
	go func() {
		defer close(done)
		if err := a.PipelineRunner.Run(ctx); err != nil {
			a.logger.Error("pipeline runner error", "error", err)
		}
	}()
}

// goWorker runs fn as a background worker that Shutdown waits for. The name
// is kept in a live set so a grace timeout can say which workers are stuck.
func (a *Agent) goWorker(name string, fn func()) {
	a.bgStarted.Add(1)
	a.bgWG.Add(1)
	a.bgMu.Lock()
	if a.bgLive == nil {
		a.bgLive = make(map[string]int)
	}
	a.bgLive[name]++
	a.bgMu.Unlock()
	go func() {
		defer a.bgWG.Done()
		defer func() {
			a.bgMu.Lock()
			if a.bgLive[name]--; a.bgLive[name] <= 0 {
				delete(a.bgLive, name)
			}
			a.bgMu.Unlock()
		}()
		fn()
	}()
}

// liveWorkers returns the sorted names of workers that have not returned.
func (a *Agent) liveWorkers() []string {
	a.bgMu.Lock()
	defer a.bgMu.Unlock()
	names := make([]string, 0, len(a.bgLive))
	for n := range a.bgLive {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// waitForWorkers waits for the pipeline runner and bgWG workers under a single
// shutdownGrace deadline, logging each "stopped" line only once it is true.
func (a *Agent) waitForWorkers() error {
	grace := a.shutdownGrace
	if grace <= 0 {
		grace = defaultShutdownGrace
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()

	if a.pipelineDone != nil {
		select {
		case <-a.pipelineDone:
			a.logger.Info("pipeline runner stopped")
		case <-timer.C:
			return fmt.Errorf("pipeline runner still processing messages after %s", grace)
		}
	}

	bgDone := make(chan struct{})
	go func() {
		a.bgWG.Wait()
		close(bgDone)
	}()
	select {
	case <-bgDone:
		a.logger.Info("background workers stopped")
		return nil
	case <-timer.C:
		return fmt.Errorf("background workers still running after %s: %s", grace, strings.Join(a.liveWorkers(), ", "))
	}
}

// closeListenersAndStopWorkers closes the HTTP and protocol servers and
// cancels the pipeline runner and background workers. Shutdown calls it once.
func (a *Agent) closeListenersAndStopWorkers() []error {
	var errs []error

	// 1. HTTP server (graceful drain).
	if a.httpServer != nil {
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer drainCancel()
		if err := a.httpServer.Shutdown(drainCtx); err != nil {
			errs = append(errs, fmt.Errorf("shutting down http server: %w", err))
		} else {
			a.logger.Info("http server shut down gracefully")
		}
	}
	if err := a.shutdownControlServer(); err != nil {
		errs = append(errs, fmt.Errorf("shutting down control server: %w", err))
	}
	if err := a.shutdownRedirectServer(); err != nil {
		errs = append(errs, fmt.Errorf("shutting down redirect server: %w", err))
	}
	if err := a.shutdownPeerServer(); err != nil {
		errs = append(errs, fmt.Errorf("shutting down peer server: %w", err))
	}

	// 2. SMTP server.
	if a.SMTP != nil {
		if err := a.SMTP.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing smtp server: %w", err))
		} else {
			a.logger.Info("smtp server closed")
		}
	}

	// 3. IMAP server.
	if a.IMAP != nil {
		if err := a.IMAP.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing imap server: %w", err))
		} else {
			a.logger.Info("imap server closed")
		}
	}

	// 3.1. POP3 server.
	if a.POP3 != nil {
		if err := a.POP3.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing pop3 server: %w", err))
		} else {
			a.logger.Info("pop3 server closed")
		}
	}

	// 3.15. LDAP directory listener.
	if a.LDAPDirectory != nil {
		if err := a.LDAPDirectory.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing ldap directory server: %w", err))
		} else {
			a.logger.Info("ldap directory server closed")
		}
	}

	// 3.2. Agent registration listener.
	if srv := a.agentRegistration.Swap(nil); srv != nil {
		srv.Stop()
		a.logger.Info("agent registration listener closed")
	}

	// 3.5. Stop the pipeline runner and store-touching background workers, and
	// wait for them. This must precede Gossip, Raft and every store close: an
	// in-flight message runs under context.WithoutCancel, so cancelling is not
	// enough, and the deliver stage needs Raft alive to finish. Shutting Raft
	// down first would fail its ApplyCommand and push a part-delivered
	// envelope into error/, which is never retried.
	// Each cancel is called by name rather than from a slice so that gosec
	// (G118) can see every stored CancelFunc is called.
	if a.pipelineCancel != nil {
		a.pipelineCancel()
	}
	if a.queueWorkerCancel != nil {
		a.queueWorkerCancel()
	}
	if a.reminderCancel != nil {
		a.reminderCancel()
	}
	if a.quarantinePurgeCancel != nil {
		a.quarantinePurgeCancel()
	}
	if a.blobSyncCancel != nil {
		a.blobSyncCancel()
	}
	if a.storageLayoutCancel != nil {
		a.storageLayoutCancel()
	}
	if a.diskUsageCancel != nil {
		a.diskUsageCancel()
	}
	if a.orphanGCCancel != nil {
		a.orphanGCCancel()
	}
	if a.fetchCancel != nil {
		a.fetchCancel()
	}
	if a.exportCancel != nil {
		a.exportCancel()
	}
	if a.Exports != nil {
		// Stops running builds and waits for them; each removes its partial file.
		a.Exports.Close()
	}
	if a.subscriptionsCancel != nil {
		a.subscriptionsCancel()
	}
	if a.updateCheckCancel != nil {
		a.updateCheckCancel()
	}
	if a.certsCancel != nil {
		a.certsCancel()
	}
	if a.acmeCancel != nil {
		a.acmeCancel()
	}
	if a.usageCancel != nil {
		a.usageCancel()
	}
	if a.rulesMigrationCancel != nil {
		a.rulesMigrationCancel()
	}
	if a.tasksMigrationCancel != nil {
		a.tasksMigrationCancel()
	}
	if a.grantsMigrationCancel != nil {
		a.grantsMigrationCancel()
	}
	if a.sharedSubCleanupCancel != nil {
		a.sharedSubCleanupCancel()
	}
	if a.previewCancel != nil {
		a.previewCancel()
	}
	if a.headerBackfillCancel != nil {
		a.headerBackfillCancel()
	}
	if a.greylistCancel != nil {
		a.greylistCancel()
	}
	if a.settingsCancel != nil {
		a.settingsCancel()
	}
	if a.addrVerifyCancel != nil {
		a.addrVerifyCancel()
	}
	if a.shareInviteCancel != nil {
		a.shareInviteCancel()
	}
	return errs
}

// Shutdown closes all resources held by the agent.
//
// It cancels the pipeline runner and the store-touching background workers
// (queue worker, reminder checker, blob syncer, orphan GC, usage recompute)
// and waits for them, bounded by shutdownGrace (30s), before touching Raft or
// any store. If the grace expires, Shutdown returns an error and deliberately
// leaves Raft and the stores open: the running message is not pushed into
// error/ by a shutdown-induced failure, its envelope stays in
// spool/processing/, and RecoverCrashed requeues it on the next start. If the
// process then exits mid-delivery, the retry may deliver again to recipients
// already served (duplicates, never loss), the same as a crash today.
func (a *Agent) Shutdown() error {
	// Run's own teardown and integration helpers can both call Shutdown, so
	// serialise the calls. The listeners are closed once; the worker wait and
	// the store close are retried after a grace timeout; a finished shutdown
	// makes further calls no-ops.
	a.shutdownMu.Lock()
	defer a.shutdownMu.Unlock()
	if a.shutdownDone {
		return nil
	}

	var errs []error

	a.ready.Store(false)

	if !a.listenersClosed {
		a.listenersClosed = true
		errs = a.closeListenersAndStopWorkers()
		// Listeners are closed, so nothing queues a report any more.
		a.spamLearner.Close()
	}

	if err := a.waitForWorkers(); err != nil {
		// Leave Raft and every store open so the straggler can finish or be
		// killed cleanly; the envelope stays in spool/processing/ and
		// RecoverCrashed requeues it on the next start.
		a.logger.Error("shutdown: workers still running after grace; leaving stores open", "error", err)
		errs = append(errs, err)
		// shutdownDone stays false on purpose: a later call re-waits for the
		// workers and, once they have finished, closes Raft and the stores.
		return fmt.Errorf("shutdown errors: %v", errs)
	}

	// 4. Gossip.
	if a.Gossip != nil {
		if err := a.Gossip.Shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("shutting down gossip: %w", err))
		} else {
			a.logger.Info("memberlist shut down")
		}
	}

	// indexesClean tracks whether this shutdown may record the derived indexes
	// as complete (cluster.DerivedIndexMarkerName). Any step below that could
	// leave them behind clears it, and the next start then rebuilds. The dev
	// role is skipped: its directory is deleted below.
	indexesClean := a.Raft != nil && a.Store != nil && a.tmpDir == ""

	// 5. Raft.
	if a.Raft != nil {
		if a.unhookRaftIndexes != nil {
			a.unhookRaftIndexes()
		}
		if err := a.Raft.Shutdown(); err != nil {
			indexesClean = false
			errs = append(errs, fmt.Errorf("shutting down raft: %w", err))
		} else {
			a.logger.Info("raft node shut down")
		}
	}

	// 5b. Derived-index worker. Ordering is deliberate: after Raft so no new
	// entries can arrive, but before the search and metadata managers close so
	// the drain can still write. The entries in the backlog are already
	// committed, so dropping them would silently leave the indexes behind.
	if a.fsmIndexerCancel != nil {
		a.fsmIndexerCancel()
		if a.Raft != nil && a.Raft.FSM != nil {
			a.Raft.FSM.StopIndexer()
		}
		a.logger.Info("fsm: derived index worker stopped")
	}

	// Raft has stopped and the worker has drained, so nothing applies or
	// indexes any more and this is the index the derived stores reflect.
	var markerIndex uint64
	if indexesClean {
		markerIndex = cluster.AppliedIndex(a.Store)
	}
	// A user the indexer never caught up (or whose catch-up failed) leaves
	// entries Pebble has out of the indexes; no marker then, so the next start
	// rebuilds them. The worker's drain normally finishes every catch-up.
	if !a.derivedIndexesComplete() {
		indexesClean = false
		a.logger.Warn("fsm: search index catch-up unfinished at shutdown; the next start will rebuild the indexes")
	}

	// 6. Search manager.
	if a.Search != nil {
		if err := a.Search.Close(); err != nil {
			indexesClean = false
			errs = append(errs, fmt.Errorf("closing search manager: %w", err))
		} else {
			a.logger.Info("search manager closed")
		}
	}

	// 7. Metadata (per-user SQLite + system.db).
	if a.Metadata != nil {
		if err := a.Metadata.Close(); err != nil {
			indexesClean = false
			errs = append(errs, fmt.Errorf("closing metadata manager: %w", err))
		} else {
			a.logger.Info("metadata manager closed")
		}
	}

	// 7b. Derived-index marker, written only once both index stores have
	// closed cleanly. A failure is not a shutdown error: the next start finds
	// no marker and rebuilds, which costs time but loses nothing.
	if indexesClean {
		if err := cluster.WriteDerivedIndexMarker(a.dataDir, markerIndex); err != nil {
			a.logger.Warn("fsm: could not record derived indexes as complete; the next start will rebuild them", "error", err)
		} else {
			a.logger.Info("fsm: derived indexes recorded as complete", "applied_index", markerIndex)
		}
	}

	// 8. Pebble store.
	if a.Store != nil {
		if err := a.Store.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing pebble store: %w", err))
		} else {
			a.logger.Info("pebble store closed")
		}
	}

	// 9. Temp dir cleanup.
	if a.tmpDir != "" {
		if err := os.RemoveAll(a.tmpDir); err != nil {
			errs = append(errs, fmt.Errorf("removing temp dir: %w", err))
		} else {
			a.logger.Info("temporary storage cleaned up", "dir", a.tmpDir)
		}
	}

	// Teardown is complete even if a close reported an error; closing again
	// would only double-close.
	a.shutdownDone = true
	if len(errs) > 0 {
		return fmt.Errorf("shutdown errors: %v", errs)
	}
	a.logger.Info("bongo stopped")
	return nil
}

// raftStateAdapter wraps a RaftNode to implement handlers.RaftStateGetter.
type raftStateAdapter struct {
	raft *cluster.RaftNode
}

func (r *raftStateAdapter) State() string {
	return r.raft.Raft.State().String()
}

func (r *raftStateAdapter) LeaderAddr() string {
	_, id := r.raft.Raft.LeaderWithID()
	return string(id)
}

const (
	// davMaxAuthFailures is the number of failed DAV Basic Auth attempts from a
	// source IP tolerated before it is locked out with HTTP 429.
	davMaxAuthFailures = 5
	// davAuthFailWindow is the lockout/forget window for DAV auth failures.
	davAuthFailWindow = 15 * time.Minute
	// davMaxBodyBytes caps a DAV request body. The body is buffered by
	// serveDAVBody rather than just wrapped in http.MaxBytesReader because
	// go-webdav turns body read errors into 400 (it formats them with %v, so
	// the *http.MaxBytesError is lost) and its iCal/vCard decoders stop at
	// END:, never reading trailing bytes. Concurrent authenticated clients can
	// each pin up to this much memory; davBodyBudgetBytes bounds the total.
	// The budget counts the final buffer, not the transient old-plus-new
	// copy io.ReadAll holds while a chunked body grows.
	davMaxBodyBytes = 10 << 20
	// davBodyBudgetBytes is the process-wide ceiling on bytes held by DAV
	// request bodies at once, shared by CalDAV and CardDAV.
	davBodyBudgetBytes = 64 << 20
)

// davAuthenticator is the part of auth.LocalAuth davBasicAuth uses.
type davAuthenticator interface {
	AuthenticateDAV(username, password string) (string, *bongov1.UserProfile, string, error)
}

// davBasicAuth authenticates a DAV request via HTTP Basic Auth with per-source-IP
// brute-force throttling. On success it returns the user ID and true; on failure
// it writes the response (401, or 429 once the IP is locked out) and returns
// false.
func davBasicAuth(w http.ResponseWriter, r *http.Request, authn davAuthenticator, limiter *authlimit.Limiter, realm string, logger *slog.Logger) (string, bool) {
	ip := middleware.ClientIP(r)
	if limiter.Blocked(ip) {
		logger.Warn("dav: basic auth throttled after repeated failures", "ip", ip, "path", r.URL.Path)
		http.Error(w, "Too many authentication failures, try again later", http.StatusTooManyRequests)
		return "", false
	}

	username, password, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="`+realm+`"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return "", false
	}

	// AuthenticateDAV may skip the bcrypt comparison for a credential that
	// verified in the last five minutes; every other check, and the limiter
	// here, still runs on every request (docs/design/auth.md).
	userID, _, appPassword, err := authn.AuthenticateDAV(username, password)
	if errors.Is(err, auth.ErrBusy) {
		// No verdict on the credential: no limiter failure.
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Server busy, try again later", http.StatusServiceUnavailable)
		return "", false
	}
	if err != nil {
		if limiter.Fail(ip, username) {
			logger.Warn("dav: basic auth locked out after repeated failures", "ip", ip)
			http.Error(w, "Too many authentication failures, try again later", http.StatusTooManyRequests)
			return "", false
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="`+realm+`"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return "", false
	}

	// A success forgives failures only when it proves the secret they guessed.
	// An app password proves nothing about the account password, and forgiving
	// here would give its holder unlimited guesses at it.
	if appPassword == "" {
		limiter.Succeed(ip, username)
	}
	return userID, true
}

// davBodyBudget bounds the bytes held by buffered DAV request bodies across
// the whole process. davMaxBodyBytes only caps one request, so without it
// concurrent authenticated clients can each pin that much.
type davBodyBudget struct {
	mu          sync.Mutex
	limit, used int64
}

// newDAVBodyBudget panics if limit is below davMaxBodyBytes: such a budget
// could never admit a chunked request, which reserves the per-request max.
func newDAVBodyBudget(limit int64) *davBodyBudget {
	if limit < davMaxBodyBytes {
		panic("agent: DAV body budget smaller than the per-request body cap")
	}
	return &davBodyBudget{limit: limit}
}

// tryAcquire reserves n bytes without blocking, reporting whether it fit.
func (b *davBodyBudget) tryAcquire(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.limit {
		return false
	}
	b.used += n
	return true
}

// release returns n bytes. It panics on underflow so a double release is
// caught instead of silently inflating the budget.
func (b *davBodyBudget) release(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.used {
		panic("agent: DAV body budget released more than held")
	}
	b.used -= n
}

// serveDAVBody buffers the request body under the process-wide budget and then
// runs next, refusing anything over davMaxBodyBytes with 413 and, when the
// budget is exhausted, 503 with Retry-After before reading any of the body.
// Call it only after authentication, so an unauthenticated client never has its
// body read or can drain the budget. The reservation spans next, because the
// buffered bytes stay alive until it returns; it is released on every exit,
// including a panic.
func serveDAVBody(w http.ResponseWriter, r *http.Request, budget *davBodyBudget, logger *slog.Logger, userID string, next http.Handler) {
	if r.ContentLength > davMaxBodyBytes {
		http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	// An unknown length reserves the per-request max up front rather than
	// growing as bytes arrive, so a refusal never follows a partial read.
	reserve := int64(davMaxBodyBytes)
	if r.ContentLength >= 0 {
		reserve = r.ContentLength
	}
	if !budget.tryAcquire(reserve) {
		logger.Warn("dav: request body budget exhausted", "path", r.URL.Path, "user_id", userID)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Server busy, try again later", http.StatusServiceUnavailable)
		return
	}
	held := reserve
	defer func() { budget.release(held) }()

	r.Body = http.MaxBytesReader(w, r.Body, davMaxBodyBytes)
	var body []byte
	if r.ContentLength >= 0 {
		body = make([]byte, r.ContentLength)
		if _, err := io.ReadFull(r.Body, body); err != nil {
			davBodyReadError(w, err)
			return
		}
	} else {
		var err error
		body, err = io.ReadAll(r.Body)
		if err != nil {
			davBodyReadError(w, err)
			return
		}
		// cap, not len: ReadAll over-allocates and cap is what is pinned.
		if c := int64(cap(body)); c < held {
			budget.release(held - c)
			held = c
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	next.ServeHTTP(w, r)
}

func davBodyReadError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "Bad request", http.StatusBadRequest)
}

// autoconfigPorts returns the ports that client autoconfiguration (Mozilla,
// Autodiscover, Apple profile) and the admin DNS guide advertise. They are the
// ports the listeners really bind (dev substitutes its own). The implicit-TLS
// submissions port is 0 unless the SMTP listeners start (smtp.enabled) and
// SMTPConfig.SubmissionsEnabled holds: the same predicate NewServer uses,
// evaluated here because the router is built before SMTP starts.
func autoconfigPorts(cfg *config.Config) (imap, imaps, submission, submissions int) {
	dev := cfg.Server.Role == "dev"
	imap, imaps = cfg.IMAP.ListenPorts(dev)
	_, submission = cfg.SMTP.ListenPorts(dev)
	if cfg.SMTP.Enabled && cfg.SubmissionsServed(dev) {
		submissions = cfg.SMTP.SubmissionsListenPort(dev)
	}
	return imap, imaps, submission, submissions
}

// davWellKnown answers RFC 6764 service discovery for every method. Apple
// Calendar and Contacts lead with an unauthenticated PROPFIND on
// /.well-known/caldav or /.well-known/carddav, so a redirect for GET alone
// answers them with 405 and account setup fails.
func davWellKnown(target string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	}
}

// newDAVHandlers builds both DAV handlers around one body budget, so the
// davBodyBudgetBytes ceiling is per process rather than per protocol.
func newDAVHandlers(a *auth.LocalAuth, cardBackend *bongocarddav.Backend, calBackend *bongocaldav.Backend, limiter *authlimit.Limiter, logger *slog.Logger) (*carddavHTTPHandler, *caldavHTTPHandler) {
	budget := newDAVBodyBudget(davBodyBudgetBytes)
	return &carddavHTTPHandler{auth: a, backend: cardBackend, limiter: limiter, budget: budget, logger: logger},
		&caldavHTTPHandler{auth: a, backend: calBackend, limiter: limiter, budget: budget, logger: logger}
}

// carddavHTTPHandler wraps a CardDAV backend with throttled HTTP basic auth.
type carddavHTTPHandler struct {
	auth    *auth.LocalAuth
	backend *bongocarddav.Backend
	limiter *authlimit.Limiter
	budget  *davBodyBudget
	logger  *slog.Logger
}

func (h *carddavHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	userID, ok := davBasicAuth(w, r, h.auth, h.limiter, "Bongo CardDAV", h.logger)
	if !ok {
		return
	}

	ctx := bongocarddav.WithUserID(r.Context(), userID)
	r = r.WithContext(ctx)

	handler := carddav.Handler{
		Backend: h.backend,
		Prefix:  "/carddav",
	}
	// go-webdav reports every address book read-write; tell clients which
	// shares are read-only. The backend refuses their writes regardless.
	next := bongocaldav.PrivilegeFilter(&handler, h.backend.ReadOnlyShare, h.logger)
	// The Directory book is read-only: every write to it is refused here,
	// before go-webdav runs (it would answer PROPPATCH with a 207 of 405s).
	next = bongocarddav.DirectoryGuard(next)
	serveDAVBody(w, r, h.budget, h.logger, userID, next)
}

// caldavHTTPHandler wraps a CalDAV backend with throttled HTTP basic auth.
type caldavHTTPHandler struct {
	auth    *auth.LocalAuth
	backend *bongocaldav.Backend
	limiter *authlimit.Limiter
	budget  *davBodyBudget
	logger  *slog.Logger
}

func (h *caldavHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	userID, ok := davBasicAuth(w, r, h.auth, h.limiter, "Bongo CalDAV", h.logger)
	if !ok {
		return
	}

	ctx := bongocaldav.WithUserID(r.Context(), userID)
	r = r.WithContext(ctx)

	handler := caldav.Handler{
		Backend: h.backend,
		Prefix:  "/caldav",
	}
	// go-webdav reports every calendar read-write; tell clients which shares
	// are read-only. The backend refuses their writes regardless.
	next := bongocaldav.PrivilegeFilter(&handler, h.backend.ReadOnlyShare, h.logger)
	// Scheduling (RFC 6638) sits outside it: it answers the inbox and outbox
	// itself and adds its properties to what go-webdav says.
	next = bongocaldav.ScheduleHandler(next, h.backend, h.logger)
	// MKCALENDAR and extended MKCOL create calendars; go-webdav cannot.
	next = bongocaldav.MkcalendarHandler(next, h.backend, h.logger)
	serveDAVBody(w, r, h.budget, h.logger, userID, next)
}

// newHTTPServer builds the web/health listener. ErrorLog routes net/http's
// own messages (TLS handshake failures, handler panics) into slog. Every
// request context carries a channel that closes when Shutdown starts
// (middleware.ServerShutdown), so SSE streams end at once instead of holding
// the drain for its full timeout.
func newHTTPServer(addr string, h http.Handler, logger *slog.Logger) *http.Server {
	shutdown := make(chan struct{})
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          observability.HTTPLibraryLogger(logger),
		BaseContext: func(net.Listener) context.Context {
			return middleware.WithServerShutdown(context.Background(), shutdown)
		},
	}
	var once sync.Once
	srv.RegisterOnShutdown(func() { once.Do(func() { close(shutdown) }) })
	return srv
}

// newRedirectServer builds the plain-HTTP to HTTPS redirect listener.
func newRedirectServer(addr string, h http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		ErrorLog:          observability.HTTPLibraryLogger(logger),
	}
}

// autoPurgeFunc is the shape of handlers.RunAutoPurge, injectable for tests.
type autoPurgeFunc func(context.Context, *pipeline.SpoolStore, *store.BlobStore, time.Duration, time.Duration, *slog.Logger)

// startQuarantinePurge launches the quarantine auto-purge with the configured
// retention. Blobs are left to the blob GC.
func startQuarantinePurge(ctx context.Context, spool *pipeline.SpoolStore, blobs *store.BlobStore, cfg *config.Config, logger *slog.Logger, run autoPurgeFunc) {
	retention := cfg.Pipeline.QuarantineRetentionDuration()
	go run(ctx, spool, blobs, retention, time.Hour, logger)
	logger.Info("quarantine: auto-purge started", "retention", retention.String())
}

// errorPurgeFunc is the shape of pipeline.RunErrorPurge, injectable for tests.
type errorPurgeFunc func(context.Context, *pipeline.SpoolStore, time.Duration, time.Duration, *slog.Logger)

// startErrorPurge launches the error-spool auto-purge with the configured
// retention. Blobs are left to the blob GC.
func startErrorPurge(ctx context.Context, spool *pipeline.SpoolStore, cfg *config.Config, logger *slog.Logger, run errorPurgeFunc) {
	retention := cfg.Pipeline.ErrorRetentionDuration()
	go run(ctx, spool, retention, time.Hour, logger)
	logger.Info("pipeline: error-spool purge started", "retention", retention.String())
}

// trustedProxies returns the parsed server.trusted_proxies set. Config
// validation has already rejected malformed entries, so a parse failure here
// (a config that skipped Validate) trusts nobody rather than guessing.
func (a *Agent) trustedProxies() *netx.TrustedProxies {
	tp, err := a.Config.Server.ParseTrustedProxies()
	if err != nil {
		a.logger.Error("ignoring invalid server.trusted_proxies; trusting no proxy", "error", err)
		return nil
	}
	return tp
}

// newSMTPServer builds the SMTP server for every role and hands it the shared
// proxy trust set. Run and startSMTPAgent both use it so neither can build a
// PROXY-protocol listener without the operator's trusted_proxies.
func (a *Agent) newSMTPServer(backend *bongosmtp.Backend, isDev bool) *bongosmtp.Server {
	var opts []bongosmtp.ServerOption
	if st := a.acme(); st != nil {
		opts = append(opts, bongosmtp.WithCertHolder(st.smtp))
	}
	srv := bongosmtp.NewServer(&a.Config.SMTP, a.Config.Server.BindAddr, backend, isDev, a.logger, opts...)
	srv.SetTrustedProxies(a.proxyTrust)
	srv.SetTLSHandshakeGate(a.tlsHandshakes)
	a.certs.register(srv.CertHolder())
	return srv
}

// installProxyTrust resolves server.trusted_proxies once, stores it in
// a.proxyTrust for every PROXY-protocol listener (SMTP, IMAP, POP3) and feeds
// the same set to the web middleware, so all of them share one trust check.
func (a *Agent) installProxyTrust() {
	a.proxyTrust = a.trustedProxies()
	middleware.SetTrustedProxies(a.proxyTrust)
	a.logProxyTrust()
}

// logProxyTrust states the proxy trust boundary at startup, loudly when a
// proxy-fronted listener is configured without any trusted proxy.
func (a *Agent) logProxyTrust() {
	tp := a.trustedProxies()
	if !tp.Empty() {
		a.logger.Info("trusted proxies: PROXY protocol and X-Forwarded-* headers are honoured only from these peers", "trusted_proxies", tp.Strings())
		return
	}
	a.logger.Info("trusted proxies: none configured; PROXY protocol and X-Forwarded-* headers are ignored")
	if a.Config.Web.BehindTLSProxy {
		a.logger.Warn("web.behind_tls_proxy is set but server.trusted_proxies is empty: X-Forwarded-For and X-Forwarded-Proto are ignored, so rate limits and lockout see the proxy's IP, HSTS is not emitted, and /metrics sees the proxy's private address; set server.trusted_proxies to the proxy's address")
	}
}

// derivedIndexesComplete reports whether the FSM's derived indexes hold
// everything Pebble does: no search catch-up is pending or failed.
func (a *Agent) derivedIndexesComplete() bool {
	if a.indexesCompleteHook != nil {
		return a.indexesCompleteHook()
	}
	return a.Raft == nil || a.Raft.FSM == nil || a.Raft.FSM.DerivedIndexesComplete()
}

// trainsPerUserPerHour is the budget for spam reports, from the web and from
// mail clients together: each costs a Raft entry and up to ~2k Pebble reads in
// the FSM. The limiter is in memory, so the budget is per node.
const trainsPerUserPerHour = 120

// spamReporter returns the single Reporter that turns spam reports into Bayes
// training. The web handlers and the IMAP server both take this instance so
// they share one limiter. With antispam.rspamd.learn_enabled it also feeds
// rspamd's controller. It is built during startup, on one goroutine.
func (a *Agent) spamReporter() *antispam.Reporter {
	if a.spamRep != nil {
		return a.spamRep
	}
	rs := a.Config.Antispam.Rspamd
	if rs.LearnEnabled {
		a.spamLearner = antispam.NewLearner(rs.RspamdLearnURL(), rs.LearnPassword, a.logger)
	}
	a.spamRep = antispam.NewReporter(a.Store, a.Blobs, antispam.NewBayesFilter(a.Store, a),
		mail.NewRateLimiter(trainsPerUserPerHour), a.spamLearner)
	return a.spamRep
}
