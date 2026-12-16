package auth

import (
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"

	"github.com/bongo-project/bongo/internal/security"
	"github.com/bongo-project/bongo/internal/store"
)

// ErrBadCredentials indicates invalid username or password.
var ErrBadCredentials = fmt.Errorf("invalid credentials")

// dummyBcryptHash is a valid bcrypt hash of an arbitrary password, compared
// against on the user-not-found and profile-missing paths so that
// authentication takes roughly the same time whether or not the username
// exists. Without this, the presence of the bcrypt compare only for valid
// users is a timing oracle for account enumeration.
var dummyBcryptHash, _ = bcrypt.GenerateFromPassword([]byte("bongo-timing-equalizer"), bcrypt.DefaultCost)

// Authenticator validates credentials and returns the user ID.
type Authenticator interface {
	Authenticate(username, password string) (string, error)
}

// KeyGetter reads keys from the store (typically Pebble).
type KeyGetter interface {
	Get(key []byte) ([]byte, error)
}

// LocalAuth authenticates users against locally-stored bcrypt password hashes.
type LocalAuth struct {
	store    KeyGetter
	metadata *store.MetadataManager
	// apps is nil until SetAppPasswords: NewLocalAuth runs before Raft starts,
	// and an edge node has no app passwords at all.
	apps *AppPasswords
	// dir is nil unless an LDAP directory is configured (SetDirectory).
	dir     Directory
	applier RaftApplier
	// mailboxes creates the standard folders of an auto-provisioned account;
	// nil skips that (SetDefaultMailboxes).
	mailboxes MailboxEnsurer
	// provLocks serialise auto-provisioning of one address on this node.
	provLocks [64]sync.Mutex
	// verified caches successful bcrypt comparisons for the protocol logins
	// (IMAP, POP3, SMTP submission, DAV; davcache.go); nil means no cache.
	verified *verifiedCache
}

// SetAppPasswords enables app passwords on the protocol path. Call it before
// serving; with none set, AuthenticateProtocol accepts the account password
// only.
func (a *LocalAuth) SetAppPasswords(p *AppPasswords) { a.apps = p }

// CheckStanding refuses a disabled account and any account that is not a
// person (a resource or a shared inbox, or a kind this binary does not know). It runs
// after the bcrypt compare on every credential path, so the refusal is
// indistinguishable from a wrong password in error and timing. The device link
// redemption calls it too, since it has no password to compare.
//
// The Pebble profile is the source of truth for the disabled flag; the SQLite
// users.enabled filter in lookupUserID is derived and can be stale (follower
// nodes, index rebuild). A room or equipment account has a random password
// nobody knows; the kind refusal covers the rolling-upgrade case and a
// hash that was somehow set.
func CheckStanding(profile *bongov1.UserProfile) error {
	if profile.Disabled || profile.Kind != "" {
		return ErrBadCredentials
	}
	return nil
}

// NewLocalAuth creates a new LocalAuth authenticator.
func NewLocalAuth(s KeyGetter, metadata *store.MetadataManager) *LocalAuth {
	return &LocalAuth{store: s, metadata: metadata, verified: newVerifiedCache()}
}

// Authenticate checks the username/password against the stored profile.
// Username is an email address; the user ID is looked up from system.db.
func (a *LocalAuth) Authenticate(username, password string) (string, error) {
	userID, _, err := a.AuthenticateProfile(username, password)
	return userID, err
}

// AuthenticateProfile is Authenticate that also returns the profile snapshot
// the password was verified against, so a caller can derive the session epoch
// from exactly the credentials that were checked instead of re-reading a
// profile a concurrent password reset may have replaced.
func (a *LocalAuth) AuthenticateProfile(username, password string) (string, *bongov1.UserProfile, error) {
	// Look up user ID from system.db by username (email).
	userID, profile, verified, err := a.resolveLogin(username, password)
	if err != nil {
		return "", nil, err
	}

	// bcrypt compare (the directory bind, for a directory account, plus one
	// dummy compare: see verifyPassword).
	if !verified {
		entry, err := a.verifyPassword(profile, password)
		if err != nil {
			return "", nil, busyOr(err)
		}
		if entry != nil {
			if err := a.syncAdmin(userID, profile, entry.Admin); err != nil {
				return "", nil, ErrBadCredentials
			}
		}
	}

	if err := CheckStanding(profile); err != nil {
		return "", nil, err
	}

	// Web access switched off for this account: the same refusal as a wrong
	// password, after the same single bcrypt comparison.
	if store.FeatureDisabled(profile, store.FeatureWeb) {
		return "", nil, ErrBadCredentials
	}

	return userID, profile, nil
}

// resolveLogin finds the local profile for username. An unknown or unreadable
// user costs the dummy bcrypt compare and ErrBadCredentials, unless the
// directory auto-provisions it: then the account was just created and the
// directory already verified the password (verified is true and the one
// bcrypt compare is spent here).
func (a *LocalAuth) resolveLogin(username, password string) (userID string, profile *bongov1.UserProfile, verified bool, err error) {
	userID, lerr := a.lookupUserID(username)
	if lerr != nil {
		id, p, perr := a.provisionOnLogin(username, password)
		if perr != nil {
			return "", nil, false, perr
		}
		if p == nil {
			return "", nil, false, ErrBadCredentials
		}
		return id, p, true, nil
	}
	data, gerr := a.store.Get([]byte(fmt.Sprintf("/user/%s/profile", userID)))
	if gerr != nil {
		// Equalize timing with the valid-user path (see dummyBcryptHash).
		if err := compareDummy(password); err != nil {
			return "", nil, false, err
		}
		return "", nil, false, ErrBadCredentials
	}
	profile = &bongov1.UserProfile{}
	if err := proto.Unmarshal(data, profile); err != nil {
		return "", nil, false, fmt.Errorf("parsing profile: %w", err)
	}
	return userID, profile, false, nil
}

// AuthenticateProtocol is the credential check for IMAP, POP3, SMTP submission
// and CalDAV/CardDAV Basic. feature names the protocol (store.FeatureIMAP and
// so on); an account with that feature switched off is refused like a wrong
// password. It accepts the account password or a valid app
// password; Authenticate and AuthenticateProfile, used by web login and
// re-authentication, accept the account password only and stay the
// restrictive default for any call site not moved here.
//
// Every branch costs at most one bcrypt comparison (none on a verified-cache
// hit, see davcache.go), taken from the node-wide gate (gate.go): when no slot
// is free within the wait, every branch returns ErrBusy, never
// ErrBadCredentials, so an attempt does not
// reveal whether the user exists, has app passwords, or matched a lookup id:
//   - unknown user or missing profile: the dummy hash;
//   - password not shaped like an app password: the account hash;
//   - shaped, but no record under this user: the original password against
//     the account hash (an account password may look like an app password);
//   - record found: the secret against the record hash, with no fallback to
//     the account hash after a miss;
//   - unreadable record or empty hash: the dummy hash, and ErrBadCredentials
//     rather than a wrapped error, which SMTP would map to a different reply.
//
// The record is read only under the user ID resolved from the username, so a
// credential of user A cannot authenticate user B. Accepted edge: an account
// password that parses as an app password and whose first group equals one of
// that user's lookup ids is judged as an app password and fails.
//
// The third result is the lookup id of the app password that opened the
// session, or "" for the account password. A session keeps it and passes it to
// AccountState, so revoking that credential ends the session. A revoked lookup
// id can in theory be reissued to the same user (1 in 23^6 per create); the
// old session would then count as live. It stays the same user, so this is
// accepted rather than compared by hash.
func (a *LocalAuth) AuthenticateProtocol(feature, username, password string) (string, *bongov1.UserProfile, string, error) {
	return a.authenticateProtocol(feature, username, password, a.verified)
}

// AuthenticateProtocolUncached is AuthenticateProtocol that always pays the
// bcrypt comparison (or the directory bind). The LDAP directory listener uses
// it: a bind is a fresh credential check by definition and must not ride on a
// cache entry another protocol filled.
func (a *LocalAuth) AuthenticateProtocolUncached(feature, username, password string) (string, *bongov1.UserProfile, string, error) {
	return a.authenticateProtocol(feature, username, password, nil)
}

// AuthenticateDAV is AuthenticateProtocol for CalDAV/CardDAV Basic auth
// (store.FeatureDAV), whose clients resend the credential on every request.
// A local account password or app password that verified against the same
// stored hash within the last five minutes skips the bcrypt comparison
// (verifiedCache); every protocol login shares that cache, and every other
// check runs as in AuthenticateProtocol.
func (a *LocalAuth) AuthenticateDAV(username, password string) (string, *bongov1.UserProfile, string, error) {
	return a.authenticateProtocol(store.FeatureDAV, username, password, a.verified)
}

// authenticateProtocol implements the entry points; cache is nil for the
// uncached one.
func (a *LocalAuth) authenticateProtocol(feature, username, password string, cache *verifiedCache) (string, *bongov1.UserProfile, string, error) {
	userID, profile, verified, err := a.resolveLogin(username, password)
	if err != nil {
		return "", nil, "", err
	}

	// The one place the credential kind is known.
	var used *bongov1.AppPassword
	id, secret, shaped := ParseAppPassword(password)
	switch {
	case verified:
		// Just provisioned: the directory checked the password.
	case shaped && a.apps != nil:
		rec, found, rerr := a.apps.records.Get(userID, id)
		switch {
		case rerr != nil || (found && len(rec.PasswordHash) == 0):
			a.apps.logger.Warn("app password record unreadable", "user_id", userID, "lookup", id)
			if err := compareDummy(password); err != nil {
				return "", nil, "", err
			}
			return "", nil, "", ErrBadCredentials
		case found:
			if err := compareVerified(cache, userID, credAppPassword, id, rec.PasswordHash, rec.PasswordHash, secret); err != nil {
				return "", nil, "", busyOr(err)
			}
			used = rec
			// The directory is not asked for the password, but a user it
			// no longer has must not get in with a device password.
			if !a.directoryLive(profile) {
				return "", nil, "", ErrBadCredentials
			}
		default:
			if err := a.verifyProtocolPassword(cache, userID, profile, password); err != nil {
				return "", nil, "", err
			}
		}
	default:
		if err := a.verifyProtocolPassword(cache, userID, profile, password); err != nil {
			return "", nil, "", err
		}
	}

	// The per-account switch: with it on, only an app password passes. It runs
	// after every compare, so the refusal costs the same one bcrypt comparison
	// and returns the same error as a wrong password. It also needs TOTP, so a
	// flag left behind by a node that cleared 2FA (an earlier binary does not
	// know the field) cannot lock the account out of its mail clients.
	if used == nil && profileEnforcesAppPasswords(profile) {
		return "", nil, "", ErrBadCredentials
	}

	// A feature an admin switched off for this account (feature is one of the
	// store.Feature* names for the calling protocol). Same place, same cost
	// and same error as the check above.
	if store.FeatureDisabled(profile, feature) {
		return "", nil, "", ErrBadCredentials
	}

	if err := CheckStanding(profile); err != nil {
		return "", nil, "", err
	}
	// The id is returned only when a record actually authenticated. The parsed
	// id is also set when an account password merely has the app password
	// shape, and binding that session to a record that does not exist would
	// end it on its next command. It is the key the record was found under,
	// not rec.Id, so it can never be empty here.
	appPasswordID := ""
	if used != nil {
		a.apps.recordUse(userID, used)
		appPasswordID = id
	}
	return userID, profile, appPasswordID, nil
}

// verifyProtocolPassword is verifyPassword with the DAV cache in front of the
// local account hash. A directory account always goes to the directory:
// directory passwords are never cached.
func (a *LocalAuth) verifyProtocolPassword(cache *verifiedCache, userID string, profile *bongov1.UserProfile, password string) error {
	if cache == nil || profile.AuthSource == AuthSourceLDAP {
		_, err := a.verifyPassword(profile, password)
		return err
	}
	// The entry is bound to the stored hash and the protocol epoch, so a
	// password change or a flip of require_app_passwords ends it.
	binding := append(append([]byte{}, profile.PasswordHash...), ProtocolEpoch(profile)...)
	if err := compareVerified(cache, userID, credAccount, "", profile.PasswordHash, binding, password); err != nil {
		return busyOr(err)
	}
	return nil
}

// LookupProfile finds the local account named username and returns its stored
// profile. It checks no credential and runs no bcrypt, so the caller must
// establish identity itself (client-certificate login does). It never
// provisions a directory account and never contacts the directory: an unknown
// login is ErrBadCredentials, as is a profile that cannot be read.
func (a *LocalAuth) LookupProfile(username string) (string, *bongov1.UserProfile, error) {
	userID, err := a.lookupUserID(username)
	if err != nil {
		return "", nil, ErrBadCredentials
	}
	data, err := a.store.Get([]byte(fmt.Sprintf("/user/%s/profile", userID)))
	if err != nil {
		return "", nil, ErrBadCredentials
	}
	profile := &bongov1.UserProfile{}
	if err := proto.Unmarshal(data, profile); err != nil {
		return "", nil, ErrBadCredentials
	}
	return userID, profile, nil
}

func (a *LocalAuth) lookupUserID(username string) (string, error) {
	if a.metadata == nil || a.metadata.System == nil {
		return "", fmt.Errorf("metadata not available")
	}

	const q = "SELECT id FROM users WHERE username = ? AND enabled = 1"
	db := a.metadata.System.DB()

	// Exact match first so legacy mixed-case accounts keep working, and so a
	// legacy "Bob@x" is not shadowed by a newer lower-case "bob@x".
	var userID string
	err := db.QueryRow(q, username).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		if norm := store.NormaliseAddress(username); norm != username {
			err = db.QueryRow(q, norm).Scan(&userID)
		}
	}
	if err != nil {
		return "", fmt.Errorf("looking up user: %w", err)
	}
	return userID, nil
}

// AccountState is the live standing of an account, read from the Pebble
// profile (the source of truth) rather than the derived SQLite index.
type AccountState struct {
	// Missing is true when the profile no longer exists (account deleted).
	Missing bool
	// Disabled mirrors UserProfile.Disabled.
	Disabled bool
	// Epoch fingerprints the password hash. It changes on a password reset.
	// Unlike the web session epoch it ignores TOTP state, so turning 2FA on or
	// off does not drop mail clients that never use TOTP.
	Epoch string
	// AppPasswordRevoked is true when the session was opened with an app
	// password whose record no longer exists. Negative so the zero value of
	// the struct stays live.
	AppPasswordRevoked bool
	// FeatureDisabled is true when the feature the session was opened for has
	// been switched off since login. Negative so the zero value stays live.
	FeatureDisabled bool
	// SendLimits are the account's per-user send limits as of this read; nil
	// means all global.
	SendLimits *bongov1.SendLimits
}

// Live reports whether a session that recorded epoch at login may continue.
// A missing profile is never live (fail closed).
func (st AccountState) Live(epoch string) bool {
	return !st.Missing && !st.Disabled && !st.AppPasswordRevoked && !st.FeatureDisabled && st.Epoch == epoch
}

// AccountState reads the current state of userID: one Pebble Get and a
// protobuf unmarshal, no bcrypt, so it is cheap enough to run per command.
// A session opened with an app password passes its lookup id and costs one
// more local Pebble Get for the record; a session opened with the account
// password passes "" and does no extra read. A missing record reports
// AppPasswordRevoked; a read error is returned like a profile read error.
// A genuinely absent profile is reported as Missing; any other store failure is
// returned as an error so the caller can choose its own failure policy.
func (a *LocalAuth) AccountState(userID, appPasswordID, feature string) (AccountState, error) {
	data, err := a.store.Get([]byte(fmt.Sprintf("/user/%s/profile", userID)))
	if errors.Is(err, store.ErrNotFound) {
		return AccountState{Missing: true}, nil
	}
	if err != nil {
		return AccountState{}, fmt.Errorf("reading profile: %w", err)
	}
	var profile bongov1.UserProfile
	if err := proto.Unmarshal(data, &profile); err != nil {
		return AccountState{}, fmt.Errorf("parsing profile: %w", err)
	}
	// A directory account is live only while the directory still has it
	// (cached for ldapauth.CacheTTL). An unknown state is an error, so the
	// caller applies its own fail-closed policy.
	if profile.AuthSource == AuthSourceLDAP {
		state, err := a.DirectoryState(&profile)
		if err != nil {
			return AccountState{}, err
		}
		if !state.Found {
			return AccountState{Missing: true}, nil
		}
	}
	st := AccountState{
		Disabled:        profile.Disabled,
		Epoch:           ProtocolEpoch(&profile),
		FeatureDisabled: store.FeatureDisabled(&profile, feature),
		SendLimits:      profile.SendLimits,
	}
	if appPasswordID != "" {
		if a.apps == nil {
			// Fail closed: a session bound to a credential we cannot look up.
			st.AppPasswordRevoked = true
			return st, nil
		}
		_, found, err := a.apps.records.Get(userID, appPasswordID)
		if err != nil {
			return AccountState{}, fmt.Errorf("reading app password: %w", err)
		}
		st.AppPasswordRevoked = !found
	}
	return st, nil
}

// profileEnforcesAppPasswords reports whether the account password is refused
// on the protocol path.
func profileEnforcesAppPasswords(p *bongov1.UserProfile) bool {
	return p.RequireAppPasswords && p.TotpEnabled
}

// ProtocolEpoch is the session epoch for IMAP, POP3 and SMTP: it fingerprints
// the password hash and whether app passwords are enforced. TOTP state and the
// web session generation are deliberately excluded, so a web logout or a 2FA
// toggle that leaves enforcement unchanged does not end mail client sessions.
// Enforcement is included so that turning it on ends sessions opened with the
// account password. Anything that flips it ends sessions too: turning it on or
// off, and removing 2FA while it is on. App password clients reconnect once on
// those paths. Login paths take it from the profile their password was
// verified against; AccountState computes the same value for later checks.
func ProtocolEpoch(p *bongov1.UserProfile) string {
	material := p.PasswordHash
	if profileEnforcesAppPasswords(p) {
		material = append(append([]byte{}, p.PasswordHash...), "require-app-passwords"...)
	}
	return security.SessionEpoch(material, nil, false, 0)
}

// compareDummy is the equalising comparison of the paths that have no hash to
// check. It returns ErrBusy when the gate has no slot, so an unknown user
// is told the same as a known one.
func compareDummy(password string) error {
	if err := compareGated(dummyBcryptHash, []byte(password)); errors.Is(err, ErrBusy) {
		return ErrBusy
	}
	return nil
}
