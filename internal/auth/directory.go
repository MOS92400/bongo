package auth

import (
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"

	"github.com/bongo-project/bongo/internal/ldapauth"
	"github.com/bongo-project/bongo/internal/store"
)

// AuthSourceLDAP is UserProfile.AuthSource of an account whose password is
// checked by the configured LDAP directory. The empty string is a local
// account.
const AuthSourceLDAP = "ldap"

// Directory is the part of the LDAP client LocalAuth needs. It is defined here,
// at the consumer; *ldapauth.Directory satisfies it.
type Directory interface {
	// Verify checks a password; ldapauth.ErrBadCredentials or
	// ldapauth.ErrUnavailable on failure.
	Verify(login, password string) (ldapauth.Entry, error)
	// Lookup returns the cached directory state of a login.
	Lookup(login string) (ldapauth.Entry, bool, error)
	AutoProvision() bool
	AdminGroupConfigured() bool
}

// SetDirectory enables directory accounts. Call it after Raft is up, next to
// SetAppPasswords. The applier writes auto-provisioned accounts and admin-flag
// syncs; with none set, both fail closed.
func (a *LocalAuth) SetDirectory(d Directory, applier RaftApplier) {
	a.dir = d
	a.applier = applier
}

// MailboxEnsurer creates the standard mailboxes of an account;
// *store.MailboxStore satisfies it.
type MailboxEnsurer interface {
	EnsureDefaultMailboxes(userID string) error
}

// SetDefaultMailboxes gives auto-provisioning the mailbox store, so an
// account created at login gets its standard folders as the admin form's do.
// With none set, provisioning still works and the folders appear at the first
// web login.
func (a *LocalAuth) SetDefaultMailboxes(m MailboxEnsurer) { a.mailboxes = m }

// HasDirectory reports whether a directory is configured.
func (a *LocalAuth) HasDirectory() bool { return a.dir != nil }

// AdminManagedByDirectory reports whether an admin group in the directory
// decides the administrator flag of directory accounts.
func (a *LocalAuth) AdminManagedByDirectory() bool {
	return a.dir != nil && a.dir.AdminGroupConfigured()
}

// verifyPassword checks password against the credential source of profile and
// costs exactly one bcrypt comparison on every branch: the account hash for a
// local account, the dummy hash after the directory bind for a directory
// account. The entry is non-nil only for a directory account that
// authenticated.
//
// A directory account on a node with no directory fails closed. A directory
// that is down answers the same ErrBadCredentials as a wrong password so no
// protocol gains a new reply (the cause is logged by ldapauth).
func (a *LocalAuth) verifyPassword(profile *bongov1.UserProfile, password string) (*ldapauth.Entry, error) {
	if profile.AuthSource != AuthSourceLDAP {
		if err := compareGated(profile.PasswordHash, []byte(password)); err != nil {
			return nil, busyOr(err)
		}
		return nil, nil
	}
	if a.dir == nil {
		if err := compareDummy(password); err != nil {
			return nil, err
		}
		return nil, ErrBadCredentials
	}
	entry, err := a.dir.Verify(profile.Email, password)
	if derr := compareDummy(password); derr != nil {
		return nil, derr
	}
	if err != nil {
		return nil, ErrBadCredentials
	}
	return &entry, nil
}

// VerifyAccountPassword reports whether password is the account password of
// profile: the stored hash for a local account, a directory bind for a
// directory account. Re-authentication (enrolling 2FA, creating an app
// password) uses it so directory users can do both.
func (a *LocalAuth) VerifyAccountPassword(profile *bongov1.UserProfile, password string) bool {
	_, err := a.verifyPassword(profile, password)
	return err == nil
}

// DirectoryState is the directory's current view of a directory account.
type DirectoryState struct {
	// Found is false when the directory no longer has a usable entry.
	Found bool
	// Admin is true when the account may hold admin rights now: always true
	// when no admin group is configured (the local flag decides), else
	// membership of the group as of the cached state.
	Admin bool
}

// DirectoryState reads the cached directory state of a directory account. An
// error means the state is unknown. It is only for profiles with
// AuthSourceLDAP; any other profile reports Found and Admin.
func (a *LocalAuth) DirectoryState(profile *bongov1.UserProfile) (DirectoryState, error) {
	if profile.AuthSource != AuthSourceLDAP {
		return DirectoryState{Found: true, Admin: true}, nil
	}
	if a.dir == nil {
		return DirectoryState{}, errors.New("directory not configured")
	}
	entry, found, err := a.dir.Lookup(profile.Email)
	if err != nil {
		return DirectoryState{}, fmt.Errorf("reading directory state: %w", err)
	}
	if !found {
		return DirectoryState{}, nil
	}
	return DirectoryState{Found: true, Admin: !a.dir.AdminGroupConfigured() || entry.Admin}, nil
}

// directoryLive reports whether a directory account is still in the directory.
func (a *LocalAuth) directoryLive(profile *bongov1.UserProfile) bool {
	st, err := a.DirectoryState(profile)
	return err == nil && st.Found
}

// syncAdmin makes the stored admin flag follow the directory group, when an
// admin group is configured. It writes only on a difference. A failed
// demotion is returned (the login fails, fail closed); a failed promotion is
// logged and the stored flag stays. profile is updated in place on success.
func (a *LocalAuth) syncAdmin(userID string, profile *bongov1.UserProfile, admin bool) error {
	if a.dir == nil || !a.dir.AdminGroupConfigured() || profile.IsAdmin == admin {
		return nil
	}
	if err := a.writeAdminFlag(userID, admin); err != nil {
		if admin {
			authLogger().Warn("ldap: admin promotion not stored", "user_id", userID)
			return nil
		}
		authLogger().Warn("ldap: admin demotion not stored, refusing login", "user_id", userID)
		return err
	}
	profile.IsAdmin = admin
	authLogger().Info("ldap: admin flag synced", "user_id", userID, "admin", admin)
	return nil
}

// writeAdminFlag stores the admin flag through the conditional composite
// command (store.BuildProfileAdminCommand), never a read-modify-write Put of
// the profile: the FSM sets is_admin on the profile as it stands when the
// command is applied, so a concurrent profile write is not reverted and a
// profile deleted in the meantime is not written back (the command then does
// nothing).
func (a *LocalAuth) writeAdminFlag(userID string, admin bool) error {
	if a.applier == nil {
		return errors.New("no applier")
	}
	cmd, err := store.BuildProfileAdminCommand(userID, admin)
	if err != nil {
		return err
	}
	return a.applier.ApplyCommand(cmd, 5*time.Second)
}

// CreateDirectoryUser creates an account whose password the directory checks:
// AuthSource "ldap", a random discarded local hash (so nothing local ever
// matches), the directory's display name and the admin flag, all in the first
// and only profile write. See CreateUser for the address rules and partial
// failure semantics.
func CreateDirectoryUser(applier RaftApplier, metadata *store.MetadataManager, email, displayName string, isAdmin bool) (string, error) {
	hash, err := unusablePasswordHash()
	if err != nil {
		return "", err
	}
	return createAccount(applier, metadata, &bongov1.UserProfile{
		Email:        store.NormaliseAddress(email),
		DisplayName:  displayName,
		PasswordHash: hash,
		IsAdmin:      isAdmin,
		AuthSource:   AuthSourceLDAP,
	})
}

// provisionOnLogin handles a login for which no enabled local account exists.
// It spends exactly one bcrypt comparison (the dummy hash) on every path and
// returns a profile only when auto_provision is on, the address is free on a
// hosted, non-alias domain and the directory verified the password.
//
// Reaching the directory takes four checks first: the login is a valid
// address, no account of any state (a disabled local account is invisible to
// lookupUserID), alias, group, shared or resource address holds it, and its
// domain is hosted here and not an alias domain.
//
// Provisioning is a profile write and an address-record write through
// createAccount (its own compensation applies; the two are not atomic). A
// per-node lock plus a re-lookup stops two logins on one node creating two
// accounts; two nodes can still race (the second address write loses and
// compensates) and a follower has no way to forward, so its write fails and
// the login fails closed.
func (a *LocalAuth) provisionOnLogin(username, password string) (id string, prof *bongov1.UserProfile, err error) {
	spent := false
	defer func() {
		if !spent {
			if berr := compareDummy(password); berr != nil {
				id, prof, err = "", nil, berr
			}
		}
	}()
	if a.dir == nil || !a.dir.AutoProvision() || a.applier == nil {
		return "", nil, nil
	}
	login, err := ldapauth.NormaliseLogin(username)
	if err != nil {
		return "", nil, nil
	}
	if !a.addressUnused(login) || !a.hostedDomain(login) {
		return "", nil, nil
	}

	entry, verr := a.dir.Verify(login, password)
	if verr != nil {
		return "", nil, nil
	}

	lock := a.provisionLock(login)
	lock.Lock()
	defer lock.Unlock()

	userID, lerr := a.lookupUserID(login)
	if lerr != nil {
		if !a.addressUnused(login) {
			return "", nil, nil
		}
		userID, lerr = CreateDirectoryUser(a.applier, a.metadata, login, entry.DisplayName,
			a.dir.AdminGroupConfigured() && entry.Admin)
		if lerr != nil {
			authLogger().Warn("ldap: provisioning failed", "user_id", userID, "domain", domainOfAddress(login))
			return "", nil, nil
		}
		authLogger().Info("ldap: account provisioned", "user_id", userID, "domain", domainOfAddress(login))
		// Best-effort: the account exists either way, and the web login
		// creates any folder still missing.
		if a.mailboxes != nil {
			if err := a.mailboxes.EnsureDefaultMailboxes(userID); err != nil {
				authLogger().Warn("ldap: default mailboxes not created", "user_id", userID, "error", err)
			}
		}
	}
	data, gerr := a.store.Get([]byte(fmt.Sprintf("/user/%s/profile", userID)))
	if gerr != nil {
		return "", nil, nil
	}
	profile := &bongov1.UserProfile{}
	if proto.Unmarshal(data, profile) != nil || profile.AuthSource != AuthSourceLDAP {
		// An account created by someone else in the race window is not
		// ours to log in with a directory password.
		return "", nil, nil
	}
	// The one bcrypt comparison this path owes.
	spent = true
	if err := compareDummy(password); err != nil {
		return "", nil, err
	}
	return userID, profile, nil
}

// addressUnused reports whether nothing holds login: no user row of any
// state, no address record, no alias.
func (a *LocalAuth) addressUnused(login string) bool {
	for _, prefix := range []string{"/system/address/", "/system/alias/"} {
		_, err := a.store.Get([]byte(prefix + login))
		if err == nil || !errors.Is(err, store.ErrNotFound) {
			return false
		}
	}
	return checkAddressFree(nil, a.metadata, login) == nil
}

// hostedDomain reports whether the domain of login is hosted here and is not
// an alias domain. A read failure is "not hosted".
func (a *LocalAuth) hostedDomain(login string) bool {
	domain := strings.ToLower(domainOfAddress(login))
	if domain == "" || strings.Contains(domain, "/") {
		return false
	}
	if _, err := a.store.Get([]byte("/system/domain/" + domain)); err != nil {
		return false
	}
	_, isAlias, err := store.DomainAliasOf(a.store, domain)
	return err == nil && !isAlias
}

func (a *LocalAuth) provisionLock(login string) interface {
	Lock()
	Unlock()
} {
	h := fnv.New32a()
	_, _ = h.Write([]byte(login))
	return &a.provLocks[h.Sum32()%uint32(len(a.provLocks))]
}
