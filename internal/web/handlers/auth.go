package handlers

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/a-h/templ"
	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/i18n"
	"github.com/bongo-project/bongo/internal/security"
	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/web/middleware"
	"github.com/bongo-project/bongo/internal/web/templates"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// ProfileLoader loads user profiles from the store.
type ProfileLoader interface {
	GetKey(key []byte) ([]byte, error)
}

// LoginLimiter is the interface the auth handler uses to record failures and
// successes. A success forgives only the failures typed under the same account
// from the same IP; it never clears the IP's counter outright.
type LoginLimiter interface {
	RecordFailure(ip, account string)
	Succeed(ip, account string)
}

// TOTPRaftApplier applies Raft commands to update stored profiles.
type TOTPRaftApplier interface {
	ApplyCommand(cmd *bongov1.RaftCommand, timeout time.Duration) error
}

// AuthHandler handles login and logout.
type AuthHandler struct {
	auth          auth.Authenticator
	sessionSecret []byte
	profiles      ProfileLoader
	limiter       LoginLimiter
	raft          TOTPRaftApplier
	mailboxes     DefaultMailboxEnsurer
	prefs         StartPagePreferences
	tlsEnabled    bool
	// clientCAs is the web.client_ca pool; nil leaves certificate login off.
	clientCAs *x509.CertPool
}

// StartPagePreferences is the part of the preference store the login redirect
// reads.
type StartPagePreferences interface {
	Get(userID string) *bongov1.UserPreferences
}

// SetPreferences wires the preferences that decide where a login lands. Without
// them every login goes to the summary page, the default.
func (h *AuthHandler) SetPreferences(p StartPagePreferences) {
	h.prefs = p
}

// redirectToStart sends the user to their start page: the start_page
// preference, or the summary page when preferences are not wired. Each branch
// redirects to a literal, so the target can never be taken from stored data.
func (h *AuthHandler) redirectToStart(w http.ResponseWriter, r *http.Request, userID string) {
	h.redirectToStartWithWarning(w, r, userID, "")
}

// redirectToStartWithWarning is redirectToStart carrying a warning in the
// query string, which the start page shows. The path is still one of the
// literals; only the escaped query varies.
func (h *AuthHandler) redirectToStartWithWarning(w http.ResponseWriter, r *http.Request, userID, warning string) {
	query := ""
	if warning != "" {
		query = "?warning=" + urlEncode(warning)
	}
	var prefs *bongov1.UserPreferences
	if h.prefs != nil {
		prefs = h.prefs.Get(userID)
	}
	switch store.StartPath(prefs) {
	case "/mail/INBOX":
		http.Redirect(w, r, "/mail/INBOX"+query, http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/summary"+query, http.StatusSeeOther)
	}
}

// NewAuthHandler creates an AuthHandler.
func NewAuthHandler(authenticator auth.Authenticator, sessionSecret []byte) *AuthHandler {
	return &AuthHandler{
		auth:          authenticator,
		sessionSecret: sessionSecret,
	}
}

// SetProfileLoader sets the profile loader for checking admin status at login.
func (h *AuthHandler) SetProfileLoader(p ProfileLoader) {
	h.profiles = p
}

// SetRateLimiter wires the login rate limiter so the handler can record
// failures and resets directly (complementing the middleware check).
func (h *AuthHandler) SetRateLimiter(l LoginLimiter) {
	h.limiter = l
}

// SetTLSEnabled configures whether the session cookie should have the Secure flag set.
func (h *AuthHandler) SetTLSEnabled(enabled bool) {
	h.tlsEnabled = enabled
}

// SetRaftApplier wires a Raft applier for updating profiles (e.g., consuming recovery codes).
func (h *AuthHandler) SetRaftApplier(r TOTPRaftApplier) {
	h.raft = r
}

// SetMailboxEnsurer wires the store used to self-heal a user's default
// mailboxes on login, so accounts created before default-mailbox provisioning
// (or via paths that skipped it) gain their standard folders (notably Trash).
func (h *AuthHandler) SetMailboxEnsurer(m DefaultMailboxEnsurer) {
	h.mailboxes = m
}

// LoginPage renders the login form.
func (h *AuthHandler) LoginPage(w http.ResponseWriter, r *http.Request) {
	// Redirect to inbox if already logged in.
	userID, _ := middleware.UserFromContext(r.Context())
	if userID != "" {
		h.redirectToStart(w, r, userID)
		return
	}

	h.renderLogin(w, r, "")
}

// renderLogin renders the login page. The certificate button is a function of
// configuration alone, never of the request, so the page does not reveal
// whether a certificate was presented.
func (h *AuthHandler) renderLogin(w http.ResponseWriter, r *http.Request, msg string) {
	h.renderLoginStatus(w, r, http.StatusOK, msg)
}

// renderLoginStatus is renderLogin with an explicit status code.
func (h *AuthHandler) renderLoginStatus(w http.ResponseWriter, r *http.Request, status int, msg string) {
	ctx := r.Context()
	if h.clientCAs != nil {
		ctx = templates.WithClientCertLogin(ctx)
	}
	templ.Handler(templates.LoginPage(msg), templ.WithStatus(status)).ServeHTTP(w, r.WithContext(ctx))
}

// profileAuthenticator is implemented by authenticators that return the
// profile snapshot the password was verified against.
type profileAuthenticator interface {
	AuthenticateProfile(username, password string) (string, *bongov1.UserProfile, error)
}

var _ profileAuthenticator = (*auth.LocalAuth)(nil)

// loginFormMaxBytes caps the body of the login forms: an address, a password
// or a code.
const loginFormMaxBytes = 16 << 10

// parseLoginForm reads the body of a form that anyone can post without signing
// in, and answers the request itself when it returns false. Only a url-encoded
// body is parsed. FormValue alone would also take a multipart one, holding up
// to 32 MB in memory and writing the rest to temporary files that nothing
// removes (see removeUploadTemp).
func parseLoginForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, loginFormMaxBytes)
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "Request too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "Bad request", http.StatusBadRequest)
		return false
	}
	return true
}

// Login processes the login form.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	if !parseLoginForm(w, r) {
		return
	}
	email := r.FormValue("email")
	password := r.FormValue("password")
	remember := r.FormValue("remember") == "1"

	ip := middleware.ClientIP(r)

	// The epoch must come from the profile the password was verified against.
	// Re-reading it after Authenticate would let an old-password login that
	// races a password reset be issued the post-reset epoch and survive it.
	var userID string
	var verified *bongov1.UserProfile
	var err error
	if pa, ok := h.auth.(profileAuthenticator); ok {
		userID, verified, err = pa.AuthenticateProfile(email, password)
	} else {
		// Fallback for test fakes that implement Authenticate alone.
		userID, err = h.auth.Authenticate(email, password)
	}
	if err != nil {
		// A busy node says nothing about the credential: no failure is
		// recorded, so a reconnect wave cannot lock anyone out.
		if errors.Is(err, auth.ErrBusy) {
			w.Header().Set("Retry-After", "5")
			h.renderLoginStatus(w, r, http.StatusServiceUnavailable, i18n.T(middleware.LocaleFromContext(r.Context()), "auth.serverBusy"))
			return
		}
		if h.limiter != nil {
			h.limiter.RecordFailure(ip, email)
		}
		h.renderLogin(w, r, "Invalid email or password.")
		return
	}

	// Load profile to check admin and disabled status.
	var isAdmin bool
	var totpEnabled bool
	var epoch string
	// canonical is the stored login, never the typed string: Authenticate
	// accepts differently-cased and whitespace-wrapped logins.
	canonical := store.NormaliseAddress(email)
	if verified != nil || h.profiles != nil {
		profile := verified
		if profile == nil {
			var err error
			profile, err = h.loadProfile(userID)
			if err != nil {
				// Fail closed: without the profile we cannot tell whether 2FA is
				// enabled or what the session epoch is. Not counted against the
				// user, and no cookie is issued.
				slog.Warn("login: profile load failed", "user_id", userID, "error", err)
				h.renderLogin(w, r, "Sign-in is temporarily unavailable. Please try again.")
				return
			}
		}
		if profile.Email != "" {
			canonical = profile.Email
		}
		if profile.Disabled {
			if h.limiter != nil {
				h.limiter.RecordFailure(ip, email)
			}
			// Use the same generic message as a bad password so a valid
			// (but disabled) account is not confirmed to an attacker who
			// already has the password.
			h.renderLogin(w, r, "Invalid email or password.")
			return
		}
		isAdmin = profile.IsAdmin
		totpEnabled = profile.TotpEnabled
		epoch = security.SessionEpoch(profile.PasswordHash, profile.TotpSecret, profile.TotpEnabled, profile.SessionGeneration)
	}

	h.finishLogin(w, r, userID, email, canonical, remember, isAdmin, totpEnabled, epoch)
}

// issueLogin is finishLogin for a verified profile.
func (h *AuthHandler) issueLogin(w http.ResponseWriter, r *http.Request, userID, email, canonical string, remember bool, profile *bongov1.UserProfile) {
	epoch := security.SessionEpoch(profile.PasswordHash, profile.TotpSecret, profile.TotpEnabled, profile.SessionGeneration)
	h.finishLogin(w, r, userID, email, canonical, remember, profile.IsAdmin, profile.TotpEnabled, epoch)
}

// finishLogin is the shared tail of password and certificate login: with 2FA a
// short-lived pending cookie and a redirect to the code page, else the session
// cookie and the start page.
func (h *AuthHandler) finishLogin(w http.ResponseWriter, r *http.Request, userID, email, canonical string, remember, isAdmin, totpEnabled bool, epoch string) {
	ip := middleware.ClientIP(r)
	if totpEnabled {
		cookie := middleware.CreatePendingCookie(h.sessionSecret, userID, canonical, remember, isAdmin, h.tlsEnabled, epoch)
		http.SetCookie(w, cookie)
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
		return
	}

	if h.limiter != nil {
		h.limiter.Succeed(ip, email)
	}

	cookie := middleware.CreateSessionCookie(h.sessionSecret, userID, canonical, remember, isAdmin, h.tlsEnabled, epoch)
	http.SetCookie(w, cookie)
	h.redirectToStart(w, r, userID)
}

// TwoFactorPage renders the 2FA verification form.
func (h *AuthHandler) TwoFactorPage(w http.ResponseWriter, r *http.Request) {
	_, err := middleware.ValidatePendingCookie(h.sessionSecret, r)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	errMsg := r.URL.Query().Get("error")
	recoveryWarning := r.URL.Query().Get("warning")
	templ.Handler(templates.TwoFactorPage(errMsg, recoveryWarning)).ServeHTTP(w, r)
}

// TwoFactorVerify processes the 2FA code submission.
func (h *AuthHandler) TwoFactorVerify(w http.ResponseWriter, r *http.Request) {
	pending, err := middleware.ValidatePendingCookie(h.sessionSecret, r)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	if !parseLoginForm(w, r) {
		return
	}
	ip := middleware.ClientIP(r)
	code := r.FormValue("code")

	// Serialise load-check-write per user so two concurrent submissions of the
	// same code cannot both pass before either records it.
	defer lockUser(pending.UserID)()
	profile, err := h.loadProfile(pending.UserID)
	if err != nil {
		h.recordFailure(ip, pending.Email)
		http.Redirect(w, r, "/login/2fa?error="+urlEncode("Verification failed. Please try again."), http.StatusSeeOther)
		return
	}

	// The pending cookie is only good for the credential state it was issued
	// against. After a password reset, 2FA reset or logout elsewhere the
	// account epoch differs, and finishing here would mint a fresh session
	// against the new credentials. Checked before consumeSecondFactor so the
	// refusal does not burn a TOTP step, and not counted as a failure. The
	// epoch includes SessionGeneration, so a logout on another device during
	// 2FA entry also sends the user back to /login; that is harmless. Cookies
	// without an epoch (issued before the field existed) are accepted.
	if pending.Epoch != "" && pending.Epoch != security.SessionEpoch(profile.PasswordHash, profile.TotpSecret, profile.TotpEnabled, profile.SessionGeneration) {
		http.SetCookie(w, middleware.ClearPendingCookie())
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	// Cookies issued before canonicalisation may carry the typed login.
	if profile.Email != "" {
		pending.Email = profile.Email
	}

	ok, usedRecovery := consumeSecondFactor(profile, code, time.Now())
	if !ok {
		h.recordFailure(ip, pending.Email)
		http.Redirect(w, r, "/login/2fa?error="+urlEncode("Invalid code. Please try again."), http.StatusSeeOther)
		return
	}

	// The consumed factor (TOTP step or recovery code) must be recorded before
	// the session is issued. Fail closed: if it cannot be written the code
	// would stay replayable, so the login is refused.
	if err := h.saveProfile(pending.UserID, profile); err != nil {
		h.recordFailure(ip, pending.Email)
		http.Redirect(w, r, "/login/2fa?error="+urlEncode("Verification failed. Please try again."), http.StatusSeeOther)
		return
	}

	// Computed from the profile just verified and saved, so a second read
	// cannot fail and leave an epoch-less (unrevocable) session.
	epoch := security.SessionEpoch(profile.PasswordHash, profile.TotpSecret, profile.TotpEnabled, profile.SessionGeneration)

	if !usedRecovery {
		h.completeLogin(w, r, pending, epoch)
		return
	}

	recoveryWarning := "Recovery code used. You have " + strconv.Itoa(len(profile.RecoveryCodes)) + " code(s) remaining."
	http.SetCookie(w, middleware.ClearPendingCookie())
	if h.limiter != nil {
		h.limiter.Succeed(ip, pending.Email)
	}
	cookie := middleware.CreateSessionCookie(h.sessionSecret, pending.UserID, pending.Email, pending.Remember, pending.IsAdmin, h.tlsEnabled, epoch)
	http.SetCookie(w, cookie)
	h.redirectToStartWithWarning(w, r, pending.UserID, recoveryWarning)
}

func (h *AuthHandler) recordFailure(ip, email string) {
	if h.limiter != nil {
		h.limiter.RecordFailure(ip, email)
	}
}

// saveProfile writes the profile through Raft. It errors when no applier is
// wired (edge nodes), which callers treat as a refusal.
func (h *AuthHandler) saveProfile(userID string, profile *bongov1.UserProfile) error {
	if h.raft == nil {
		return errors.New("no raft applier")
	}
	data, err := proto.Marshal(profile)
	if err != nil {
		return fmt.Errorf("marshaling profile: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   []byte(fmt.Sprintf("/user/%s/profile", userID)),
		Value: data,
	}
	if err := h.raft.ApplyCommand(cmd, 5*time.Second); err != nil {
		return fmt.Errorf("applying profile: %w", err)
	}
	return nil
}

// completeLogin clears the pending cookie, sets the session cookie, and redirects to the start page.
func (h *AuthHandler) completeLogin(w http.ResponseWriter, r *http.Request, pending *middleware.PendingData, epoch string) {
	ip := middleware.ClientIP(r)
	http.SetCookie(w, middleware.ClearPendingCookie())
	if h.limiter != nil {
		h.limiter.Succeed(ip, pending.Email)
	}
	cookie := middleware.CreateSessionCookie(h.sessionSecret, pending.UserID, pending.Email, pending.Remember, pending.IsAdmin, h.tlsEnabled, epoch)
	http.SetCookie(w, cookie)

	// Self-heal default mailboxes (idempotent, cheap) so older accounts missing
	// Trash/Drafts gain them. Best-effort: never block login on this.
	if h.mailboxes != nil {
		_ = h.mailboxes.EnsureDefaultMailboxes(pending.UserID)
	}

	h.redirectToStart(w, r, pending.UserID)
}

// urlEncode encodes a string for use in a URL query parameter.
func urlEncode(s string) string {
	encoded := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			encoded = append(encoded, c)
		default:
			encoded = append(encoded, '%')
			encoded = append(encoded, "0123456789ABCDEF"[c>>4])
			encoded = append(encoded, "0123456789ABCDEF"[c&0xF])
		}
	}
	return string(encoded)
}

func (h *AuthHandler) loadProfile(userID string) (*bongov1.UserProfile, error) {
	key := []byte(fmt.Sprintf("/user/%s/profile", userID))
	data, err := h.profiles.GetKey(key)
	if err != nil {
		return nil, err
	}
	var profile bongov1.UserProfile
	if err := proto.Unmarshal(data, &profile); err != nil {
		return nil, err
	}
	return &profile, nil
}

// Logout clears the session cookie and revokes the session on the server by
// bumping the profile's session generation, which is part of the epoch every
// RequireAuth re-checks. A copied or stolen cookie therefore stops working too.
//
// The generation is per user, not per session: logging out signs the user out
// of every web session on every device. A per-session marker would need a
// session ID in the cookie plus a revocation set with garbage collection.
// Protocol sessions (IMAP, POP3, SMTP) use an epoch that ignores the
// generation and are unaffected.
//
// Only a validly signed, unexpired cookie whose epoch is still current may bump
// the generation, so a stale cookie cannot force a global logout. The route is
// public, so the cookie is verified here. Revocation is best-effort: the
// cookie is cleared and the user redirected whatever happens, and a failed
// write is logged. Cookies issued without an epoch are never epoch-checked and
// cannot be revoked; they expire within the cookie lifetime.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	h.revokeSession(r)
	http.SetCookie(w, middleware.ClearSessionCookie())
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *AuthHandler) revokeSession(r *http.Request) {
	if h.profiles == nil || h.raft == nil {
		slog.Warn("logout: session not revoked server-side, no profile store or applier wired")
		return
	}
	data, err := middleware.ParseSessionCookie(h.sessionSecret, r)
	if err != nil || data.Epoch == "" {
		return
	}
	defer lockUser(data.UserID)()
	profile, err := h.loadProfile(data.UserID)
	if err != nil {
		return
	}
	if data.Epoch != security.SessionEpoch(profile.PasswordHash, profile.TotpSecret, profile.TotpEnabled, profile.SessionGeneration) {
		return
	}
	profile.SessionGeneration++
	if err := h.saveProfile(data.UserID, profile); err != nil {
		slog.Warn("logout: session revocation failed", "user_id", data.UserID, "error", err)
	}
}
