package handlers

import (
	"bytes"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/a-h/templ"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/i18n"
	"github.com/bongo-project/bongo/internal/security"
	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/web/middleware"
	"github.com/bongo-project/bongo/internal/web/templates"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

const (
	totpPendingCookieName = "bongo_totp_setup"
	totpPendingCookieTTL  = 10 * time.Minute
)

// totpPendingPayload holds the pending TOTP secret in a signed cookie.
type totpPendingPayload struct {
	Secret string `json:"secret"`
	Exp    int64  `json:"exp"`
}

// SecurityHandler handles security settings (TOTP, password change).
type SecurityHandler struct {
	profiles      ProfileLoader
	applier       store.RaftApplier
	authenticator auth.Authenticator // not used for re-auth, which checks the locked profile
	sessionSecret []byte
	tlsEnabled    bool
	limiter       ReauthLimiter
	appPasswords  *auth.AppPasswords // nil on a node without the service
	// passwords checks the account password on re-authentication, so a
	// directory account is verified against the directory. Nil checks the
	// stored hash only.
	passwords AccountPasswordVerifier
	// clientSettings supplies the server settings shown on Add a device; nil
	// shows the password and user name only.
	clientSettings func(*http.Request) ClientSettings
	// deviceLinks holds the one-time links behind the QR route; nil on a node
	// without them, which makes the form refuse that route.
	deviceLinks *store.DeviceLinkStore
	// qrEncode turns a link into the PNG data URI shown on the page. It is a
	// field so a test can capture the encoded string; nil uses encodeQRDataURI.
	qrEncode func(link string) (string, error)
	// clientCAs is the web.client_ca pool; nil hides certificate registration.
	clientCAs *x509.CertPool
}

// AccountPasswordVerifier checks an account password for re-authentication.
// *auth.LocalAuth satisfies it.
type AccountPasswordVerifier interface {
	VerifyAccountPassword(profile *bongov1.UserProfile, password string) bool
}

// SetPasswordVerifier wires the account password check used by
// re-authentication.
func (h *SecurityHandler) SetPasswordVerifier(v AccountPasswordVerifier) { h.passwords = v }

// verifyPassword is the account password check of re-authentication.
func (h *SecurityHandler) verifyPassword(profile *bongov1.UserProfile, password string) bool {
	if h.passwords != nil {
		return h.passwords.VerifyAccountPassword(profile, password)
	}
	if profile.AuthSource == auth.AuthSourceLDAP {
		return false
	}
	return bcrypt.CompareHashAndPassword(profile.PasswordHash, []byte(password)) == nil
}

// NewSecurityHandler creates a SecurityHandler.
func NewSecurityHandler(profiles ProfileLoader, applier store.RaftApplier, authenticator auth.Authenticator, sessionSecret []byte) *SecurityHandler {
	return &SecurityHandler{
		profiles:      profiles,
		applier:       applier,
		authenticator: authenticator,
		sessionSecret: sessionSecret,
	}
}

// SetRateLimiter wires the shared login throttle so re-authentication on this
// page (password change, 2FA disable) cannot be used to guess the password or
// second factor of a hijacked session without limit.
func (h *SecurityHandler) SetRateLimiter(l ReauthLimiter) {
	h.limiter = l
}

// SetTLSEnabled configures whether cookies should have the Secure flag.
func (h *SecurityHandler) SetTLSEnabled(enabled bool) {
	h.tlsEnabled = enabled
}

// SecuritySettings renders the security settings page.
func (h *SecurityHandler) SecuritySettings(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())
	view := h.appPasswordView(r, userID, "", "")
	view.FlashLevel = flashLevel(r)
	if h.profiles != nil {
		if profile, err := h.loadProfile(userID); err == nil {
			view.ClientCerts = h.clientCertsView(r, profile)
		}
	}

	templ.Handler(templates.SecuritySettings(view.TotpEnabled, email, flashText(r), view)).ServeHTTP(w, r)
}

// SetupTOTP generates a new TOTP key and renders the setup page.
func (h *SecurityHandler) SetupTOTP(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())

	// Replacing an enrolled second factor would bypass the re-authentication
	// DisableTOTP demands, so it must be disabled first.
	if h.totpEnrolled(userID) {
		http.Redirect(w, r, totpAlreadyEnabledRedirect, http.StatusSeeOther)
		return
	}

	key, err := auth.GenerateTOTP(email)
	if err != nil {
		http.Error(w, "Failed to generate TOTP key", http.StatusInternalServerError)
		return
	}

	// Generate QR code PNG and base64 encode it.
	img, err := key.Image(200, 200)
	if err != nil {
		http.Error(w, "Failed to generate QR code", http.StatusInternalServerError)
		return
	}

	qrBase64, err := pngBase64(img)
	if err != nil {
		http.Error(w, "Failed to encode QR code", http.StatusInternalServerError)
		return
	}

	// Store pending secret in a signed cookie (10 min TTL).
	h.setTOTPPendingCookie(w, key.Secret())

	manualKey := key.Secret()
	errMsg := r.URL.Query().Get("error")

	templ.Handler(templates.TOTPSetup(qrBase64, manualKey, errMsg)).ServeHTTP(w, r)
}

// pngBase64 encodes an image as base64 PNG, the form both QR pages embed in a
// data: URI (the CSP allows data: images).
func pngBase64(img image.Image) (string, error) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", fmt.Errorf("encoding png: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// ConfirmTOTP verifies a TOTP code and enables 2FA for the user.
func (h *SecurityHandler) ConfirmTOTP(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())

	code := r.FormValue("code")

	// Get pending secret from signed cookie.
	secret, err := h.getTOTPPendingCookie(r)
	if err != nil {
		http.Redirect(w, r, withFlash("/settings/security", flashSecuritySetupExpired), http.StatusSeeOther)
		return
	}

	// Validate code against pending secret. The matched step is recorded below
	// so the setup code cannot then be replayed to log in or re-authenticate.
	setupStep, valid := auth.ValidateTOTPStep(secret, code, time.Now(), 0)
	if !valid {
		// Re-render setup page with error.
		// Re-generate QR code from the pending secret.
		http.Redirect(w, r, withFlash("/settings/security", flashSecurityInvalidCode), http.StatusSeeOther)
		return
	}

	// Load profile, enable TOTP. The lock keeps the enrolment check and the
	// write together on this node.
	defer lockUser(userID)()
	profile, err := h.loadProfile(userID)
	if err != nil {
		http.Error(w, "Failed to load profile", http.StatusInternalServerError)
		return
	}
	// A session alone must not be able to replace an enrolled second factor:
	// that would sidestep the password and code DisableTOTP requires.
	if profile.TotpEnabled {
		http.Redirect(w, r, totpAlreadyEnabledRedirect, http.StatusSeeOther)
		return
	}

	// Decode base32 secret to bytes for storage.
	secretBytes, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		http.Error(w, "Failed to decode TOTP secret", http.StatusInternalServerError)
		return
	}
	profile.TotpSecret = secretBytes
	profile.TotpEnabled = true
	profile.TotpLastStep = setupStep

	// Generate recovery codes.
	plaintextCodes, hashedCodes, err := auth.GenerateRecoveryCodes(8)
	if err != nil {
		http.Error(w, "Failed to generate recovery codes", http.StatusInternalServerError)
		return
	}
	profile.RecoveryCodes = hashedCodes
	// A switch left over from an earlier enrolment must not come back on its
	// own; it is turned on at the end of Add a device.
	profile.RequireAppPasswords = false

	// Save profile via Raft.
	if err := h.saveProfile(userID, profile); err != nil {
		http.Error(w, "Failed to save profile", http.StatusInternalServerError)
		return
	}

	// Clear pending cookie.
	h.clearTOTPPendingCookie(w)

	// The secret and enabled flag are part of the session epoch, so without a
	// fresh cookie the very next click would sign this device out and the
	// enrolment could never reach Add a device.
	h.reissueSessionCookie(w, r, userID, profile)

	// Continue to Add a device when the service is there, so the clients are
	// set up before the switch is offered.
	next := securityPath
	if h.appPasswords != nil {
		next = devicesSetupPath
	}
	templ.Handler(templates.TOTPRecoveryCodes(plaintextCodes, next)).ServeHTTP(w, r)
}

// DisableTOTP disables 2FA for the user after re-authentication: the current
// password and, because 2FA is on by definition here, a TOTP or recovery code.
func (h *SecurityHandler) DisableTOTP(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())

	password := r.FormValue("password")
	if password == "" {
		http.Redirect(w, r, withFlash("/settings/security", flashSecurityPasswordRequired), http.StatusSeeOther)
		return
	}

	defer lockUser(userID)()
	profile, ok := h.reauthenticate(w, r, userID, email, password, securityPath)
	if !ok {
		return
	}

	// Removing 2FA clears the switch in the same write. The switch is only
	// offered with 2FA, so leaving it on would leave no way to turn it off, and
	// an account with no app passwords would be shut out of its mail clients
	// with nothing visible to fix. App passwords themselves are kept.
	wasEnforced := profile.RequireAppPasswords
	profile.TotpSecret = nil
	profile.TotpEnabled = false
	profile.RecoveryCodes = nil
	profile.RequireAppPasswords = false

	if err := h.saveProfile(userID, profile); err != nil {
		http.Error(w, "Failed to save profile", http.StatusInternalServerError)
		return
	}
	h.succeed(r, email)
	h.reissueSessionCookie(w, r, userID, profile)

	flashes := []flashKey{flashSecurity2FADisabled}
	if wasEnforced {
		flashes = append(flashes, flashSecurity2FADisabledMailAgain)
	}
	http.Redirect(w, r, withFlash(securityPath, flashes...), http.StatusSeeOther)
}

// hashPassword is a seam so tests can count calls to the expensive hash.
var hashPassword = bcrypt.GenerateFromPassword

// ChangePassword handles password changes. Outcomes: SessionGeneration is
// bumped and the hash replaced, so every other web session ends on its next
// request (the epoch is per user) and IMAP/POP3/SMTP sessions end because the
// account state hashes the password. The calling device stays signed in: its
// cookie is re-issued with the new epoch and its original expiry. If the
// current cookie cannot be parsed no cookie is issued and the device is signed
// out like the others. Every registered client certificate is removed in the
// same profile write, and the user is told when there were any.
func (h *SecurityHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())

	// A directory account's password is changed in the directory.
	if p, err := h.loadProfile(userID); err == nil && p.AuthSource == auth.AuthSourceLDAP {
		http.Error(w, i18n.T(middleware.LocaleFromContext(r.Context()), "security.errPasswordManagedByDirectory"), http.StatusForbidden)
		return
	}

	currentPassword := r.FormValue("current_password")
	newPassword := r.FormValue("new_password")
	confirmPassword := r.FormValue("confirm_password")

	// Validate inputs.
	if currentPassword == "" || newPassword == "" || confirmPassword == "" {
		http.Redirect(w, r, withFlash("/settings/security", flashSecurityFieldsRequired), http.StatusSeeOther)
		return
	}

	// Mismatch, too short, then over bcrypt's 72-byte limit: all before the
	// same-password check and the hash.
	if perr := auth.ValidateNewPassword(newPassword, confirmPassword); perr != nil {
		flash := flashSecurityPasswordShort
		switch auth.PasswordErrorCode(perr) {
		case auth.PasswordMismatch:
			flash = flashSecurityPasswordsMismatch
		case auth.PasswordTooLong:
			flash = flashSecurityPasswordLong
		}
		http.Redirect(w, r, withFlash("/settings/security", flash), http.StatusSeeOther)
		return
	}

	if currentPassword == newPassword {
		http.Redirect(w, r, withFlash("/settings/security", flashSecurityPasswordSame), http.StatusSeeOther)
		return
	}

	// Throttled clients must not reach the hash: it is the expensive step and
	// runs before the lock is taken.
	if ip := middleware.ClientIP(r); h.limiter != nil && h.limiter.IsLimited(ip) {
		w.Header().Set("Retry-After", strconv.Itoa(int(h.limiter.Window().Seconds())))
		http.Error(w, "Too many attempts. Please try again later.", http.StatusTooManyRequests)
		return
	}

	// Hash outside the per-user lock; the profile is re-read inside it.
	hash, err := hashPassword([]byte(newPassword), auth.PasswordHashCost)
	if err != nil {
		http.Error(w, "Failed to hash password", http.StatusInternalServerError)
		return
	}

	// The lock covers the re-authentication and the profile write only.
	// Revoking app passwords (up to ten Raft writes) never touches the profile
	// and runs after the lock is released.
	var certsCleared bool
	profile, saved := func() (*bongov1.UserProfile, bool) {
		defer lockUser(userID)()
		profile, ok := h.reauthenticate(w, r, userID, email, currentPassword, securityPath)
		if !ok {
			return nil, false
		}
		// Checked again on the profile that is written: the first check is
		// skipped when its read fails, and the account may have moved to the
		// directory since.
		if profile.AuthSource == auth.AuthSourceLDAP {
			http.Error(w, i18n.T(middleware.LocaleFromContext(r.Context()), "security.errPasswordManagedByDirectory"), http.StatusForbidden)
			return nil, false
		}
		profile.PasswordHash = hash
		profile.SessionGeneration++
		// A changed password often answers a compromise, and an attacker
		// who had the password could have registered a certificate of
		// their own: registrations go in the same write.
		certsCleared = len(profile.ClientCertificates) > 0
		profile.ClientCertificates = nil
		if err := h.saveProfile(userID, profile); err != nil {
			http.Error(w, "Failed to save profile", http.StatusInternalServerError)
			return nil, false
		}
		return profile, true
	}()
	if !saved {
		return
	}
	if certsCleared {
		slog.Info("login: client certificates cleared", "user_id", userID, "reason", "password changed")
	}
	h.succeed(r, email)
	h.reissueSessionCookie(w, r, userID, profile)

	// The password is already changed, so a revoke failure cannot undo it: the
	// user is told, not shown plain success. RevokeAll is not atomic; it stops
	// at the first failure and reports how many it removed.
	flashes := []flashKey{flashSecurityPasswordChanged}
	if r.FormValue("revoke_app_passwords") != "" && h.appPasswords != nil {
		n, err := h.appPasswords.RevokeAll(userID)
		switch {
		case err != nil:
			slog.Error("password changed but app passwords were not all revoked",
				"user_id", userID, "revoked", n, "error", err)
			flashes = []flashKey{flashSecurityRevokeIncomplete}
		case profile.TotpEnabled && profile.RequireAppPasswords:
			// Every protocol credential is gone and the account password is
			// refused in mail clients: say so.
			flashes = []flashKey{flashSecurityAppPasswordsReadd}
		}
	}
	if certsCleared {
		flashes = append(flashes, flashSecurityClientCertsCleared)
	}

	http.Redirect(w, r, withFlash(securityPath, flashes...), http.StatusSeeOther)
}

// reissueSessionCookie gives the calling device a cookie for the profile's new
// session epoch, keeping its original expiry, so a change to the password or
// the second factor ends every other session but not this one. If the current
// cookie cannot be parsed nothing is issued and the device signs out with the
// rest.
func (h *SecurityHandler) reissueSessionCookie(w http.ResponseWriter, r *http.Request, userID string, profile *bongov1.UserProfile) {
	data, err := middleware.ParseSessionCookie(h.sessionSecret, r)
	if err != nil || data.UserID != userID {
		return
	}
	epoch := security.SessionEpoch(profile.PasswordHash, profile.TotpSecret, profile.TotpEnabled, profile.SessionGeneration)
	http.SetCookie(w, middleware.ReissueSessionCookie(h.sessionSecret, *data, h.tlsEnabled, epoch))
}

var totpAlreadyEnabledRedirect = withFlash("/settings/security", flashSecurity2FAAlreadyEnabled)

// totpEnrolled reports whether the user already has 2FA enabled. A profile
// that cannot be read counts as enrolled, so the guard fails closed.
func (h *SecurityHandler) totpEnrolled(userID string) bool {
	profile, err := h.loadProfile(userID)
	return err != nil || profile.TotpEnabled
}

// reauthenticate checks the password and, for a 2FA account, the second factor
// from the totp_code field. On success it returns the freshly loaded profile
// with the consumed factor already applied to it (TOTP step advanced, or the
// recovery code removed); the caller persists it together with its own change,
// so the factor is only spent when the change is written. On failure it has
// already written the response and returns ok=false. The caller holds the
// per-user lock across this call and its write.
// back is where a wrong password or code returns to; it must be a fixed
// same-origin path.
func (h *SecurityHandler) reauthenticate(w http.ResponseWriter, r *http.Request, userID, email, password, back string) (*bongov1.UserProfile, bool) {
	ip := middleware.ClientIP(r)
	if h.limiter != nil && h.limiter.IsLimited(ip) {
		w.Header().Set("Retry-After", strconv.Itoa(int(h.limiter.Window().Seconds())))
		http.Error(w, "Too many attempts. Please try again later.", http.StatusTooManyRequests)
		return nil, false
	}

	// The password is compared with the profile loaded here, under the
	// caller's per-user lock, which is also the profile the caller writes
	// back. A separate Authenticate read could see a different profile from
	// the one then updated if an admin reset landed in between.
	profile, err := h.loadProfile(userID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		http.Error(w, "Failed to load profile", http.StatusInternalServerError)
		return nil, false
	}
	if err != nil || profile.Disabled || !h.verifyPassword(profile, password) {
		h.fail(ip, email)
		http.Redirect(w, r, withFlash(back, flashSecurityInvalidPassword), http.StatusSeeOther)
		return nil, false
	}

	if profile.TotpEnabled {
		if ok, _ := consumeSecondFactor(profile, r.FormValue("totp_code"), time.Now()); !ok {
			h.fail(ip, email)
			http.Redirect(w, r, withFlash(back, flashSecurityInvalidAuthCode), http.StatusSeeOther)
			return nil, false
		}
	}
	return profile, true
}

func (h *SecurityHandler) fail(ip, email string) {
	if h.limiter != nil {
		h.limiter.RecordFailure(ip, email)
	}
}

func (h *SecurityHandler) succeed(r *http.Request, email string) {
	if h.limiter != nil {
		h.limiter.Succeed(middleware.ClientIP(r), email)
	}
}

// --- Internal helpers ---

func (h *SecurityHandler) loadProfile(userID string) (*bongov1.UserProfile, error) {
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

func (h *SecurityHandler) saveProfile(userID string, profile *bongov1.UserProfile) error {
	data, err := proto.Marshal(profile)
	if err != nil {
		return fmt.Errorf("marshaling profile: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   []byte(fmt.Sprintf("/user/%s/profile", userID)),
		Value: data,
	}
	return h.applier.ApplyCommand(cmd, 5*time.Second)
}

func (h *SecurityHandler) setTOTPPendingCookie(w http.ResponseWriter, secret string) {
	payload := totpPendingPayload{
		Secret: secret,
		Exp:    time.Now().Add(totpPendingCookieTTL).Unix(),
	}

	data, _ := json.Marshal(payload) // #nosec G117 -- TOTP setup secret is signed and stored temporarily in an HttpOnly cookie
	value := middleware.SignValue(h.sessionSecret, middleware.TOTPSetupCookiePurpose, data)

	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure is set from runtime TLS/proxy config so dev HTTP can enable TOTP
		Name:     totpPendingCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.tlsEnabled,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(totpPendingCookieTTL.Seconds()),
	})
}

func (h *SecurityHandler) getTOTPPendingCookie(r *http.Request) (string, error) {
	cookie, err := r.Cookie(totpPendingCookieName)
	if err != nil {
		return "", err
	}

	data, err := middleware.VerifyValue(h.sessionSecret, middleware.TOTPSetupCookiePurpose, cookie.Value)
	if err != nil {
		return "", err
	}

	var payload totpPendingPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return "", err
	}

	if time.Now().Unix() > payload.Exp {
		return "", http.ErrNoCookie
	}

	return payload.Secret, nil
}

func (h *SecurityHandler) clearTOTPPendingCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- clearing must also work for non-Secure dev TOTP cookies
		Name:     totpPendingCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}
