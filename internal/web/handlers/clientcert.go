package handlers

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/bongo-project/bongo/internal/auth"
	"github.com/bongo-project/bongo/internal/i18n"
	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/web/middleware"
	"github.com/bongo-project/bongo/internal/web/templates"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

const maxClientCertSubjectRunes = 128

// ApplyClientCertTLS makes cfg ask for a client certificate and advertise pool's
// CA names, without requiring one and without verifying one in the handshake.
//
// tls.VerifyClientCertIfGiven is deliberately not used: it aborts the handshake
// when the presented certificate is expired, from another CA or lacks
// clientAuth, so a browser holding such a certificate would get a TLS error on
// every page (password form and CalDAV included). With RequestClientCert the
// handshake always completes; the chain, usage and expiry are checked by
// verifyClientCert on every login and registration. The certificate still has
// to be proved by the browser: Go checks the CertificateVerify signature
// whenever a certificate is sent.
func ApplyClientCertTLS(cfg *tls.Config, pool *x509.CertPool) {
	cfg.ClientAuth = tls.RequestClientCert
	cfg.ClientCAs = pool
}

// verifyClientCert returns the leaf certificate the request's connection
// presented when it chains to pool, is valid for client authentication and is
// not expired or not yet valid. It reads only r.TLS: no header is ever
// consulted, so a proxy cannot assert a certificate. It runs on every call and
// caches nothing, because a resumed TLS session carries the old peer
// certificate.
func verifyClientCert(r *http.Request, pool *x509.CertPool) (*x509.Certificate, bool) {
	if pool == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, false
	}
	leaf := r.TLS.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range r.TLS.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         pool,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime:   time.Now(),
	})
	if err != nil {
		return nil, false
	}
	return leaf, true
}

// certFingerprint is the SHA-256 of the certificate's DER encoding.
func certFingerprint(c *x509.Certificate) []byte {
	sum := sha256.Sum256(c.Raw)
	return sum[:]
}

// certRegistered reports whether fp is among the profile's certificates. It
// compares every entry, so the time does not depend on where a match sits.
func certRegistered(profile *bongov1.UserProfile, fp []byte) bool {
	found := 0
	for _, rc := range profile.ClientCertificates {
		found |= subtle.ConstantTimeCompare(rc.Sha256, fp)
	}
	return found == 1
}

// certDisplayName is the subject common name for display: attacker-influenced
// text from a CA-issued certificate, so control characters go and the length is
// capped. The template escapes it.
func certDisplayName(c *x509.Certificate) string {
	cn := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, c.Subject.CommonName)
	if r := []rune(cn); len(r) > maxClientCertSubjectRunes {
		cn = string(r[:maxClientCertSubjectRunes])
	}
	return cn
}

// profileLookup is implemented by authenticators that can read a profile
// without a password. *auth.LocalAuth does.
type profileLookup interface {
	LookupProfile(username string) (string, *bongov1.UserProfile, error)
}

var _ profileLookup = (*auth.LocalAuth)(nil)

// SetClientCertPool turns on certificate login with the CA pool from
// web.client_ca. A nil pool (the default) leaves it off.
func (h *AuthHandler) SetClientCertPool(pool *x509.CertPool) { h.clientCAs = pool }

// checkClientCert is the verification CertificateLogin calls. It is a seam so
// tests can count calls; production code never replaces it.
var checkClientCert = verifyClientCert

// CertificateLogin signs in with the client certificate of the connection. It
// is an explicit button, never automatic, so logging out stays logged out.
// Every refusal is the same page as a wrong password, with the same status, and
// costs a failure against the login limiter; no branch runs bcrypt.
//
// The chain verification runs first, on every request and whatever the account
// lookup returns: it is the expensive step, and running it only for a live
// account would let response time tell which addresses exist. The refusals
// after it (unknown login, standing: disabled, resource, shared, web switched
// off; directory account; certificate invalid or not registered) are cheap and
// all end the same way. A directory account is refused because this path never
// asks the directory, so a user removed there could still sign in.
func (h *AuthHandler) CertificateLogin(w http.ResponseWriter, r *http.Request) {
	if h.clientCAs == nil {
		http.NotFound(w, r)
		return
	}
	if !parseLoginForm(w, r) {
		return
	}
	email := r.FormValue("email")
	remember := r.FormValue("remember") == "1"
	ip := middleware.ClientIP(r)

	refuse := func() {
		h.recordFailure(ip, email)
		h.renderLogin(w, r, "Invalid email or password.")
	}

	leaf, certOK := checkClientCert(r, h.clientCAs)
	pl, ok := h.auth.(profileLookup)
	if !ok {
		refuse()
		return
	}
	userID, profile, err := pl.LookupProfile(email)
	if err != nil {
		refuse()
		return
	}
	if auth.CheckStanding(profile) != nil || store.FeatureDisabled(profile, store.FeatureWeb) || profile.AuthSource == auth.AuthSourceLDAP {
		refuse()
		return
	}
	if !certOK || !certRegistered(profile, certFingerprint(leaf)) {
		refuse()
		return
	}
	slog.Info("login: certificate accepted", "user_id", userID)

	canonical := store.NormaliseAddress(email)
	if profile.Email != "" {
		canonical = profile.Email
	}
	h.issueLogin(w, r, userID, email, canonical, remember, profile)
}

// --- Security settings: register and remove ---

// SetClientCertPool turns on the registration section with the CA pool from
// web.client_ca.
func (h *SecurityHandler) SetClientCertPool(pool *x509.CertPool) { h.clientCAs = pool }

// clientCertsView builds the Security page card.
func (h *SecurityHandler) clientCertsView(r *http.Request, profile *bongov1.UserProfile) templates.ClientCertView {
	view := templates.ClientCertView{Enabled: h.clientCAs != nil && profile.AuthSource != auth.AuthSourceLDAP}
	if !view.Enabled {
		return view
	}
	locale := middleware.LocaleFromContext(r.Context())
	for _, rc := range profile.ClientCertificates {
		view.Rows = append(view.Rows, templates.ClientCertRow{
			Fingerprint: hex.EncodeToString(rc.Sha256),
			Subject:     rc.Subject,
			Expires:     i18n.FormatDate(locale, time.Unix(rc.NotAfter, 0), true),
			Added:       i18n.FormatDate(locale, time.Unix(rc.AddedAt, 0), true),
		})
	}
	view.CanAdd = len(profile.ClientCertificates) < store.MaxClientCertificates
	if leaf, ok := verifyClientCert(r, h.clientCAs); ok {
		view.Presented = true
		view.PresentedSubject = certDisplayName(leaf)
		view.PresentedRegistered = certRegistered(profile, certFingerprint(leaf))
	}
	return view
}

// clientCertsAvailable refuses when the feature is off (404, as if the route
// did not exist) or the account is a directory account (403: a certificate
// login never asks the directory).
func (h *SecurityHandler) clientCertsAvailable(w http.ResponseWriter, r *http.Request, profile *bongov1.UserProfile) bool {
	if h.clientCAs == nil {
		http.NotFound(w, r)
		return false
	}
	if profile != nil && profile.AuthSource == auth.AuthSourceLDAP {
		http.Error(w, i18n.T(middleware.LocaleFromContext(r.Context()), "security.errClientCertsUnavailable"), http.StatusForbidden)
		return false
	}
	return true
}

// AddClientCert registers the certificate this browser presented on the current
// connection. Registration needs the account password (and the second factor
// with 2FA on) like the rest of this page. Only a presented certificate is
// accepted, never pasted text: presenting it proves the browser holds the key,
// where a pasted certificate would let anyone bind a certificate they do not
// control to an account.
func (h *SecurityHandler) AddClientCert(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())
	if !h.clientCertsAvailable(w, r, nil) {
		return
	}
	password := r.FormValue("password")
	if password == "" {
		http.Redirect(w, r, withFlash(securityPath, flashSecurityPasswordRequired), http.StatusSeeOther)
		return
	}

	defer lockUser(userID)()
	profile, ok := h.reauthenticate(w, r, userID, email, password, securityPath)
	if !ok {
		return
	}
	if !h.clientCertsAvailable(w, r, profile) {
		return
	}
	leaf, ok := verifyClientCert(r, h.clientCAs)
	if !ok {
		http.Redirect(w, r, withFlash(securityPath, flashClientCertInvalid), http.StatusSeeOther)
		return
	}
	fp := certFingerprint(leaf)
	for _, rc := range profile.ClientCertificates {
		if bytes.Equal(rc.Sha256, fp) {
			http.Redirect(w, r, withFlash(securityPath, flashClientCertDuplicate), http.StatusSeeOther)
			return
		}
	}
	if len(profile.ClientCertificates) >= store.MaxClientCertificates {
		http.Redirect(w, r, withFlash(securityPath, flashClientCertLimit), http.StatusSeeOther)
		return
	}
	profile.ClientCertificates = append(profile.ClientCertificates, &bongov1.ClientCertificate{
		Sha256:   fp,
		Subject:  certDisplayName(leaf),
		NotAfter: leaf.NotAfter.Unix(),
		AddedAt:  time.Now().Unix(),
	})
	if err := h.saveProfile(userID, profile); err != nil {
		slog.Error("login: client certificate not saved", "user_id", userID, "error", err)
		http.Error(w, "Failed to save profile", http.StatusInternalServerError)
		return
	}
	h.succeed(r, email)
	slog.Info("login: client certificate registered", "user_id", userID)
	http.Redirect(w, r, withFlash(securityPath, flashClientCertAdded), http.StatusSeeOther)
}

// RemoveClientCert removes a registered certificate by fingerprint. It bumps the
// session generation, which ends every web session of the user: a session does
// not record how it was opened, so the sessions a removed certificate opened
// can only be ended by ending all of them. The calling device keeps its
// session through a re-issued cookie.
func (h *SecurityHandler) RemoveClientCert(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())
	if !h.clientCertsAvailable(w, r, nil) {
		return
	}
	password := r.FormValue("password")
	if password == "" {
		http.Redirect(w, r, withFlash(securityPath, flashSecurityPasswordRequired), http.StatusSeeOther)
		return
	}
	fp, err := hex.DecodeString(r.FormValue("fingerprint"))
	if err != nil || len(fp) != sha256.Size {
		http.Redirect(w, r, withFlash(securityPath, flashClientCertNotFound), http.StatusSeeOther)
		return
	}

	defer lockUser(userID)()
	profile, ok := h.reauthenticate(w, r, userID, email, password, securityPath)
	if !ok {
		return
	}
	kept := make([]*bongov1.ClientCertificate, 0, len(profile.ClientCertificates))
	for _, rc := range profile.ClientCertificates {
		if !bytes.Equal(rc.Sha256, fp) {
			kept = append(kept, rc)
		}
	}
	if len(kept) == len(profile.ClientCertificates) {
		http.Redirect(w, r, withFlash(securityPath, flashClientCertNotFound), http.StatusSeeOther)
		return
	}
	profile.ClientCertificates = kept
	profile.SessionGeneration++
	if err := h.saveProfile(userID, profile); err != nil {
		slog.Error("login: client certificate not removed", "user_id", userID, "error", err)
		http.Error(w, "Failed to save profile", http.StatusInternalServerError)
		return
	}
	h.succeed(r, email)
	h.reissueSessionCookie(w, r, userID, profile)
	slog.Info("login: client certificate removed", "user_id", userID)
	http.Redirect(w, r, withFlash(securityPath, flashClientCertRemoved), http.StatusSeeOther)
}
