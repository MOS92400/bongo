package handlers

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	netmail "net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"
	"github.com/go-chi/chi/v5"
	"github.com/jhillyerd/enmime/v2"
	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/i18n"
	"github.com/bongo-project/bongo/internal/mail"
	"github.com/bongo-project/bongo/internal/mimesafe"
	"github.com/bongo-project/bongo/internal/queue"
	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/web/middleware"
	"github.com/bongo-project/bongo/internal/web/sanitize"
	"github.com/bongo-project/bongo/internal/web/templates"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

const composeMultipartMaxBytes = 33 << 20

// composeUploadMaxMemory is the maxMemory for compose forms. It stays large
// rather than using uploadMaxMemory because net/http allows non-file values
// only maxMemory plus 10 MiB in total, and the rich-text body field carries
// inline images as data URIs well past that. The body cap above still bounds the
// request; anything of the 33 MiB beyond this figure spools to disk.
const composeUploadMaxMemory = 32 << 20

// localRecipientResolver resolves an email address to a local user ID.
// Defined at the consumer (ComposeHandler) to avoid an import cycle with
// internal/smtp. Satisfied by *store.RecipientResolver.
type localRecipientResolver interface {
	ResolveRecipient(email string) (string, error)
	// ResolveAccount is the strict lookup (primary, aliases, domain aliases;
	// no catch-all or postmaster). Reply-all uses it to recognise the user's
	// own addresses.
	ResolveAccount(email string) (string, error)
}

// ComposeHandler handles email composition.
type ComposeHandler struct {
	pebble      *store.PebbleStore
	blobs       *store.BlobStore
	mailboxes   *store.MailboxStore
	search      *store.SearchManager
	applier     store.RaftApplier
	queueStore  *queue.QueueStore
	rateLimiter *mail.RateLimiter
	// spamTag returns the antispam tag threshold for the unsubscribe gate
	// (compose_unsubscribe.go); nil means the default.
	spamTag func() float64
	// recipientRL is the per-user external-recipient budget shared with SMTP
	// submission, keyed by user ID. nil = unlimited.
	recipientRL *mail.RateLimiter
	// messageRL is the per-user messages-per-minute limiter shared with SMTP
	// submission, keyed by user ID. nil = unlimited.
	messageRL *mail.RateLimiter
	// sendLimits reads a user's per-user send limits; nil = all global.
	sendLimits func(userID string) (*bongov1.SendLimits, error)
	// groups expands a group address; groupFanout caps the member copies one
	// account may cause per hour (shared with SMTP submission).
	groups        groupExpander
	groupFanout   *mail.FanoutLimiter
	journaler     MessageJournaler // nil = nothing is journaled
	maxRecipients int              // per-message cap on To+Cc+Bcc together; <= 0 means defaultMaxRecipients
	// contacts expands a contact group in autocomplete and on ?contact_group=.
	// nil = no contact groups.
	contacts  *store.ContactStore
	prefs     *store.PreferenceStore
	resolver  localRecipientResolver // unified address→userID resolver
	addresses *store.AddressStore    // for send-as From picker and enforcement
	logger    *slog.Logger
	quota     QuotaChecker    // nil = unlimited
	acl       *store.ACLStore // finds the shared inboxes a user may send as
	spool     localSpooler    // inbound pipeline spool for local recipients

	// dedupMinSize is the attachment-dedup threshold. > 0 stores sent mail as a
	// skeleton + deduplicated attachment blobs; <= 0 keeps whole-raw.
	dedupMinSize int
	// disclaimers decides which disclaimer the sender's domain adds; nil = none.
	disclaimers *store.DisclaimerPlanner
	// sendLocks serialises concurrent submissions of one send ID within this
	// process (a double click).
	sendLocks keyedMutex

	// galDir adds directory (LDAP) entries to autocomplete and galLimiter
	// budgets GET /api/gal per user (compose_gal_directory.go). Both may be nil.
	galDir     galDirectory
	galLimiter *mail.RateLimiter
}

// localSpooler is the slice of the inbound pipeline spool compose needs:
// writing one QueueEnvelope for asynchronous local delivery.
// *pipeline.SpoolStore satisfies it.
type localSpooler interface {
	Enqueue(env *bongov1.QueueEnvelope) error
}

// SetSpool sets the inbound pipeline spool that local recipients are delivered
// through, the same path SMTP submission uses.
func (h *ComposeHandler) SetSpool(s localSpooler) { h.spool = s }

// SetQuotaChecker enables the domain storage-quota check on Send and SaveDraft.
func (h *ComposeHandler) SetQuotaChecker(qc QuotaChecker) { h.quota = qc }

// SetAttachmentDedup sets the minimum encoded-attachment size for splitting sent
// mail into deduplicated blobs. A non-positive value disables it.
func (h *ComposeHandler) SetAttachmentDedup(minSize int) { h.dedupMinSize = minSize }

// NewComposeHandler creates a ComposeHandler.
func NewComposeHandler(pebble *store.PebbleStore, blobs *store.BlobStore, mailboxes *store.MailboxStore, search *store.SearchManager, applier store.RaftApplier, logger *slog.Logger) *ComposeHandler {
	return &ComposeHandler{
		pebble:    pebble,
		blobs:     blobs,
		mailboxes: mailboxes,
		search:    search,
		applier:   applier,
		logger:    logger,
	}
}

// SetQueueStore sets the queue store for outbound delivery.
func (h *ComposeHandler) SetQueueStore(qs *queue.QueueStore) {
	h.queueStore = qs
}

// SetRateLimiter sets the rate limiter for outbound messages.
func (h *ComposeHandler) SetRateLimiter(rl *mail.RateLimiter) {
	h.rateLimiter = rl
}

// SetRecipientLimiter sets the shared per-user external-recipient budget.
func (h *ComposeHandler) SetRecipientLimiter(rl *mail.RateLimiter) { h.recipientRL = rl }

// RecipientLimiter returns the shared per-user external-recipient budget, or nil.
func (h *ComposeHandler) RecipientLimiter() *mail.RateLimiter { return h.recipientRL }

// SetContacts enables contact groups in compose: autocomplete offers them and
// their addresses are looked up. Without it compose behaves as before.
func (h *ComposeHandler) SetContacts(cs *store.ContactStore) { h.contacts = cs }

// SetMaxRecipients sets the per-message cap on To, Cc and Bcc recipients together.
func (h *ComposeHandler) SetMaxRecipients(n int) { h.maxRecipients = n }

// defaultMaxRecipients matches the SMTP max_recipients default. It caps To, Cc
// and Bcc together.
const defaultMaxRecipients = 100

// SetPreferences sets the preference store for per-user settings.
func (h *ComposeHandler) SetPreferences(prefs *store.PreferenceStore) {
	h.prefs = prefs
}

// SetLocalResolver injects the shared recipient resolver used by resolveLocalUser.
// When nil, resolveLocalUser treats every address as non-local, so it must not be
// left nil in production.
func (h *ComposeHandler) SetLocalResolver(r localRecipientResolver) {
	h.resolver = r
}

// SetAddressStore injects the address store for the send-as From picker and
// server-side enforcement. When nil, the picker shows only the session email and
// send-as enforcement is bypassed (for edge/pre-migration nodes).
func (h *ComposeHandler) SetAddressStore(as *store.AddressStore) {
	h.addresses = as
}

// SetACLStore sets the grant store the From picker uses to find the shared
// inboxes the user belongs to. Without it the picker lists no shared inbox.
func (h *ComposeHandler) SetACLStore(acl *store.ACLStore) { h.acl = acl }

// sharedFromOptions returns the primary addresses of the shared inboxes userID
// may send as. Candidates come from the mailbox shares the user holds (the
// folder grants made for each member), and each is kept only when CanSendAs
// agrees, so the member list stays the authority and rights alone add nothing.
func (h *ComposeHandler) sharedFromOptions(userID, primaryEmail string) []string {
	if h.acl == nil || h.addresses == nil {
		return nil
	}
	held, err := h.acl.MailboxesSharedWith(userID, time.Now())
	if err != nil {
		h.logger.Warn("web: listing shared inboxes for the From picker failed", "user", userID, "error", err)
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, hs := range held {
		if hs.Owner == userID || seen[hs.Owner] {
			continue
		}
		seen[hs.Owner] = true
		addr, err := h.acl.PrimaryAddressOf(hs.Owner)
		if err != nil {
			continue
		}
		if ok, err := store.CanSendAs(h.addresses, userID, primaryEmail, addr); err == nil && ok {
			out = append(out, strings.ToLower(addr))
		}
	}
	slices.Sort(out)
	return out
}

// buildFromPickerOptions returns the list of addresses the authenticated user
// may send from (those owned by userID with CanSend=true AND Verified=true),
// plus the currently selected address (defaults to the session primary email).
//
// When the address store is nil or ListByUser returns no results, a single-entry
// slice containing primaryEmail is returned so the template hides the picker and
// the send path falls back to the session email as before.
func (h *ComposeHandler) buildFromPickerOptions(userID, primaryEmail string) (options []string, selected string) {
	options, selected = h.ownFromPickerOptions(userID, primaryEmail)
	for _, addr := range h.sharedFromOptions(userID, primaryEmail) {
		if !slices.ContainsFunc(options, func(o string) bool { return strings.EqualFold(o, addr) }) {
			options = append(options, addr)
		}
	}
	return options, selected
}

func (h *ComposeHandler) ownFromPickerOptions(userID, primaryEmail string) (options []string, selected string) {
	primaryLower := strings.ToLower(primaryEmail)
	selected = primaryLower

	if h.addresses == nil {
		return []string{primaryEmail}, selected
	}

	addrs, err := h.addresses.ListByUser(userID)
	if err != nil || len(addrs) == 0 {
		return []string{primaryEmail}, selected
	}

	// Filter: keep only addresses owned by this user with CanSend && Verified.
	// Always check via Pebble (Get) — SQLite's can_send/verified columns may be stale.
	for _, addr := range addrs {
		if ok, err := store.CanSendAs(h.addresses, userID, primaryEmail, addr); err != nil || !ok {
			continue
		}
		options = append(options, strings.ToLower(addr))
	}

	// Ensure the primary email is always in the list (safety net for pre-migration
	// nodes where the primary might not yet be indexed in SQLite).
	hasPrimary := false
	for _, opt := range options {
		if strings.EqualFold(opt, primaryEmail) {
			hasPrimary = true
			break
		}
	}
	if !hasPrimary {
		options = append([]string{primaryLower}, options...)
	}

	if len(options) == 0 {
		return []string{primaryEmail}, selected
	}
	return options, selected
}

// maxComposeToBytes caps the ?to= prefill (the RFC 5321 path limit).
const maxComposeToBytes = 320

// composeToPrefill returns raw when it is exactly one bare address, with no
// line breaks and within the length cap, and "" otherwise. The value is shown
// in an input and later reused as a recipient, so anything else is dropped.
func composeToPrefill(raw string) string {
	// The CR/LF and display-name checks are redundant with addr.Address != raw below; kept as defence in depth.
	if raw == "" || len(raw) > maxComposeToBytes || strings.ContainsAny(raw, "\r\n") {
		return ""
	}
	addr, err := netmail.ParseAddress(raw)
	if err != nil || addr.Name != "" || addr.Address != raw {
		return ""
	}
	return addr.Address
}

// NewMessage renders the compose form. A single valid ?to= address prefills
// the recipient (used by the Email button on a contact).
func (h *ComposeHandler) NewMessage(w http.ResponseWriter, r *http.Request) {
	to := composeToPrefill(r.URL.Query().Get("to"))
	userID, email := middleware.UserFromContext(r.Context())
	if guid := r.URL.Query().Get("contact_group"); guid != "" && to == "" {
		var notice string
		to, notice = h.contactGroupPrefill(userID, middleware.LocaleFromContext(r.Context()), guid)
		if notice != "" {
			r = r.WithContext(templates.WithComposeNotice(r.Context(), notice))
		}
	}
	body := h.signatureBody(userID)
	fromOpts, fromSel := h.buildFromPickerOptions(userID, email)

	if r.Header.Get("HX-Request") == "true" {
		templ.Handler(templates.ComposePage("new", to, "", "", "", body, "", 0, fromOpts, fromSel, "", h.selfCardOption(userID, false))).ServeHTTP(w, r)
		return
	}

	mailboxInfos := h.loadMailboxInfos(userID)
	templ.Handler(templates.ComposePageFull("new", to, "", "", "", body, "", 0, mailboxInfos, nil, email, fromOpts, fromSel, "", h.selfCardOption(userID, false))).ServeHTTP(w, r)
}

// maxQuickReplyRunes caps the quick reply text carried by the quick reply form.
const maxQuickReplyRunes = 2000

// quickReplyBodyMaxBytes bounds the quick reply POST body: the capped text at
// four bytes a rune, plus the CSRF field, with headroom.
const quickReplyBodyMaxBytes = 64 << 10

// truncateRunes returns s cut to at most n runes without splitting a rune.
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// Reply renders the reply form with pre-filled fields.
func (h *ComposeHandler) Reply(w http.ResponseWriter, r *http.Request) {
	h.serveReply(w, r, false)
}

// ReplyList renders the reply form addressed to the message's mailing list
// only (the List-Post mailto: address). The address is derived on the server
// from the stored message, never from the request. A message without a usable
// List-Post redirects to a blank composer, like a missing message does.
func (h *ComposeHandler) ReplyList(w http.ResponseWriter, r *http.Request) {
	h.serveReply(w, r, true)
}

// serveReply is the shared prelude of Reply and ReplyList: it loads the message
// and its envelope once, works out the recipients and renders the composer.
func (h *ComposeHandler) serveReply(w http.ResponseWriter, r *http.Request, toList bool) {
	userID, replyEmail := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, _ := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)

	msg, _ := h.mailboxes.GetMessage(userID, mailbox, uint32(uid))
	if msg == nil {
		http.Redirect(w, r, "/compose", http.StatusSeeOther)
		return
	}

	meta := h.loadMailMeta(userID, msg.MailGuid)
	if meta == nil {
		http.Redirect(w, r, "/compose", http.StatusSeeOther)
		return
	}

	subject := meta.Subject
	if !strings.HasPrefix(strings.ToLower(subject), "re:") {
		subject = "Re: " + subject
	}

	// The blob is read and parsed once: for the quote and for the headers that
	// older messages (or ones delivered without the stored fields) lack.
	env := h.loadEnvelope(meta)
	body := h.signatureBody(userID) + quotedBody(meta, env)

	var replyTo, replyCc string
	if toList {
		replyTo = listPostAddress(firstNonEmpty(meta.ListPost, envelopeHeader(env, "List-Post")))
		if replyTo == "" {
			http.Redirect(w, r, "/compose", http.StatusSeeOther)
			return
		}
	} else {
		replyTo, replyCc = h.replyRecipients(r, userID, replyEmail, meta, env)
	}

	// Text typed into the message view's quick reply card seeds the body. It
	// arrives in a POST body, never the URL, so it stays out of history and
	// Referer. It is plain text; the composer template escapes it.
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, quickReplyBodyMaxBytes)
	}
	if quick := strings.TrimSpace(r.PostFormValue("quick")); quick != "" {
		body = truncateRunes(quick, maxQuickReplyRunes) + "\n" + body
	}

	fromOpts, fromSel := h.buildFromPickerOptions(userID, replyEmail)

	if r.Header.Get("HX-Request") == "true" {
		templ.Handler(templates.ComposePage("reply", replyTo, replyCc, "", subject, body, mailbox, uint32(uid), fromOpts, fromSel, "", h.selfCardOption(userID, false))).ServeHTTP(w, r)
		return
	}

	mailboxInfos := h.loadMailboxInfos(userID)
	templ.Handler(templates.ComposePageFull("reply", replyTo, replyCc, "", subject, body, mailbox, uint32(uid), mailboxInfos, nil, replyEmail, fromOpts, fromSel, "", h.selfCardOption(userID, false))).ServeHTTP(w, r)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// replyRecipients returns the To and Cc field values of a plain reply or a
// reply-all.
//
// To is the Reply-To address list when it parses, else From, in both cases
// without the user's own addresses. When nothing foreign is left the message
// is the user's own (sent by them, or redirecting replies back to them), and
// To becomes the original To recipients, as mail clients do for both Reply and
// Reply all. A note to self falls back to the primary, so To is never empty.
func (h *ComposeHandler) replyRecipients(r *http.Request, userID, primary string, meta *bongov1.MailMeta, env *enmime.Envelope) (to, cc string) {
	var toAddrs []string // bare addresses in To, for the Cc dedup
	replyToAddrs := replyToAddresses(firstNonEmpty(meta.ReplyTo, rawAddressHeader(env, "Reply-To")))
	for _, a := range replyToAddrs {
		if !h.isOwnAddress(userID, primary, a) {
			toAddrs = append(toAddrs, a)
		}
	}
	if len(toAddrs) > 0 {
		to = strings.Join(toAddrs, ", ")
	} else if from, err := netmail.ParseAddress(meta.From); err != nil {
		// Ownership cannot be tested on an unparseable From; keep it raw.
		to = meta.From
	} else if !h.isOwnAddress(userID, primary, from.Address) {
		to = meta.From
		toAddrs = []string{from.Address}
	}
	if to == "" {
		// The user's own message: address its recipients.
		seenTo := map[string]bool{}
		for _, a := range replyAllCandidates(env, meta.To, nil) {
			key := strings.ToLower(a)
			if seenTo[key] || h.isOwnAddress(userID, primary, a) {
				continue
			}
			seenTo[key] = true
			toAddrs = append(toAddrs, a)
		}
		if len(toAddrs) == 0 {
			toAddrs = []string{primary}
		}
		to = strings.Join(toAddrs, ", ")
	}

	// Reply-all is used when the request asks for it (?all=1, the message
	// view's Reply all button) or when the default_reply preference says so.
	replyAll := r.URL.Query().Get("all") == "1"
	if !replyAll && h.prefs != nil {
		up := h.prefs.Get(userID)
		replyAll = up.DefaultReply == bongov1.DefaultReplyMode_REPLY_MODE_ALL
	}
	if !replyAll {
		return to, ""
	}

	// Cc = original To + original Cc minus the user's own addresses and the
	// addresses already in To.
	seen := make(map[string]bool, len(toAddrs)+1)
	for _, a := range toAddrs {
		seen[strings.ToLower(a)] = true
	}
	var ccAddrs []string
	for _, a := range replyAllCandidates(env, meta.To, meta.Cc) {
		key := strings.ToLower(a)
		if seen[key] || h.isOwnAddress(userID, primary, a) {
			continue
		}
		seen[key] = true
		ccAddrs = append(ccAddrs, a)
	}
	return to, strings.Join(ccAddrs, ", ")
}

// isOwnAddress reports whether addr is one of the user's own addresses:
// the session primary, an account address or alias (strict resolver lookup),
// or a verified send-as identity. It deliberately avoids ResolveRecipient,
// which routes unknown addresses on a catch-all domain and postmaster@ to an
// owner. Without a resolver or address store (edge nodes) only the primary
// counts.
func (h *ComposeHandler) isOwnAddress(userID, primary, addr string) bool {
	if strings.EqualFold(addr, primary) {
		return true
	}
	if h.resolver != nil {
		if id, err := h.resolver.ResolveAccount(addr); err == nil && id == userID {
			return true
		}
	}
	if ok, err := store.CanSendAsOwn(h.addresses, userID, primary, addr); err == nil && ok {
		return true
	}
	return false
}

// Forward renders the forward form.
func (h *ComposeHandler) Forward(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, _ := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)

	msg, _ := h.mailboxes.GetMessage(userID, mailbox, uint32(uid))
	if msg == nil {
		http.Redirect(w, r, "/compose", http.StatusSeeOther)
		return
	}

	meta := h.loadMailMeta(userID, msg.MailGuid)
	if meta == nil {
		http.Redirect(w, r, "/compose", http.StatusSeeOther)
		return
	}

	subject := meta.Subject
	if !strings.HasPrefix(strings.ToLower(subject), "fwd:") {
		subject = "Fwd: " + subject
	}

	body := h.signatureBody(userID) + h.loadQuotedBody(userID, meta)

	_, fwdEmail := middleware.UserFromContext(r.Context())
	fromOpts, fromSel := h.buildFromPickerOptions(userID, fwdEmail)

	if r.Header.Get("HX-Request") == "true" {
		templ.Handler(templates.ComposePage("forward", "", "", "", subject, body, mailbox, uint32(uid), fromOpts, fromSel, "", h.selfCardOption(userID, false))).ServeHTTP(w, r)
		return
	}

	mailboxInfos := h.loadMailboxInfos(userID)
	templ.Handler(templates.ComposePageFull("forward", "", "", "", subject, body, mailbox, uint32(uid), mailboxInfos, nil, fwdEmail, fromOpts, fromSel, "", h.selfCardOption(userID, false))).ServeHTTP(w, r)
}

// composeText translates a message ID into the request's locale.
func composeText(r *http.Request, id string) string {
	return i18n.T(middleware.LocaleFromContext(r.Context()), id)
}

// composeError writes a translated plain-text error response.
func composeError(w http.ResponseWriter, r *http.Request, id string, code int) {
	http.Error(w, composeText(r, id), code)
}

// Send processes the compose form and delivers the message.
func (h *ComposeHandler) Send(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())

	r.Body = http.MaxBytesReader(w, r.Body, composeMultipartMaxBytes)
	defer removeUploadTemp(r)
	if err := r.ParseMultipartForm(composeUploadMaxMemory); err != nil { // #nosec G120 -- request body is capped by MaxBytesReader above
		if err2 := r.ParseForm(); err2 != nil {
			composeError(w, r, "compose.errInvalidForm", http.StatusBadRequest)
			return
		}
	}

	// The send ID names this submission so a retry is idempotent. It is
	// required: a form without one comes from a tab rendered before this field
	// existed or from a non-browser client, and generating one here would give
	// that request no idempotency while looking as if it had it. Refused before
	// any write or rate-limit spend.
	sendID := r.FormValue("send_id")
	if !sendIDPattern.MatchString(sendID) {
		composeError(w, r, "compose.errFormOutdated", http.StatusBadRequest)
		return
	}

	to := r.FormValue("to")
	cc := r.FormValue("cc")
	bcc := r.FormValue("bcc")
	subject := r.FormValue("subject")
	body := r.FormValue("body")
	mode := r.FormValue("mode")
	replyMailbox := r.FormValue("reply_mailbox")
	replyUIDStr := r.FormValue("reply_uid")

	if (strings.TrimSpace(to) == "" && strings.TrimSpace(cc) == "" && strings.TrimSpace(bcc) == "") || subject == "" {
		composeError(w, r, "compose.errToSubjectRequired", http.StatusBadRequest)
		return
	}

	// Quota policy: a send is refused, never sent without its Sent copy. The
	// sender's own Sent copy must fit, and so must every local recipient's
	// INBOX copy (SMTP RCPT rejects an over-quota local recipient with a
	// permanent 552; the web form has no per-recipient partial accept, so the
	// whole send is refused and nothing is delivered). Each check weighs the
	// size of the copy that party stores against the domain headroom: the
	// sender's Sent copy (sentSize, below) and the local copy (msgSize, below),
	// which can differ when a disclaimer is added only for external
	// recipients. Both run once the message is built but before any blob, queue or mailbox write and
	// before the rate limiters spend budget. Each local recipient and the sender
	// are checked one at a time, so copies landing in one domain are not added
	// together. The usage figure is recomputed periodically, so this is best
	// effort.

	// Resolve the effective From address.
	//
	// Back-compat gate: if the submitted "from" is empty or equals the session
	// email (case-insensitive), use the session email directly and skip
	// AddressStore enforcement. This preserves behaviour on edge/agent nodes and
	// pre-migration clusters where the primary may not yet be indexed.
	//
	// Enforcement runs ONLY when "from" differs from the session email, which is
	// the tamper/send-as case. This must happen before any blob/Sent/queue writes.
	fromAddr := email
	chosenFrom := strings.ToLower(strings.TrimSpace(r.FormValue("from")))
	if chosenFrom != "" && !strings.EqualFold(chosenFrom, email) {
		if h.addresses == nil {
			composeError(w, r, "compose.errSendAsUnavailable", http.StatusForbidden)
			return
		}
		allowed, err := store.CanSendAs(h.addresses, userID, email, chosenFrom)
		switch {
		case err != nil:
			composeError(w, r, "compose.errAddressLookup", http.StatusInternalServerError)
			return
		case !allowed:
			composeError(w, r, "compose.errAddressForbidden", http.StatusForbidden)
			return
		}
		fromAddr = chosenFrom
	}

	// The shared inbox the From address belongs to, if any: its Sent folder
	// gets a copy too. Best-effort, so a lookup failure only skips the copy.
	sharedID := ""
	if !strings.EqualFold(fromAddr, email) {
		var err error
		if sharedID, err = h.addresses.SharedInboxOf(fromAddr); err != nil {
			h.logger.Warn("web: shared inbox lookup failed; no shared Sent copy", "user", userID, "error", err)
		}
	}

	// Build threading headers for replies.
	var inReplyTo, references string
	if mode == "reply" && replyMailbox != "" && replyUIDStr != "" {
		replyUID, _ := strconv.ParseUint(replyUIDStr, 10, 32)
		if replyUID > 0 {
			if replyMsg, _ := h.mailboxes.GetMessage(userID, replyMailbox, uint32(replyUID)); replyMsg != nil {
				origMeta := h.loadMailMeta(userID, replyMsg.MailGuid)
				if origMeta != nil && origMeta.MessageId != "" {
					inReplyTo = origMeta.MessageId
					if origMeta.References != "" {
						references = origMeta.References + " " + origMeta.MessageId
					} else {
						references = origMeta.MessageId
					}
				}
			}
		}
	}

	// Process file attachments. The payloads are assembled into the RFC 5322
	// message below; they are NOT stored as standalone decoded blobs. When the
	// message is split, the encoded spans become the deduplicated attachment
	// blobs; otherwise the whole raw is stored. attachmentMeta carries display
	// metadata (filename/size/type, no hash) used only in the whole-raw case,
	// where the attachment is served by reconstructing from the raw.
	var attachmentMeta []*bongov1.BlobRef
	var attachmentFiles []attachmentData
	if r.MultipartForm != nil && r.MultipartForm.File["attachments"] != nil {
		for _, fh := range r.MultipartForm.File["attachments"] {
			if fh.Size > 25<<20 {
				composeError(w, r, "compose.errAttachmentTooLarge", http.StatusBadRequest)
				return
			}
			f, err := fh.Open()
			if err != nil {
				continue
			}
			data, err := io.ReadAll(f)
			closeErr := f.Close()
			if err != nil || closeErr != nil {
				continue
			}
			contentType := fh.Header.Get("Content-Type")
			if contentType == "" || contentType == "application/octet-stream" {
				contentType = http.DetectContentType(data)
			}
			attachmentMeta = append(attachmentMeta, &bongov1.BlobRef{
				Size:        fh.Size,
				ContentType: contentType,
				Filename:    fh.Filename,
			})
			attachmentFiles = append(attachmentFiles, attachmentData{
				Filename:    fh.Filename,
				ContentType: contentType,
				Data:        data,
			})
		}
	}

	// "Attach my card": the user's own card, cut down to what they would hand
	// out (contactio.ShareCard), joins the uploads and so the message, the send
	// fingerprint and the Sent copy. Asked for but not resolvable (no card
	// marked, or it went away since the form was drawn) is refused here, before
	// any blob, send log, queue or limiter write: the user ticked the box, so
	// sending without the card would be a silent omission.
	if r.FormValue("attach_self") == "1" {
		att, ref, err := h.selfCardAttachment(userID)
		switch {
		case errors.Is(err, errNoSelfCard):
			composeError(w, r, "compose.errSelfCardMissing", http.StatusBadRequest)
			return
		case errors.Is(err, errSelfCardTooLarge):
			composeError(w, r, "compose.errSelfCardTooLarge", http.StatusBadRequest)
			return
		case err != nil:
			h.logger.Error("web: building own card attachment failed", "user", userID, "error", err)
			composeError(w, r, "compose.errBuildMessage", http.StatusInternalServerError)
			return
		}
		attachmentFiles = append(attachmentFiles, att)
		attachmentMeta = append(attachmentMeta, ref)
	}

	// Generate a single Message-ID scoped to the sender's domain, used both in
	// the outgoing message header and the stored copy's metadata so threading
	// stays consistent. A non-FQDN Message-ID (the old "@bongo") is a negative
	// deliverability signal. The host is derived from fromAddr (the chosen From)
	// so that Message-ID host aligns with the From domain.
	//
	// It is derived from the send ID so every attempt of one send, including a
	// retry after a partial failure, gives all recipients the same Message-ID.
	messageID := fmt.Sprintf("<%s@%s>", strings.ReplaceAll(derivedSendID(userID, sendID, "msgid").String(), "-", ""), senderDomain(fromAddr))

	// Build RFC 5322 message. body_mode='rich' → multipart/alternative with
	// sanitized HTML and derived plain text. Any other value (or absent) falls
	// through to the plain-text path.
	// fromAddr (not email) is used as the From header so DKIM signing via the
	// registry (which keys on the From-header domain) automatically uses the
	// correct d= value without any additional signing code.
	bodyMode := r.FormValue("body_mode")
	var rawMsg []byte
	var searchBody string
	if bodyMode == "rich" {
		var buildErr error
		rawMsg, searchBody, buildErr = h.buildRichMessage(fromAddr, to, cc, subject, body, userID, messageID, inReplyTo, references, attachmentFiles, true)
		if buildErr != nil {
			// Reject before any user-visible writes (blob store, Sent copy, enqueue),
			// mirroring the attachment-size rejection above.
			// Map the lowercase sentinel errors to friendly, capitalized 400 messages.
			id := "compose.errBuildMessage"
			switch {
			case errors.Is(buildErr, errInlineImageTooLarge):
				id = "compose.errInlineTooLarge"
			case errors.Is(buildErr, errTotalInlineTooLarge):
				id = "compose.errTotalInlineTooLarge"
			}
			composeError(w, r, id, http.StatusBadRequest)
			return
		}
	} else {
		rawMsg = buildRFC5322WithAttachments(fromAddr, to, cc, subject, body, messageID, inReplyTo, references, attachmentFiles)
		searchBody = body
	}

	// rawMsg is what every recipient receives and never names Bcc. The sender's
	// Sent copy is the same message with a Bcc header added, so it is a second
	// blob whenever there is a Bcc recipient; otherwise the two are one.
	sentMsg := withBccHeader(rawMsg, bcc)

	// Split recipients into local and external before any user-visible writes
	// so pre-delivery rejection does not leave a partial Sent copy behind.
	allRecipients := append(store.SplitAddressHeader(to), store.SplitAddressHeader(cc)...)
	allRecipients = append(allRecipients, store.SplitAddressHeader(bcc)...)
	localRecipients, externalRecipients, groupRecipients := h.splitRecipients(allRecipients)

	// A group address counts as one recipient here: the cap is on what the user
	// typed, and the fan-out cap below bounds what it expands to.
	limits, lerr := h.limitsFor(userID)
	if lerr != nil {
		h.logger.Error("compose: reading send limits failed, refusing send", "user", userID, "error", lerr)
		composeError(w, r, "compose.errSendState", http.StatusServiceUnavailable)
		return
	}
	if len(localRecipients)+len(externalRecipients)+len(groupRecipients) > limits.maxRecipients {
		composeError(w, r, "compose.errTooManyRecipients", http.StatusBadRequest)
		return
	}

	// Group addresses expand into one local copy per member, delivered through
	// the same spool as a direct local recipient. A group is never handed to
	// the outbound queue.
	expanded, gerr := h.expandGroups(userID, groupRecipients)
	switch {
	case errors.Is(gerr, errGroupsUnavailable):
		h.logger.Error("groups: cannot send to a group: group delivery not configured", "user", userID)
		composeError(w, r, "compose.errLocalUnavailable", http.StatusServiceUnavailable)
		return
	case errors.Is(gerr, errGroupEmpty):
		composeError(w, r, "compose.errGroupEmpty", http.StatusBadRequest)
		return
	case isGroupRestricted(gerr):
		// Refused whole, before any blob, Sent copy, send log or rate-limiter
		// write, like a group that is gone: no other recipient gets the message.
		// That keeps a retry with the same send ID refused too.
		gr, _ := errors.AsType[*groupRestrictedError](gerr)
		h.logger.Warn("groups: compose refused by posting policy", "group", gr.groupID, "user", userID)
		http.Error(w, fmt.Sprintf(i18n.T(middleware.LocaleFromContext(r.Context()), "compose.errGroupRestricted"), gr.addr), http.StatusForbidden)
		return
	case gerr != nil:
		h.logger.Warn("groups: expansion failed", "user", userID, "error", gerr)
		composeError(w, r, "compose.errAddressForbidden", http.StatusForbidden)
		return
	}
	// Every member copy the groups could add, before quota. It names the send
	// log steps to read; the quota pass below narrows it.
	directUsers := h.localUserSet(localRecipients)
	members, _ := pickMembers(expanded, directUsers, nil)
	groupIDs := groupIDsOf(expanded)

	// Serialise submissions of this send ID in this process, then read which
	// steps are already recorded. A record made for different content (the
	// browser restored an old form, the user edited it and sent again) is
	// refused before anything is written: silently replaying the old send
	// would tell the user their edited message went out.
	fp := sendFingerprint([]string{
		fromAddr, to, cc, bcc, subject, body, r.FormValue("body_mode"),
		mode, replyMailbox, replyUIDStr,
	}, attachmentFiles)

	// The fingerprint above covers the form, not the disclaimer, so an admin
	// editing the disclaimer never turns a retry of this send ID into a 409.
	// localMsg goes to local recipients and group members, relayMsg to the
	// outbound queue and sentMsg to the sender's Sent copy.
	localMsg, relayMsg, sentMsg, derr := h.applyDisclaimer(userID, rawMsg, sentMsg, len(externalRecipients) > 0)
	if derr != nil {
		h.logger.Error("disclaimer: reading the domain disclaimer failed, refusing send", "user", userID, "error", derr)
		composeError(w, r, "compose.errDisclaimer", http.StatusInternalServerError)
		return
	}
	// deliveredMsg is the message the queue relays, or the local copy when
	// nothing leaves the server.
	deliveredMsg := localMsg
	if len(externalRecipients) > 0 {
		deliveredMsg = relayMsg
	}
	msgSize := int64(len(localMsg))
	deliveredSize := int64(len(deliveredMsg))
	sentSize := int64(len(sentMsg))

	unlockSend := h.sendLocks.lock(userID + "/" + sendID)
	defer unlockSend()
	lg := &sendLog{h: h, userID: userID, sendID: sendID, fingerprint: fp}
	stepDone := make(map[string]bool)
	steps := []string{"sent"}
	if sharedID != "" {
		steps = append(steps, sendStepSentShared)
	}
	if len(externalRecipients) > 0 {
		steps = append(steps, "external")
	}
	for _, rcpt := range localRecipients {
		steps = append(steps, store.SendLogLocalStep(rcpt))
	}
	for _, m := range members {
		steps = append(steps, store.SendLogLocalStep(m.addr))
	}
	// Any record of this send ID made for different content conflicts, even
	// for a step this submission does not have (all local recipients changed,
	// say), because the derived Message-ID is shared by every step.
	if err := lg.checkAll(); err != nil {
		if errors.Is(err, errSendConflict) {
			composeError(w, r, "compose.errSendConflict", http.StatusConflict)
			return
		}
		h.logger.Warn("web: reading send log failed", "user", userID, "error", err)
		composeError(w, r, "compose.errSendState", http.StatusInternalServerError)
		return
	}
	for _, step := range steps {
		done, err := lg.done(step)
		if err != nil {
			h.logger.Warn("web: reading send log failed", "user", userID, "error", err)
			composeError(w, r, "compose.errSendState", http.StatusInternalServerError)
			return
		}
		stepDone[step] = done
	}
	pendingLocal := false
	for _, rcpt := range localRecipients {
		if !stepDone[store.SendLogLocalStep(rcpt)] {
			pendingLocal = true
		}
	}

	pendingMembers := false
	for _, m := range members {
		if !stepDone[store.SendLogLocalStep(m.addr)] {
			pendingMembers = true
		}
	}

	// The size the usage recompute counts for a stored message
	// (MailMeta.RawMessage.Size), computed once. Every copy of this send, the
	// sender's and each local recipient's, is the same size.
	// Steps already recorded done are not re-checked: their copies now count
	// against quota, so a replay of a delivered send would be refused for a
	// message that went out.
	if !stepDone["sent"] && quotaExceeded(h.quota, h.logger, userID, sentSize) {
		refuseQuota(w, r)
		return
	}
	for _, rcpt := range localRecipients {
		if stepDone[store.SendLogLocalStep(rcpt)] {
			continue
		}
		if rid := h.resolveLocalUser(rcpt); rid != "" && quotaExceeded(h.quota, h.logger, rid, msgSize) {
			refuseQuotaText(w, r, quotaRecipientText(r, rcpt))
			return
		}
	}
	// A member over quota is skipped and logged, not refused: the sender
	// addressed the group, not the member. A group none of whose members can
	// take the message is refused like a direct recipient whose mailbox is
	// full (SMTP answers 552). Members already delivered by an earlier attempt
	// are not re-checked, as for a direct recipient.
	if pendingMembers {
		kept, perr := pickMembers(expanded, directUsers, func(m composeMember) bool {
			if stepDone[store.SendLogLocalStep(m.addr)] || !quotaExceeded(h.quota, h.logger, m.userID, msgSize) {
				return false
			}
			h.logger.Warn("groups: member skipped: over storage quota", "user", m.userID)
			return true
		})
		if gq, ok := errors.AsType[*groupOverQuotaError](perr); ok {
			refuseQuotaText(w, r, groupQuotaText(r, gq.addr))
			return
		}
		members = kept
	}
	// Refuse before anything is stored or the rate limiters spend budget.
	if len(localRecipients)+len(members) > 0 && h.spool == nil {
		h.logger.Error("web: cannot send to local recipients: inbound spool not configured", "user", userID)
		composeError(w, r, "compose.errLocalUnavailable", http.StatusServiceUnavailable)
		return
	}

	// Store the message: a skeleton + deduplicated attachment blobs when it
	// carries a large attachment, else the whole raw. StoreSplit self-checks
	// byte-exact reconstruction; on any split error we fall back to whole-raw so
	// a message is never stored in a form that cannot be reproduced.
	//
	// Blobs are content-addressed and the raw message carries a per-attempt
	// Date, so a retry may store a second blob. The first is reclaimed by the
	// blob GC when nothing references it; compose never deletes blobs.
	//
	// rawHash, metaAttachments and layout describe the delivered message
	// (queue and envelopes); sentHash, sentAttachments and sentLayout the Sent
	// copy. Without a Bcc recipient they are the same.
	rawHash, metaAttachments, layout, err := h.storeSplit(userID, deliveredMsg, attachmentMeta)
	if err != nil {
		composeError(w, r, "compose.errStoreMessage", http.StatusInternalServerError)
		return
	}
	sentHash, sentAttachments, sentLayout := rawHash, metaAttachments, layout
	if !bytes.Equal(sentMsg, deliveredMsg) {
		sentHash, sentAttachments, sentLayout, err = h.storeSplit(userID, sentMsg, attachmentMeta)
		if err != nil {
			composeError(w, r, "compose.errStoreMessage", http.StatusInternalServerError)
			return
		}
	}

	guid := derivedSendID(userID, sendID, "sent").String()

	// Create MailMeta. meta.From is set to fromAddr (the chosen From address)
	// so the stored copy reflects the actual sender identity.
	meta := &bongov1.MailMeta{
		Guid:       guid,
		MessageId:  messageID,
		Subject:    subject,
		From:       fromAddr,
		To:         store.SplitAddressHeader(to),
		Cc:         store.SplitAddressHeader(cc),
		ReceivedAt: time.Now().Unix(),
		RawMessage: &bongov1.BlobRef{
			Hash: sentHash,
			Size: sentSize,
		},
		Attachments: sentAttachments,
		Layout:      sentLayout,
		InReplyTo:   inReplyTo,
		References:  references,
	}
	// The shared inbox's Sent copy is read by every member, so it keeps the
	// delivered message and not the Bcc header; MailMeta carries no Bcc.
	sharedMeta := meta
	if sentHash != rawHash {
		sharedMeta = proto.Clone(meta).(*bongov1.MailMeta)
		sharedMeta.RawMessage = &bongov1.BlobRef{Hash: rawHash, Size: deliveredSize}
		sharedMeta.Attachments = metaAttachments
		sharedMeta.Layout = layout
	}

	// Check rate limits for external recipients before persisting sender-visible
	// state. The recipient budget is checked last so a message refused by the
	// message limiter spends nothing. A message refused by the recipient budget
	// has already used one message-limiter unit; that only makes the limits
	// slightly stricter. A refusal here leaves an unreferenced blob for the GC.
	// A retry whose external step is already recorded spends nothing: that
	// budget was paid by the attempt that did the work.
	if len(externalRecipients) > 0 && !stepDone["external"] {
		if h.rateLimiter != nil && !h.rateLimiter.Allow(email) {
			composeError(w, r, "compose.errRateLimit", http.StatusTooManyRequests)
			return
		}
		if !h.chargeExternal(userID, limits, len(externalRecipients)) {
			composeError(w, r, "compose.errRateLimit", http.StatusTooManyRequests)
			return
		}
	}

	// Charge the group fan-out cap for the member copies still to place, after
	// every other refusal and before anything is spooled, the order SMTP DATA
	// uses, so a send refused above spends no fan-out allowance. A refusal here
	// has already spent the external budget above, which errs on the strict
	// side as SMTP does. A retry whose members are all recorded done spends
	// nothing.
	if h.groupFanout != nil {
		fresh := 0
		for _, m := range members {
			if !stepDone[store.SendLogLocalStep(m.addr)] {
				fresh++
			}
		}
		if !h.groupFanout.AllowN(groupFanoutKey(userID), fresh) {
			h.logger.Warn("groups: fan-out limit reached", "user", userID, "members", fresh)
			composeError(w, r, "compose.errGroupFanout", http.StatusTooManyRequests)
			return
		}
	}

	// Journal copy, before any recipient copy is enqueued: a copy that cannot
	// be written refuses the whole send with a generic temporary error that
	// does not name journaling. The budgets above are already spent, which errs
	// on the strict side as for the other late refusals.
	if err := h.journalMessage(r.Context(), journalSend{
		userID: userID, sendID: sendID, from: fromAddr, raw: deliveredMsg, rawHash: rawHash, split: len(layout) > 0,
		local: append(slices.Clone(localRecipients), memberAddrs(members)...), external: externalRecipients,
		groups: groupAddrs(groupRecipients), log: lg,
	}); err != nil {
		h.logger.Error("web: journaling failed, send refused", "user", userID, "error", err)
		composeError(w, r, "compose.errTryLater", http.StatusServiceUnavailable)
		return
	}

	// Hand local recipients to the inbound pipeline, the same path SMTP
	// submission uses, so each recipient's rules and forwarding run. The
	// envelope is Trusted with AuthUserId set to the author: compose is the
	// second source of Trusted besides smtp.Session.inboundMeta, and AuthUserId
	// comes only from the authenticated session, never from form input.
	//
	// Delivery is asynchronous: "sent" means accepted. Quota was checked above
	// with the size the recompute counts for each copy (sentSize for the
	// sender's Sent copy, msgSize for each local recipient; they differ when a
	// disclaimer goes only on the external copies), and the pipeline does not
	// check it again, so it is checked exactly once. The pipeline stores its
	// stamped copy (msgSize plus trace headers), the same small gap SMTP has
	// with its declared SIZE.
	//
	// One envelope per recipient: the rules stage takes one TargetMailbox and
	// one delete verdict for a whole envelope, so a shared envelope would apply
	// one recipient's filing or delete rule to every other recipient.
	//
	// Partial failure. The spool writes, the external enqueue and the Sent copy
	// are separate writes and not atomic. Each is followed by a send log marker
	// (store.SendLogKey) and skipped on a retry of the same send ID, and every
	// object ID is derived from the send ID, so a retry after a 500 completes
	// the missing parts instead of repeating the finished ones. The guarantee
	// is at-least-once, not exactly-once: a crash between an object write and
	// its marker repeats that one write. The Sent copy and the external queue
	// entry close that gap by also checking for the object itself; a local
	// envelope cannot, because the spool is node-local and the envelope is
	// consumed within moments. The per-send lock above covers concurrent
	// submits on this node only; two nodes handling the same send ID at once
	// can both pass the checks.
	if pendingLocal {
		// The envelope must name the whole RFC 5322 message: the pipeline
		// reads BlobHash as the full message, but rawHash is a skeleton when
		// the Sent copy was split.
		envHash := rawHash
		if len(layout) > 0 || !bytes.Equal(localMsg, deliveredMsg) {
			wh, err := h.blobs.Put(localMsg)
			if err != nil {
				composeError(w, r, "compose.errStoreMessage", http.StatusInternalServerError)
				return
			}
			envHash = wh
		}
		for _, rcpt := range localRecipients {
			step := store.SendLogLocalStep(rcpt)
			if stepDone[step] {
				continue
			}
			// fromAddr was already checked against send-as.
			env := localEnvelope(derivedSendID(userID, sendID, "local:"+strings.ToLower(rcpt)).String(), userID, fromAddr, rcpt, envHash)
			if err := h.spool.Enqueue(env); err != nil {
				h.logger.Warn("web: failed to spool local recipient copy", "recipient", rcpt, "guid", guid, "error", err)
				composeError(w, r, "compose.errLocalCopy", http.StatusInternalServerError)
				return
			}
			if err := lg.mark(step); err != nil {
				h.logger.Warn("web: failed to record local delivery", "recipient", rcpt, "guid", guid, "error", err)
				composeError(w, r, "compose.errLocalCopy", http.StatusInternalServerError)
				return
			}
			stepDone[step] = true
		}
	}

	// Member copies of a group. They name a second blob, the message with the
	// loop header in front, shared by every member; the Sent copy and the
	// external relay keep the original. Spool writes and markers are as for a
	// direct recipient: at-least-once, not atomic, up to the group size.
	if pendingMembers && len(members) > 0 {
		memberHash, err := h.putStamped(localMsg, groupIDs)
		if err != nil {
			composeError(w, r, "compose.errStoreMessage", http.StatusInternalServerError)
			return
		}
		for _, m := range members {
			step := store.SendLogLocalStep(m.addr)
			if stepDone[step] {
				continue
			}
			env := localEnvelope(memberEnvID(userID, sendID, m.addr), userID, fromAddr, m.addr, memberHash)
			if err := h.spool.Enqueue(env); err != nil {
				h.logger.Warn("groups: failed to spool member copy", "user", m.userID, "guid", guid, "error", err)
				composeError(w, r, "compose.errLocalCopy", http.StatusInternalServerError)
				return
			}
			if err := lg.mark(step); err != nil {
				h.logger.Warn("groups: failed to record member delivery", "user", m.userID, "guid", guid, "error", err)
				composeError(w, r, "compose.errLocalCopy", http.StatusInternalServerError)
				return
			}
			stepDone[step] = true
		}
	}

	// Enqueue external recipients for outbound delivery. A missing queue store
	// on a node that accepted external recipients means outbound mail would be
	// silently dropped while the user is told it was sent — fail loudly instead.
	if len(externalRecipients) > 0 && h.queueStore == nil {
		h.logger.Error("web: cannot send to external recipients: outbound queue not configured", "user", userID, "guid", guid, "recipients", externalRecipients)
		composeError(w, r, "compose.errOutboundUnavailable", http.StatusServiceUnavailable)
		return
	}
	if len(externalRecipients) > 0 && !stepDone["external"] {
		outID := derivedSendID(userID, sendID, "external").String()
		// The entry may already be queued by an attempt that died before
		// recording the step.
		if _, err := h.queueStore.Get(outID); err != nil {
			// rawHash is the skeleton hash when split; the queue reconstructs
			// before relaying.
			outMsg := outboundMessage(outID, userID, fromAddr, externalRecipients, rawHash, meta.MessageId)
			outMsg.Layout = layout
			outMsg.Attachments = metaAttachments
			if err := h.queueStore.Enqueue(outMsg); err != nil {
				h.logger.Warn("web: failed to enqueue outbound delivery", "user", userID, "guid", guid, "error", err)
				composeError(w, r, "compose.errEnqueue", http.StatusInternalServerError)
				return
			}
		}
		if err := lg.mark("external"); err != nil {
			h.logger.Warn("web: failed to record outbound enqueue", "user", userID, "guid", guid, "error", err)
			composeError(w, r, "compose.errEnqueue", http.StatusInternalServerError)
			return
		}
	}

	// Store sender copy only after recipient delivery work has succeeded.
	// Mark it Seen: a message you sent is not "unread" and must not inflate
	// unread counts. A retry skips it when the step is recorded or the message
	// already exists under its derived GUID, and then also skips the search
	// indexing and Answered flag below, which the finished attempt did.
	sentSkipped := stepDone["sent"]
	if !sentSkipped {
		if _, err := h.pebble.Get([]byte("/user/" + userID + "/mail/" + guid)); err == nil {
			sentSkipped = true
		}
	}
	if !sentSkipped {
		if _, err := h.mailboxes.DeliverMessage(userID, "Sent", meta, store.FlagSeen); err != nil {
			composeError(w, r, "compose.errStoreSent", http.StatusInternalServerError)
			return
		}
	}
	if !stepDone["sent"] {
		if err := lg.mark("sent"); err != nil {
			h.logger.Warn("web: failed to record Sent copy", "user", userID, "guid", guid, "error", err)
			composeError(w, r, "compose.errStoreSent", http.StatusInternalServerError)
			return
		}
	}

	if sharedID != "" && !stepDone[sendStepSentShared] {
		h.fileSharedSentCopy(lg, sharedID, userID, sendID, sharedMeta, subject, searchBody)
	}

	if !sentSkipped {
		// If reply, set Answered flag on original.
		if mode == "reply" && replyMailbox != "" && replyUIDStr != "" {
			replyUID, _ := strconv.ParseUint(replyUIDStr, 10, 32)
			if replyUID > 0 {
				if err := h.mailboxes.AddFlags(userID, replyMailbox, uint32(replyUID), store.FlagAnswered); err != nil {
					h.logger.Warn("web: failed to set answered flag", "mailbox", replyMailbox, "uid", replyUID, "user", userID, "error", err)
				}
			}
		}

		// Index sender's copy. Use searchBody (derived plain text in rich mode).
		if h.search != nil {
			if err := h.search.IndexMail(userID, guid, subject, fromAddr, store.SplitAddressHeader(to), searchBody, time.Now().Unix(), false, nil); err != nil {
				h.logger.Warn("web: failed to index sender copy", "guid", guid, "error", err)
			}
		}
	}

	h.logger.Info("web: message sent", "from", fromAddr, "to_count", len(allRecipients), "local", len(localRecipients), "group_members", len(members), "external", len(externalRecipients), "user", userID)

	// Build flash message based on delivery type.
	flash := flashSent
	if len(localRecipients)+len(members) > 0 && len(externalRecipients) > 0 {
		flash = flashSentLocalQueued
	} else if len(externalRecipients) > 0 {
		flash = flashQueued
	}

	http.Redirect(w, r, withFlash("/mail/Sent", flash), http.StatusSeeOther)
}

// storeSplit stores raw as a skeleton plus deduplicated attachment blobs when
// it carries a large attachment, else whole. StoreSplit self-checks byte-exact
// reconstruction; on any split error it falls back to the whole raw so a
// message is never stored in a form that cannot be reproduced.
func (h *ComposeHandler) storeSplit(userID string, raw []byte, attachmentMeta []*bongov1.BlobRef) (hash string, attachments []*bongov1.BlobRef, layout []*bongov1.MessageSegment, err error) {
	split, serr := store.StoreSplit(h.blobs, raw, h.dedupMinSize)
	if split != nil {
		h.logger.Info("compose: attachment dedup",
			"user", userID,
			"attachments", len(split.Attachments),
			"blobs_written", split.BlobsWritten,
			"blobs_deduped", split.BlobsDeduped,
			"bytes_saved", split.BytesSaved)
		return split.SkeletonHash, split.Attachments, split.Layout, nil
	}
	if serr != nil {
		h.logger.Warn("compose: attachment split failed, storing whole raw", "user", userID, "error", serr)
	}
	hash, err = h.blobs.Put(raw)
	if err != nil {
		return "", nil, nil, err
	}
	return hash, attachmentMeta, nil, nil
}

// SaveDraft saves a message as a draft.
func (h *ComposeHandler) SaveDraft(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())

	r.Body = http.MaxBytesReader(w, r.Body, composeMultipartMaxBytes)
	defer removeUploadTemp(r)
	if err := r.ParseMultipartForm(composeUploadMaxMemory); err != nil { // #nosec G120 -- request body is capped by MaxBytesReader above
		_ = r.ParseForm()
	}

	to := r.FormValue("to")
	cc := r.FormValue("cc")
	bcc := r.FormValue("bcc")
	subject := r.FormValue("subject")
	body := r.FormValue("body")
	bodyMode := r.FormValue("body_mode")

	// Process file attachments for draft. As with Send, payloads are assembled
	// into the message rather than stored as standalone decoded blobs; the split
	// (or whole-raw) store below handles persistence.
	var attachmentMeta []*bongov1.BlobRef
	var attachmentFiles []attachmentData
	if r.MultipartForm != nil && r.MultipartForm.File["attachments"] != nil {
		for _, fh := range r.MultipartForm.File["attachments"] {
			f, err := fh.Open()
			if err != nil {
				continue
			}
			data, err := io.ReadAll(f)
			closeErr := f.Close()
			if err != nil || closeErr != nil {
				continue
			}
			contentType := fh.Header.Get("Content-Type")
			if contentType == "" || contentType == "application/octet-stream" {
				contentType = http.DetectContentType(data)
			}
			attachmentMeta = append(attachmentMeta, &bongov1.BlobRef{
				Size:        fh.Size,
				ContentType: contentType,
				Filename:    fh.Filename,
			})
			attachmentFiles = append(attachmentFiles, attachmentData{
				Filename:    fh.Filename,
				ContentType: contentType,
				Data:        data,
			})
		}
	}

	// "Attach my card": a draft that cannot resolve the card is saved without it
	// rather than losing the draft. The marker header lets EditDraft tick the
	// box again; it exists only on the stored draft.
	attachedSelf := false
	if r.FormValue("attach_self") == "1" {
		if att, ref, err := h.selfCardAttachment(userID); err == nil {
			attachmentFiles = append(attachmentFiles, att)
			attachmentMeta = append(attachmentMeta, ref)
			attachedSelf = true
		} else if !errors.Is(err, errNoSelfCard) {
			h.logger.Warn("web: own card not attached to draft", "user", userID, "error", err)
		}
	}

	draftMessageID := fmt.Sprintf("<%d.%s@%s>", time.Now().UnixNano(), randomToken(), senderDomain(email))

	// body_mode='rich' stores the draft as multipart/alternative with the
	// sanitized HTML (no signature — that is appended only on send), so the
	// draft reopens in the rich editor rather than showing raw tags. Any other
	// value stores plain text.
	var rawMsg []byte
	if bodyMode == "rich" {
		built, _, buildErr := h.buildRichMessage(email, to, cc, subject, body, userID, draftMessageID, "", "", attachmentFiles, false)
		if buildErr != nil {
			id := "compose.errBuildDraft"
			switch {
			case errors.Is(buildErr, errInlineImageTooLarge):
				id = "compose.errInlineTooLarge"
			case errors.Is(buildErr, errTotalInlineTooLarge):
				id = "compose.errTotalInlineTooLarge"
			}
			composeError(w, r, id, http.StatusBadRequest)
			return
		}
		rawMsg = built
	} else {
		rawMsg = buildRFC5322WithAttachments(email, to, cc, subject, body, draftMessageID, "", "", attachmentFiles)
	}
	// A draft is never delivered, so it keeps its Bcc recipients as a header
	// to fill the field again when it is reopened.
	rawMsg = withBccHeader(rawMsg, bcc)
	if attachedSelf {
		rawMsg = withAttachSelfHeader(rawMsg)
	}

	// A draft is always a new message, so it is a create: refuse it if it does
	// not fit, before any blob is written. The size is what the usage recompute
	// counts (MailMeta.RawMessage.Size); best effort, see Send.
	msgSize := int64(len(rawMsg))
	if quotaExceeded(h.quota, h.logger, userID, msgSize) {
		refuseQuota(w, r)
		return
	}

	rawHash := ""
	metaAttachments := attachmentMeta
	var layout []*bongov1.MessageSegment
	if split, serr := store.StoreSplit(h.blobs, rawMsg, h.dedupMinSize); split != nil {
		rawHash = split.SkeletonHash
		metaAttachments = split.Attachments
		layout = split.Layout
		h.logger.Info("compose: attachment dedup",
			"user", userID,
			"attachments", len(split.Attachments),
			"blobs_written", split.BlobsWritten,
			"blobs_deduped", split.BlobsDeduped,
			"bytes_saved", split.BytesSaved)
	} else {
		if serr != nil {
			h.logger.Warn("compose: draft split failed, storing whole raw", "user", userID, "error", serr)
		}
		wh, err := h.blobs.Put(rawMsg)
		if err != nil {
			composeError(w, r, "compose.errStoreDraft", http.StatusInternalServerError)
			return
		}
		rawHash = wh
	}

	guid := fmt.Sprintf("draft-%d-%s", time.Now().UnixNano(), rawHash[:8])

	meta := &bongov1.MailMeta{
		Guid:       guid,
		Subject:    subject,
		From:       email,
		To:         store.SplitAddressHeader(to),
		Cc:         store.SplitAddressHeader(cc),
		ReceivedAt: time.Now().Unix(),
		RawMessage: &bongov1.BlobRef{
			Hash: rawHash,
			Size: msgSize,
		},
		Attachments: metaAttachments,
		Layout:      layout,
	}
	// A draft is authored by the user, not received mail: mark it Seen so it
	// does not count as unread.
	if _, err := h.mailboxes.DeliverMessage(userID, "Drafts", meta, store.FlagSeen); err != nil {
		composeError(w, r, "compose.errStoreDraft", http.StatusInternalServerError)
		return
	}

	h.logger.Info("web: draft saved", "user", userID)

	http.Redirect(w, r, withFlash("/mail/Drafts", flashDraftSaved), http.StatusSeeOther)
}

// EditDraft reopens a saved draft in the compose form. A rich draft
// (multipart/alternative with an HTML part) reopens in the rich editor seeded
// with its sanitized HTML; a plain draft reopens in the plain textarea.
// GET /compose/draft/{mailbox}/{uid}.
func (h *ComposeHandler) EditDraft(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, _ := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)

	msg, _ := h.mailboxes.GetMessage(userID, mailbox, uint32(uid))
	if msg == nil {
		http.Redirect(w, r, "/compose", http.StatusSeeOther)
		return
	}
	meta := h.loadMailMeta(userID, msg.MailGuid)
	if meta == nil {
		http.Redirect(w, r, "/compose", http.StatusSeeOther)
		return
	}

	to := strings.Join(meta.To, ", ")
	cc := strings.Join(meta.Cc, ", ")
	subject := meta.Subject
	var bcc string

	// Extract the body: prefer the HTML part (rich draft), else plain text.
	// htmlBody drives the rich editor; plainBody seeds the plain textarea.
	var htmlBody, plainBody string
	var attachSelf bool
	if meta.RawMessage != nil && h.blobs != nil {
		if raw, err := store.RawMessageBytes(h.blobs, meta); err == nil {
			bcc = bccHeaderOf(raw)
			attachSelf = attachSelfHeaderOf(raw)
			if env, _, err := mimesafe.ReadEnvelope(raw); err == nil {
				if env.HTML != "" {
					htmlBody = sanitize.Compose(env.HTML)
				}
				plainBody = env.Text
			}
		}
	}

	fromOpts, fromSel := h.buildFromPickerOptions(userID, email)

	if r.Header.Get("HX-Request") == "true" {
		templ.Handler(templates.ComposePage("draft", to, cc, bcc, subject, plainBody, mailbox, uint32(uid), fromOpts, fromSel, htmlBody, h.selfCardOption(userID, attachSelf))).ServeHTTP(w, r)
		return
	}

	mailboxInfos := h.loadMailboxInfos(userID)
	templ.Handler(templates.ComposePageFull("draft", to, cc, bcc, subject, plainBody, mailbox, uint32(uid), mailboxInfos, nil, email, fromOpts, fromSel, htmlBody, h.selfCardOption(userID, attachSelf))).ServeHTTP(w, r)
}

// The most address books and hits autocomplete takes from books shared with the
// caller. Each book costs a scan of its owner's contacts on every request, so
// the cap keeps that bounded.
const (
	maxSharedGALBooks = 20
	maxSharedGALHits  = 10
)

// eachSharedBookContact calls accept with each contact that matches q in an
// address book another user shared with userID; accept reports whether it took
// the contact, and the scan ends after maxSharedGALHits taken. The grants are re-read on every call, so a revoke or
// a pending invitation changes the answer at once; at most maxSharedGALBooks
// books are scanned, in owner then id order. A contact group and a card with no
// address are skipped, and q is matched as a case-insensitive substring of the
// name and the address.
//
// It deliberately does not use SearchContacts: that runs a free-form query
// against the owner's search index, which also holds the owner's mail, so a
// crafted query would be an oracle on mail and the index knows nothing of books.
func (h *ComposeHandler) eachSharedBookContact(userID, q string, accept func(*bongov1.Contact) bool) {
	if h.acl == nil || h.contacts == nil || userID == "" || q == "" {
		return
	}
	held, err := h.acl.AddressBooksSharedWith(userID, time.Now())
	if err != nil {
		slog.Warn("web: autocomplete: listing shared books failed", "user", userID, "error", err)
		return
	}
	if len(held) > maxSharedGALBooks {
		held = held[:maxSharedGALBooks]
	}
	needle := strings.ToLower(q)
	hits := 0
	for _, b := range held {
		contacts, _, err := h.contacts.ListByBook(b.Owner, b.Resource, 0, 0)
		if err != nil {
			slog.Warn("web: autocomplete: reading shared book failed", "owner", b.Owner, "error", err)
			continue
		}
		for _, c := range contacts {
			if c.Email == "" || store.IsContactGroup(c) {
				continue
			}
			if !strings.Contains(strings.ToLower(c.DisplayName), needle) && !strings.Contains(strings.ToLower(c.Email), needle) {
				continue
			}
			if accept(c) {
				if hits++; hits >= maxSharedGALHits {
					return
				}
			}
		}
	}
}

// GALSearch returns GAL autocomplete results as JSON.
func (h *ComposeHandler) GALSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	// The GAL is a server-wide index. Scoping it to the caller's own address
	// domain is what stops one tenant enumerating another's users through
	// compose autocomplete.
	_, callerEmail := middleware.UserFromContext(r.Context())
	if q == "" || h.search == nil {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte("[]")); err != nil {
			return
		}
		return
	}

	// Every search below costs index reads, and the directory part may cost a
	// network round trip, so the budget is charged before either.
	userID, _ := middleware.UserFromContext(r.Context())
	if !h.galAllowed(w, userID) {
		return
	}

	if r.URL.Query().Get("share") == "1" {
		h.galShareResults(w, r, userID, callerEmail, q)
		return
	}

	entries, err := h.search.SearchGAL(q, 10, callerEmail)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte("[]")); err != nil {
			return
		}
		return
	}

	type galJSON struct {
		// Key is unique within one answer: the lower-case address, or
		// "contact-group:" and the group's guid.
		Key         string `json:"key"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Source      string `json:"source"`
		// Kind is "resource" for a room or equipment account, "group" for a
		// distribution group and "contact-group" for one of the caller's contact
		// groups; ResourceType is "room" or "equipment"; Label is the translated
		// word for it. All are empty for a person.
		Kind         string `json:"kind,omitempty"`
		ResourceType string `json:"resource_type,omitempty"`
		Label        string `json:"label,omitempty"`
		// GUID and MemberCount are set for a contact group, which has no email.
		GUID        string `json:"guid,omitempty"`
		MemberCount int    `json:"member_count,omitempty"`
	}
	locale := middleware.LocaleFromContext(r.Context())
	wantContactGroups := r.URL.Query().Get("contact_groups") == "1"

	// Merge personal contacts (first) with GAL entries.
	seen := make(map[string]bool)
	var result []galJSON
	var contactGroups []galJSON

	if userID != "" && h.search != nil {
		contactResults, _ := h.search.SearchContacts(userID, q, 10)
		for _, c := range contactResults {
			// A contact group has no address of its own. Only a caller that can
			// expand one is offered it (the stored record is the authority: at
			// most 10 reads); every other caller never sees it.
			if h.contacts != nil {
				if rec, err := h.contacts.Get(userID, c.GUID); err == nil && store.IsContactGroup(rec) {
					if wantContactGroups && !seen["contact-group:"+rec.Guid] {
						seen["contact-group:"+rec.Guid] = true
						n := contactGroupMemberTotal(rec)
						contactGroups = append(contactGroups, galJSON{
							Key: "contact-group:" + rec.Guid, DisplayName: rec.DisplayName, Source: "contacts",
							Kind: "contact-group", GUID: rec.Guid, MemberCount: n,
							Label: i18n.T(locale, "compose.contactGroupLabel") + " \u00b7 " + fmt.Sprintf(i18n.T(locale, "contacts.groupMembers"), n),
						})
					}
					continue
				}
			}
			// A contact with no address cannot be a recipient.
			lower := strings.ToLower(c.Email)
			if lower == "" || seen[lower] {
				continue
			}
			seen[lower] = true
			result = append(result, galJSON{Key: lower, Email: c.Email, DisplayName: c.DisplayName, Source: "contacts"})
		}
	}
	// Contacts of address books other users shared with the caller. A shared
	// contact group is not offered: expansion is owner-scoped.
	h.eachSharedBookContact(userID, q, func(c *bongov1.Contact) bool {
		lower := strings.ToLower(c.Email)
		if seen[lower] {
			return false
		}
		seen[lower] = true
		result = append(result, galJSON{Key: lower, Email: c.Email, DisplayName: c.DisplayName, Source: "contacts"})
		return true
	})
	result = append(result, contactGroups...)

	// A disabled domain has no GAL: neither its local accounts nor directory
	// entries are offered, the rule the CardDAV Directory book applies too.
	if h.pebble != nil {
		if at := strings.LastIndex(callerEmail, "@"); at >= 0 && store.DirectoryDomainHidden(h.pebble, strings.ToLower(callerEmail[at+1:])) {
			entries = nil
		}
	}
	galCount := 0
	for _, e := range entries {
		lower := strings.ToLower(e.Email)
		if seen[lower] {
			continue
		}
		// The stored profile is the authority on the account kind and on
		// whether it is disabled: at most 10 reads, and no change to the
		// index. A disabled account is skipped before it takes a slot or
		// marks its address as seen. An unreadable profile (nil) is still
		// offered, as before.
		p := h.galProfile(e)
		if p != nil && p.Disabled {
			continue
		}
		seen[lower] = true
		galCount++
		item := galJSON{Key: lower, Email: e.Email, DisplayName: e.DisplayName, Source: "gal"}
		if p != nil && p.Kind == "resource" {
			item.Kind, item.ResourceType = p.Kind, p.ResourceType
			item.Label = i18n.T(locale, "calendar.resourceRoom")
			if p.ResourceType == "equipment" {
				item.Label = i18n.T(locale, "calendar.resourceEquipment")
			}
		}
		result = append(result, item)
	}

	// Directory entries fill what is left of the GAL section. Local accounts
	// came first and are never displaced.
	for _, d := range h.directoryGALHits(userID, q, maxGALSection-galCount, seen) {
		result = append(result, galJSON{Key: strings.ToLower(d.Email), Email: d.Email, DisplayName: d.DisplayName, Source: "gal"})
	}

	// Groups are not in the GAL index, which is keyed by user id and rebuilt
	// from profiles. They are matched here, on the caller's own domain only.
	for _, g := range h.matchGroups(q, callerEmail, 10) {
		lower := strings.ToLower(g.Address)
		if seen[lower] {
			continue
		}
		seen[lower] = true
		result = append(result, galJSON{
			Key: lower, Email: g.Address, DisplayName: g.DisplayName, Source: "gal",
			Kind: "group", Label: i18n.T(locale, "compose.groupLabel"),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		return
	}
}

// galProfile returns the stored profile of a GAL hit, or nil.
func (h *ComposeHandler) galProfile(e store.GALEntry) *bongov1.UserProfile {
	if h.pebble == nil || !store.IsValidUserID(e.UserID) {
		return nil
	}
	data, err := h.pebble.Get([]byte("/user/" + e.UserID + "/profile"))
	if err != nil {
		return nil
	}
	var p bongov1.UserProfile
	if err := proto.Unmarshal(data, &p); err != nil {
		return nil
	}
	return &p
}

// resolveLocalUser maps a bare email address to a local user ID using the shared
// recipient resolver, which checks the AddressStore Pebble key (source of truth,
// covering migrated primaries and aliases) then the legacy /system/alias key plus
// the users table (post-boot accounts/aliases). Returns "" when the address is
// not local.
//
// Compose and inbound delivery must share this resolver: they previously
// disagreed, with compose alias-aware but returning a username rather than a
// userID from its alias branch, and delivery.go users-table only and alias-blind.
func (h *ComposeHandler) resolveLocalUser(email string) string {
	if h.resolver == nil {
		return ""
	}
	userID, err := h.resolver.ResolveRecipient(email)
	if err != nil {
		return ""
	}
	return userID
}

func (h *ComposeHandler) loadMailboxInfos(userID string) []templates.MailboxInfo {
	return LoadMailboxInfos(h.mailboxes, userID, "")
}

func (h *ComposeHandler) loadMailMeta(userID, guid string) *bongov1.MailMeta {
	key := fmt.Sprintf("/user/%s/mail/%s", userID, guid)
	data, err := h.pebble.Get([]byte(key))
	if err != nil {
		return nil
	}
	var meta bongov1.MailMeta
	if err := proto.Unmarshal(data, &meta); err != nil {
		return nil
	}
	return &meta
}

// loadEnvelope reads and parses the message's raw blob, or returns nil when
// it has none or it cannot be read or parsed.
func (h *ComposeHandler) loadEnvelope(meta *bongov1.MailMeta) *enmime.Envelope {
	if meta.RawMessage == nil || meta.RawMessage.Hash == "" {
		return nil
	}
	rawMsg, err := store.RawMessageBytes(h.blobs, meta)
	if err != nil {
		return nil
	}
	env, _, err := mimesafe.ReadEnvelope(rawMsg)
	if err != nil {
		return nil
	}
	return env
}

func (h *ComposeHandler) loadQuotedBody(userID string, meta *bongov1.MailMeta) string {
	return quotedBody(meta, h.loadEnvelope(meta))
}

// quotedBody renders env's text as a quoted reply block ("" when env is nil).
func quotedBody(meta *bongov1.MailMeta, env *enmime.Envelope) string {
	if env == nil {
		return ""
	}

	body := env.Text
	if body == "" {
		body = env.HTML
	}

	// Add quote prefix.
	lines := strings.Split(body, "\n")
	var quoted strings.Builder
	fmt.Fprintf(&quoted, "\n\nOn %s, %s wrote:\n", time.Unix(meta.ReceivedAt, 0).Format("Jan 2, 2006"), meta.From)
	for _, line := range lines {
		quoted.WriteString("> " + line + "\n")
	}
	return quoted.String()
}

func (h *ComposeHandler) signatureBody(userID string) string {
	if h.prefs == nil {
		return ""
	}
	up := h.prefs.Get(userID)
	if up.Signature == "" {
		return ""
	}
	return "\n\n-- \n" + up.Signature
}

// signatureHTML returns the user's HTML signature wrapped in a <div>, or empty
// string when the user has no HTML signature. It is appended to the HTML part
// in rich-mode composition so that the signature appears exactly once — the
// composer does not pre-fill the editor with the signature in rich mode.
func (h *ComposeHandler) signatureHTML(userID string) string {
	if h.prefs == nil {
		return ""
	}
	up := h.prefs.Get(userID)
	if up.SignatureHtml == "" {
		return ""
	}
	return "<div>" + up.SignatureHtml + "</div>"
}

// buildRichMessage constructs a multipart/alternative (or multipart/related /
// multipart/mixed) RFC 5322 message from an HTML body submitted in rich mode.
// It returns the raw message bytes and the derived plain-text string (used for
// FTS indexing so the search index never stores raw HTML). The numbered steps in
// the body are order-sensitive; see the comment on each.
//
// includeSignature controls whether the user's HTML+plain signature is appended.
// Sends append it (so it appears once in outgoing mail); drafts do NOT, so a
// draft round-trips verbatim and re-saving never duplicates the signature.
func (h *ComposeHandler) buildRichMessage(
	from, to, cc, subject, rawHTML, userID, messageID, inReplyTo, references string,
	attachments []attachmentData, includeSignature bool,
) (rawMsg []byte, plainText string, err error) {
	// 1a. Fast pre-check: estimate inline-image sizes from base64 string lengths
	//     before running the expensive HTML sanitiser. This makes the rejection
	//     path DoS-safe — we avoid running bluemonday on clearly oversized input.
	//     The definitive check (step 4) still runs after extractDataURIImages
	//     to cover the appended signature HTML as well.
	if err := preCheckInlineImageSizes(rawHTML); err != nil {
		return nil, "", err
	}

	// 1b. Sanitize submitted HTML.
	sanitizedBody := sanitize.Compose(rawHTML)

	// 2. Append HTML signature before extracting inline images so that data:
	//    images embedded in the signature are also converted to cid: parts.
	//    Drafts skip this (includeSignature=false) so re-saving never duplicates it.
	combined := sanitizedBody
	if includeSignature {
		combined += h.signatureHTML(userID)
	}

	// 3. Extract inline images (data: → cid:).
	rewrittenHTML, inlineImgs := extractDataURIImages(combined)

	// 4. Definitive inline-image size check on decoded bytes. This is the actual
	//    DoS control — the client-side cap in richeditor.js is bypassable.
	//    Catches any images that arrived via the signature (not covered by step 1a).
	if err := checkInlineImageCaps(inlineImgs); err != nil {
		return nil, "", err
	}

	// 5. Derive plain text from the sanitized body (not the combined HTML — the
	//    signature HTML is handled separately as plain text below).
	plainText = plainTextFromHTML(sanitizedBody)
	if includeSignature && h.prefs != nil {
		up := h.prefs.Get(userID)
		if up.Signature != "" {
			plainText += "\n\n-- \n" + up.Signature
		}
	}

	// 6. Build the MIME message.
	rawMsg = buildMIME(mimeParts{
		from:        from,
		to:          to,
		cc:          cc,
		subject:     subject,
		plain:       plainText,
		html:        rewrittenHTML,
		messageID:   messageID,
		inReplyTo:   inReplyTo,
		references:  references,
		inline:      inlineImgs,
		attachments: attachments,
	})
	return rawMsg, plainText, nil
}

// attachmentData holds file data for building MIME messages.
type attachmentData struct {
	Filename    string
	ContentType string
	Data        []byte
}

// buildRFC5322WithAttachments is a thin wrapper around buildMIME that constructs
// a plain-text message, optionally with file attachments (no HTML, no inline
// images).
func buildRFC5322WithAttachments(from, to, cc, subject, body, messageID, inReplyTo, references string, attachments []attachmentData) []byte {
	return buildMIME(mimeParts{
		from:        from,
		to:          to,
		cc:          cc,
		subject:     subject,
		plain:       body,
		messageID:   messageID,
		inReplyTo:   inReplyTo,
		references:  references,
		attachments: attachments,
	})
}

// senderDomain returns the domain part of an email address, falling back to
// "localhost" when the address has no parseable domain.
func senderDomain(email string) string {
	if i := strings.LastIndex(email, "@"); i >= 0 && i < len(email)-1 {
		return email[i+1:]
	}
	return "localhost"
}

// randomToken returns a short random hex string for Message-ID uniqueness.
func randomToken() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "0"
	}
	return hex.EncodeToString(b[:])
}

// normalizeRecipient extracts the bare local@domain address from a recipient
// field that may include a display name or angle brackets (e.g.
// "Alice <a@b.com>" or "<a@b.com>"). It falls back to the trimmed input when
// the value cannot be parsed as an address.
func normalizeRecipient(rcpt string) string {
	rcpt = strings.TrimSpace(rcpt)
	if rcpt == "" {
		return ""
	}
	if addr, err := netmail.ParseAddress(rcpt); err == nil {
		return addr.Address
	}
	return rcpt
}
