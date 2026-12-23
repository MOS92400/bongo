package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"

	"github.com/a-h/templ"
	"github.com/go-chi/chi/v5"
	"github.com/jhillyerd/enmime/v2"
	"github.com/microcosm-cc/bluemonday"
	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/antispam"
	"github.com/bongo-project/bongo/internal/i18n"
	"github.com/bongo-project/bongo/internal/imip"
	"github.com/bongo-project/bongo/internal/mimesafe"
	"github.com/bongo-project/bongo/internal/smime"
	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/web/middleware"
	"github.com/bongo-project/bongo/internal/web/templates"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

const defaultMessagesPerPage = 25
const maxMessagePageLimit = int(^uint(0) >> 1)
const importMboxMultipartMaxBytes = 501 << 20

// importMboxMaxMessageBytes caps one message in an mbox import. It sits above
// the compose (33 MiB) and SMTP (25 MiB default) limits so no message the
// server could have sent or received is refused.
var importMboxMaxMessageBytes = 50 << 20

// importMboxReader wraps the uploaded file before scanning. It is the identity
// in production and exists so tests can inject a mid-stream read failure.
var importMboxReader = func(r io.Reader) io.Reader { return r }

// trashMailbox is the folder deleted messages are moved to. Deleting a message
// that is already in Trash removes it permanently.
const trashMailbox = "Trash"

// archiveMailbox is the folder archived messages are moved to.
const archiveMailbox = store.ArchiveMailbox

// ensureMailbox makes sure a mailbox exists before a message is moved into it
// (the move FSM does not auto-create the destination). It is cheap on the
// common path: CreateMailbox does an existence check and only writes when the
// mailbox is missing.
//
// The check and the write are separate steps and the FSM has no create-if-
// absent guard, so two concurrent first creates would both write UidNext=1
// and the second move could overwrite the first message's key. ensureMailboxMu
// serialises creation within this process. Two nodes creating the same mailbox
// at the same instant remain a small residual window.
func (h *MailHandler) ensureMailbox(userID, name string) error {
	return ensureMailboxLocked(&h.ensureMailboxMu, h.mailboxes, userID, name)
}

// ensureMailboxLocked creates a mailbox under mu and treats "already exists"
// as success. Each handler that creates folders lazily keeps its own mutex, so
// two handlers can still race on the same first create; that window is as
// small as the cross-node one described on ensureMailbox.
func ensureMailboxLocked(mu *sync.Mutex, mailboxes *store.MailboxStore, userID, name string) error {
	mu.Lock()
	defer mu.Unlock()
	if err := mailboxes.CreateMailbox(userID, name); err != nil &&
		!strings.Contains(err.Error(), "already exists") {
		return err
	}
	return nil
}

// ensureTrash makes sure the Trash mailbox exists.
func (h *MailHandler) ensureTrash(userID string) error {
	return h.ensureMailbox(userID, trashMailbox)
}

// ensureArchive makes sure the Archive mailbox exists. Archive is not a
// default mailbox, so the first archive creates it.
func (h *MailHandler) ensureArchive(userID string) error {
	return h.ensureMailbox(userID, archiveMailbox)
}

// MailHandler handles mail browsing endpoints.
type MailHandler struct {
	// namespaces are the IMAP namespace prefixes; the zero value means the
	// defaults. A folder the web UI creates may not take either name.
	namespaces store.IMAPNamespaces
	pebble     *store.PebbleStore
	blobs      *store.BlobStore
	mailboxes  *store.MailboxStore
	threads    *store.ThreadStore
	applier    store.RaftApplier
	prefs      *store.PreferenceStore
	contacts   *store.ContactStore
	spam       *antispam.Reporter
	sanitizer  *bluemonday.Policy
	// smimeVerify checks the S/MIME signature of a message being shown. nil
	// shows no badge; NewMailHandler sets the real verifier.
	smimeVerify func(ctx context.Context, raw []byte, from string, at time.Time) smime.Result
	logger      *slog.Logger
	quota       QuotaChecker // nil = unlimited
	metadata    *store.MetadataManager
	search      *store.SearchManager
	// searchResults is the search page handler; select-all re-runs its search.
	searchResults *SearchHandler
	tags          *store.TagStore
	// invitations answers iMIP invitations found in a message. nil shows no
	// card.
	invitations invitationService

	// acl authorises the shared-folder routes (mail_shared.go). nil leaves them
	// answering 404.
	acl *store.ACLStore

	// One-click unsubscribe (mail_unsubscribe.go). Without a poster no
	// one-click offer is shown; without a limiter the POST is unmetered.
	unsubPoster  unsubscribePoster
	unsubVerify  oneClickVerifier
	unsubLimiter shareRateLimiter
	// spamTag returns the antispam tag threshold; nil means the default.
	spamTag func() float64

	// listFolders lists the user's folders for ownMailboxes; nil means
	// mailboxes.ListMailboxes. Tests set it to make the listing fail.
	listFolders func(userID string) ([]*bongov1.MailboxMeta, error)

	// ensureMailboxMu serialises lazy mailbox creation (see ensureMailbox).
	ensureMailboxMu sync.Mutex
}

// SetThreadStore sets the thread store for conversation grouping.
func (h *MailHandler) SetThreadStore(ts *store.ThreadStore) {
	h.threads = ts
}

// NewMailHandler creates a MailHandler.
func NewMailHandler(pebble *store.PebbleStore, blobs *store.BlobStore, mailboxes *store.MailboxStore, logger *slog.Logger) *MailHandler {
	policy := bluemonday.UGCPolicy()
	// Allow a curated set of *presentational* CSS properties on layout elements.
	// AllowStyles validates each value, so url() (tracking-pixel / remote-image
	// blocker bypass) and unknown functions are stripped. position, z-index, and
	// full width/height are deliberately excluded so a mail cannot break out of
	// the message pane to overlay the app chrome (UI-redressing / phishing).
	policy.AllowStyles(
		"color", "background-color",
		"font", "font-weight", "font-style", "font-size", "font-family",
		"text-align", "text-decoration", "line-height", "letter-spacing",
		"margin", "margin-top", "margin-bottom", "margin-left", "margin-right",
		"padding", "padding-top", "padding-bottom", "padding-left", "padding-right",
		"border", "border-color", "border-width", "border-style", "border-radius",
		"vertical-align",
	).OnElements("div", "span", "p", "td", "th", "table", "tr")
	return &MailHandler{
		pebble:    pebble,
		blobs:     blobs,
		mailboxes: mailboxes,
		sanitizer: policy,
		logger:    logger,
		// One verifier per handler: its concurrency limit is per node.
		smimeVerify: smime.NewVerifier().Verify,
	}
}

// SetApplier sets the Raft applier for lazy backfill operations.
func (h *MailHandler) SetApplier(applier store.RaftApplier) {
	h.applier = applier
}

// SetPreferences sets the preference store for per-user settings.
func (h *MailHandler) SetPreferences(prefs *store.PreferenceStore) {
	h.prefs = prefs
}

// SetContacts sets the contact store for sender lookup.
func (h *MailHandler) SetContacts(contacts *store.ContactStore) {
	h.contacts = contacts
}

// SetSpamReporter sets the reporter that trains the Bayes filter from the
// Spam and Not spam actions. It is shared with the IMAP server, so both paths
// draw on one per-user budget. Nil disables training.
func (h *MailHandler) SetSpamReporter(r *antispam.Reporter) {
	h.spam = r
}

// SetMetadata sets the metadata manager for SQLite tag index updates.
func (h *MailHandler) SetMetadata(metadata *store.MetadataManager) {
	h.metadata = metadata
}

// SetSearch sets the search manager for Bleve index updates.
func (h *MailHandler) SetSearch(search *store.SearchManager) {
	h.search = search
}

// SetTagStore sets the tag store for auto-creating tag definitions.
func (h *MailHandler) SetTagStore(tags *store.TagStore) {
	h.tags = tags
}

// ListMessages renders the message list for a mailbox.
func (h *MailHandler) ListMessages(w http.ResponseWriter, r *http.Request) {
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	if mailbox == "" {
		mailbox = "INBOX"
	}
	// A mailbox name from the URL is always a folder or a virtual view, never
	// a header view: those have their own routes.
	h.serveList(w, r, mailbox, nil)
}

// serveList renders the message list of a real mailbox, a virtual view or a
// header view. ListMessages and the header-view routes come here, so every
// page of a list renders the same thing. view is non-nil only for a header
// view, and then mailbox is the view's navigation key (its URL), not a folder.
func (h *MailHandler) serveList(w http.ResponseWriter, r *http.Request, mailbox string, view *store.HeaderView) {
	userID, email := middleware.UserFromContext(r.Context())

	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}

	perPage := defaultMessagesPerPage
	if h.prefs != nil {
		if up := h.prefs.Get(userID); up.MessagesPerPage > 0 {
			perPage = int(up.MessagesPerPage)
		}
	}

	// ?unread=1 narrows the To me view to unread mail. Only that exact value
	// counts, and the list URL is built from constants, never from the query.
	unreadOnly := view != nil && view.Kind == store.ViewToMe && r.URL.Query().Get("unread") == "1"
	listURL := ""
	if view != nil {
		// Every page, refresh and reload of a view comes back to the view's
		// own URL, never to a folder of the same name.
		listURL = view.URL()
		if unreadOnly {
			listURL += "?unread=1"
		}
	}

	msgs, realMailboxes, err := h.listDisplayCandidates(userID, mailbox, view, unreadOnly)
	if err != nil {
		http.Error(w, "Error loading messages", http.StatusInternalServerError)
		return
	}

	counts := countListMessages(msgs)
	summaries, page, totalPages := h.pageSummaries(userID, msgs, realMailboxes, page, perPage)

	// Load user preferences for infinite scroll setting.
	infiniteScroll := false
	if h.prefs != nil {
		if up := h.prefs.Get(userID); up.InfiniteScroll {
			infiniteScroll = true
		}
	}

	// Infinite scroll partial: return only message rows (no layout, no sidebar, no pagination wrapper).
	if r.URL.Query().Get("partial") == "1" {
		templ.Handler(templates.MessageRowsPartial(summaries, mailbox, view, page, totalPages, listURL)).ServeHTTP(w, r)
		return
	}

	// Load mailbox list for sidebar.
	mailboxInfos := h.loadMailboxInfos(userID, mailbox)
	sidebarTags := h.loadSidebarTags(userID, mailbox)

	flash := flashText(r)
	// The sign-in with a recovery code lands here; recoveryWarning passes
	// only that message, in the user's language.
	warning := ""
	if mailbox == "INBOX" {
		warning = recoveryWarning(r)
	}

	// HTMX partial vs full page.
	if r.Header.Get("HX-Request") == "true" {
		templ.Handler(templates.MailboxContent(mailbox, view, counts, summaries, page, totalPages, flash, infiniteScroll, listURL, warning)).ServeHTTP(w, r)
		return
	}

	templ.Handler(templates.MailboxPage(mailbox, view, mailboxInfos, sidebarTags, counts, summaries, page, totalPages, email, flash, infiniteScroll, listURL, warning)).ServeHTTP(w, r)
}

// LiveMessageRow renders one canonical list row for an SSE update. Keeping the
// rendering in MailHandler means live rows use the same metadata, thread, tag
// and preview pipeline as an ordinary mailbox request.
func (h *MailHandler) LiveMessageRow(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid64, err := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)
	if err != nil || uid64 == 0 {
		http.Error(w, "Invalid message UID", http.StatusBadRequest)
		return
	}

	msg, err := h.mailboxes.GetMessage(userID, mailbox, uint32(uid64))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}
	summaries := h.buildMessageSummaries(userID, []*bongov1.MailboxMessage{msg}, nil)
	if len(summaries) == 0 {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}
	h.fillPreviews(userID, summaries)
	templ.Handler(templates.MessageRows(summaries, mailbox, nil)).ServeHTTP(w, r)
}

// BulkTagView applies a bulk action to messages of a tag view, which span
// mailboxes and are named as uid:mailbox targets; a bare UID is refused.
// POST /mail/tag/{name}/bulk. It is a route of its own rather than
// /mail/tag:<name>/bulk because a folder may really be called "tag:<name>".
// The name is not validated as a tag: nothing is looked up by it, every
// target is checked against the user's own mailboxes, and the page of such a
// folder posts here too (the templates know a tag view only by its prefix).
func (h *MailHandler) BulkTagView(w http.ResponseWriter, r *http.Request) {
	h.bulkAction(w, r, "tag:"+decodeMailbox(chi.URLParam(r, "name")), true, true)
}

// ListTagMessages renders the message list for a tag virtual view.
// GET /mail/tag/{name}
func (h *MailHandler) ListTagMessages(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())
	tagName := chi.URLParam(r, "name")

	if err := store.ValidateTagName(tagName); err != nil {
		http.Error(w, "Invalid tag name", http.StatusBadRequest)
		return
	}

	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}

	perPage := defaultMessagesPerPage
	if h.prefs != nil {
		if up := h.prefs.Get(userID); up.MessagesPerPage > 0 {
			perPage = int(up.MessagesPerPage)
		}
	}

	// The list mailbox of a tag view: a navigation key only. Its rows name
	// their real mailbox, and its bulk URL is /mail/tag/{name}/bulk.
	virtualMailbox := "tag:" + tagName

	// Query GUIDs from SQLite tag index.
	var guidSet map[string]bool
	if h.metadata != nil {
		guids, err := h.metadata.QueryByTag(userID, tagName)
		if err != nil {
			h.logger.Warn("web: querying tag index", "tag", tagName, "user", userID, "error", err)
		} else {
			guidSet = make(map[string]bool, len(guids))
			for _, g := range guids {
				guidSet[g] = true
			}
		}
	}

	var msgs []*bongov1.MailboxMessage
	var realMailboxes []string
	if len(guidSet) > 0 {
		var err error
		msgs, realMailboxes, _, err = h.mailboxes.ListMessagesByGUIDs(userID, guidSet, 0, maxMessagePageLimit)
		if err != nil {
			http.Error(w, "Error loading messages", http.StatusInternalServerError)
			return
		}
	}

	counts := countListMessages(msgs)
	summaries, page, totalPages := h.pageSummaries(userID, msgs, realMailboxes, page, perPage)

	infiniteScroll := false
	if h.prefs != nil {
		if up := h.prefs.Get(userID); up.InfiniteScroll {
			infiniteScroll = true
		}
	}

	if r.URL.Query().Get("partial") == "1" {
		templ.Handler(templates.MessageRowsPartial(summaries, virtualMailbox, nil, page, totalPages, "")).ServeHTTP(w, r)
		return
	}

	mailboxInfos := h.loadMailboxInfos(userID, virtualMailbox)
	sidebarTags := h.loadSidebarTags(userID, virtualMailbox)
	flash := flashText(r)

	if r.Header.Get("HX-Request") == "true" {
		templ.Handler(templates.MailboxContent(virtualMailbox, nil, counts, summaries, page, totalPages, flash, infiniteScroll, "", "")).ServeHTTP(w, r)
		return
	}

	templ.Handler(templates.MailboxPage(virtualMailbox, nil, mailboxInfos, sidebarTags, counts, summaries, page, totalPages, email, flash, infiniteScroll, "", "")).ServeHTTP(w, r)
}

// listDisplayCandidates returns the messages for a list view and, index for
// index, the real mailbox each one lives in (nil for a real mailbox, where it
// is the list mailbox itself). A header view is told by view, never by the
// mailbox name: a folder may be called "to-me" or "lists".
func (h *MailHandler) listDisplayCandidates(userID, mailbox string, view *store.HeaderView, unreadOnly bool) ([]*bongov1.MailboxMessage, []string, error) {
	if view != nil {
		return h.headerViewMessages(userID, *view, unreadOnly)
	}
	if store.VirtualMailboxes[mailbox] {
		msgs, names, _, err := h.mailboxes.ListVirtualMessages(userID, mailbox, 0, maxMessagePageLimit)
		return msgs, names, err
	}
	msgs, _, err := h.mailboxes.ListMessagesPaged(userID, mailbox, 0, maxMessagePageLimit)
	return msgs, nil, err
}

// buildMessageSummaries builds one summary per thread. realMailboxes, when
// non-nil, is parallel to msgs; nil means every message is in the list mailbox.
func (h *MailHandler) buildMessageSummaries(userID string, msgs []*bongov1.MailboxMessage, realMailboxes []string) []templates.MessageSummary {
	summaries := make([]templates.MessageSummary, 0, len(msgs))
	seenRoots := make(map[string]bool)

	for i, msg := range msgs {
		summary := templates.MessageSummary{
			UID:      msg.Uid,
			MailGUID: msg.MailGuid,
			Date:     time.Unix(msg.InternalDate, 0),
			Seen:     msg.Flags&store.FlagSeen != 0,
			Flagged:  msg.Flags&store.FlagFlagged != 0,
		}
		if i < len(realMailboxes) {
			summary.Mailbox = realMailboxes[i]
		}

		meta := h.loadMailMeta(userID, msg.MailGuid)
		if meta != nil {
			summary.From = meta.From
			summary.Subject = meta.Subject
			if meta.RawMessage != nil {
				summary.Size = meta.RawMessage.Size
			}
			summary.SpamScore = meta.SpamScore

			if h.threads != nil && meta.MessageId != "" {
				rootGUID, _ := h.threads.GetThreadRoot(userID, msg.MailGuid)
				summary.ThreadRoot = rootGUID

				if seenRoots[rootGUID] {
					continue
				}
				seenRoots[rootGUID] = true

				rootMeta := meta
				if rootGUID != "" && rootGUID != msg.MailGuid {
					if loadedRoot := h.loadMailMeta(userID, rootGUID); loadedRoot != nil {
						rootMeta = loadedRoot
					}
				}
				count := h.threads.GetThreadCount(userID, rootMeta.MessageId)
				if count > 1 {
					summary.ThreadCount = count
				}
			}
		}
		h.addTagDots(userID, msg, &summary)
		summaries = append(summaries, summary)
	}

	return summaries
}

func (h *MailHandler) addTagDots(userID string, msg *bongov1.MailboxMessage, summary *templates.MessageSummary) {
	addTagDots(h.tags, userID, msg, summary)
}

// addTagDots fills a summary's tag pills from the message's tags: at most three,
// with the rest counted. A nil tag store leaves them empty.
func addTagDots(tags *store.TagStore, userID string, msg *bongov1.MailboxMessage, summary *templates.MessageSummary) {
	if tags == nil || len(msg.Tags) == 0 {
		return
	}

	const maxDots = 3
	visible := msg.Tags
	if len(visible) > maxDots {
		summary.OverflowTags = len(visible) - maxDots
		visible = visible[:maxDots]
	}
	for _, tagName := range visible {
		var colourIdx int32
		if tm, err := tags.GetTag(userID, tagName); err == nil {
			colourIdx = tm.ColourIndex
		}
		summary.Tags = append(summary.Tags, templates.TagDot{
			Name:        tagName,
			ColourIndex: colourIdx,
		})
	}
}

func paginateMessageSummaries(all []templates.MessageSummary, offset, limit int) []templates.MessageSummary {
	if offset >= len(all) {
		return nil
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	return all[offset:end]
}

// ShowMessage renders a single message detail view.
func (h *MailHandler) ShowMessage(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, err := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)
	if err != nil {
		http.Error(w, "Invalid UID", http.StatusBadRequest)
		return
	}

	msg, realMailbox, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}

	// Auto-mark as seen.
	if msg.Flags&store.FlagSeen == 0 {
		if err := h.mailboxes.AddFlags(userID, realMailbox, msg.Uid, store.FlagSeen); err != nil {
			h.logger.Warn("web: failed to auto-mark message seen", "mailbox", realMailbox, "uid", msg.Uid, "user", userID, "error", err)
		}
	}

	meta := h.loadMailMeta(userID, msg.MailGuid)
	if meta == nil {
		http.Error(w, "Message metadata not found", http.StatusInternalServerError)
		return
	}

	// Lazy backfill: populate threading fields from the raw blob for messages
	// stored before threading metadata was recorded.
	if meta.InReplyTo == "" && meta.RawMessage != nil && meta.RawMessage.Hash != "" {
		h.backfillThreadingFields(userID, msg.MailGuid, meta)
	}

	detail := templates.MessageDetail{
		UID:         msg.Uid,
		Mailbox:     mailbox,
		RealMailbox: realMailbox,
		Subject:     meta.Subject,
		From:        meta.From,
		To:          meta.To,
		Date:        time.Unix(meta.ReceivedAt, 0),
		Seen:        msg.Flags&store.FlagSeen != 0,
		Flagged:     msg.Flags&store.FlagFlagged != 0,
	}

	// Populate current message tags with colour info.
	if len(meta.Tags) > 0 && h.tags != nil {
		for _, name := range meta.Tags {
			ti := templates.TagInfo{Name: name}
			if tm, err := h.tags.GetTag(userID, name); err == nil {
				ti.ColourIndex = tm.ColourIndex
			}
			detail.Tags = append(detail.Tags, ti)
		}
	}

	// Populate all user tags for the add-tag dropdown.
	if h.tags != nil {
		if allTags, err := h.tags.ListTags(userID); err == nil {
			for _, twc := range allTags {
				detail.AllTags = append(detail.AllTags, templates.TagInfo{
					Name:        twc.Tag.Name,
					ColourIndex: twc.Tag.ColourIndex,
				})
			}
		}
	}

	// Check if sender is already a contact.
	if h.contacts != nil && meta.From != "" {
		existing, _ := h.contacts.FindByEmail(userID, meta.From)
		detail.IsContact = existing != nil
	}

	// Load raw message body and attachments (single MIME parse).
	env, raw := h.applyEnvelopeBody(&detail, meta)
	h.applySMIME(r.Context(), &detail, env, raw, meta, userID, msg.MailGuid)
	if env != nil && h.invitations != nil {
		detail.Invitation = h.invitationCard(r, userID, email, mailbox, msg.Uid, env, meta)
		if detail.Invitation != nil {
			h.hideCardPart(&detail, env)
		}
	}

	// Unsubscribe options come from the same parse; only this view sets them.
	if env != nil {
		detail.Unsubscribe = h.unsubscribeView(env, meta, realMailbox)
	}

	detail.Thread = h.loadThreadMessageDetails(userID, msg.MailGuid, realMailbox)

	// Pane mode: return just the message content without layout wrapper.
	mailboxInfos := h.loadMailboxInfos(userID, mailbox)

	if r.URL.Query().Get("pane") == "1" {
		templ.Handler(templates.MessagePaneContent(detail, mailboxInfos)).ServeHTTP(w, r)
		return
	}

	// HTMX click: return just the content, swapped into the existing
	// #main-content. Direct navigation / refresh: return the full document
	// (layout + sidebar + <head>/CSS) so the page keeps its styling.
	if r.Header.Get("HX-Request") == "true" {
		templ.Handler(templates.MessagePage(detail, mailboxInfos)).ServeHTTP(w, r)
		return
	}

	sidebarTags := h.loadSidebarTags(userID, mailbox)
	templ.Handler(templates.MessageFullPage(detail, mailboxInfos, sidebarTags, email)).ServeHTTP(w, r)
}

func (h *MailHandler) loadThreadMessageDetails(userID, currentGUID, currentMailbox string) []templates.MessageDetail {
	if h.threads == nil {
		return nil
	}
	summary, err := h.threads.BuildThread(userID, currentGUID)
	if err != nil || len(summary.AllNodes) <= 1 {
		return nil
	}

	details := make([]templates.MessageDetail, 0, len(summary.AllNodes)-1)
	for _, node := range summary.AllNodes {
		if node.GUID == currentGUID {
			continue
		}
		mailbox, msg := h.findMailboxMessageByGUID(userID, currentMailbox, node.GUID)
		if msg == nil {
			continue
		}
		meta := h.loadMailMeta(userID, msg.MailGuid)
		if meta == nil {
			continue
		}
		details = append(details, h.messageDetailFromMeta(userID, mailbox, msg, meta))
	}
	return details
}

func (h *MailHandler) findMailboxMessageByGUID(userID, preferredMailbox, guid string) (string, *bongov1.MailboxMessage) {
	if preferredMailbox != "" && !store.VirtualMailboxes[preferredMailbox] {
		if msgs, err := h.mailboxes.ListMessages(userID, preferredMailbox); err == nil {
			for _, msg := range msgs {
				if msg.MailGuid == guid {
					return preferredMailbox, msg
				}
			}
		}
	}

	mbs, err := h.mailboxes.ListMailboxes(userID)
	if err != nil {
		return "", nil
	}
	for _, mb := range mbs {
		msgs, err := h.mailboxes.ListMessages(userID, mb.Name)
		if err != nil {
			continue
		}
		for _, msg := range msgs {
			if msg.MailGuid == guid {
				return mb.Name, msg
			}
		}
	}
	return "", nil
}

// applyEnvelopeBody loads the message's raw blob, parses its MIME envelope
// exactly once, and fills detail's body (HTML/text) and attachment list. Any
// proto-recorded attachments not present in the parsed envelope are then merged
// in. This is the single MIME-parse path shared by ShowMessage and the thread
// sibling rendering in messageDetailFromMeta, so each message's envelope is
// parsed at most once per render.
//
// It returns the parsed envelope, or nil when the message could not be parsed,
// and the raw message bytes (nil when the blob was not read), so a caller that
// needs the original bytes does not read the blob a second time.
func (h *MailHandler) applyEnvelopeBody(detail *templates.MessageDetail, meta *bongov1.MailMeta) (*enmime.Envelope, []byte) {
	var parsed *enmime.Envelope
	var raw []byte
	// origNames holds the file names the parts really carry, for matching
	// against the stored attachments; a nameless part is shown as invite.ics.
	var origNames []string
	// The stored List-Post decides the button; the blob is the fallback below
	// for messages that lack the stored field.
	detail.HasListPost = listPostAddress(meta.ListPost) != ""
	if meta.RawMessage != nil && meta.RawMessage.Hash != "" && h.blobs != nil {
		rawMsg, err := store.RawMessageBytes(h.blobs, meta)
		if err == nil {
			raw = rawMsg
			env, degraded, perr := mimesafe.ReadEnvelope(rawMsg)
			if perr == nil {
				parsed = env
				if meta.ListPost == "" {
					detail.HasListPost = listPostAddress(env.GetHeader("List-Post")) != ""
				}
				detail.MIMETooComplex = degraded
				if env.HTML != "" {
					inlined := inlineStyleBlocks(env.HTML)
					sanitized := h.sanitizer.Sanitize(inlined)
					detail.HTMLBody, detail.HasBlockedImages = blockRemoteImages(sanitized)
				}
				detail.TextBody = env.Text

				// For a split record the per-attachment blob holds the ENCODED
				// span (for byte-exact reconstruction), not the decoded file, so
				// it must never be served directly. Leaving Hash empty routes the
				// attachment through the message-scoped ServeAttachment, which
				// reconstructs and decodes it. Non-split records (sent mail with
				// decoded attachment blobs, or legacy whole-raw) keep the hash.
				isSplit := len(meta.Layout) > 0
				for i, att := range servableParts(env) {
					name := att.FileName
					if name == "" {
						name = namelessCalendarName
					}
					origNames = append(origNames, att.FileName)
					a := templates.Attachment{
						Filename:    name,
						ContentType: att.ContentType,
						Size:        int64(len(att.Content)),
					}
					// Try to match with proto BlobRef by filename for hash.
					for _, br := range meta.Attachments {
						if att.FileName != "" && br.Filename == att.FileName {
							if !isSplit {
								a.Hash = br.Hash
							}
							if br.ContentType != "" {
								a.ContentType = br.ContentType
							}
							break
						}
					}
					a.URL = h.detailAttachmentURL(detail, i, a.Hash)
					detail.Attachments = append(detail.Attachments, a)
				}
			} else {
				// Fallback to raw text.
				detail.TextBody = string(rawMsg)
			}
		}
	}

	// Also add attachments from proto that weren't matched above. A split
	// record's blobs are encoded spans that must never be linked directly;
	// servableParts already covers each of them, so skip them here.
	for _, blobRef := range meta.Attachments {
		if len(meta.Layout) > 0 {
			// On purpose: a ReadEnvelope error shows no attachments rather than raw spans.
			break
		}
		found := false
		for i, existing := range detail.Attachments {
			if existing.Hash == blobRef.Hash || (i < len(origNames) && origNames[i] != "" && origNames[i] == blobRef.Filename) {
				found = true
				break
			}
		}
		if !found {
			detail.Attachments = append(detail.Attachments, templates.Attachment{
				Filename:    blobRef.Filename,
				Hash:        blobRef.Hash,
				ContentType: blobRef.ContentType,
				Size:        blobRef.Size,
				URL:         h.detailAttachmentURL(detail, -1, blobRef.Hash),
			})
		}
	}
	return parsed, raw
}

// namelessCalendarName is the fixed name shown for a calendar part that has
// none. It is never taken from a header.
const namelessCalendarName = "invite.ics"

// hideCardPart removes the listing of the calendar part the invitation card
// stands for, when that part has no file name of its own. Other entries keep
// their URLs, which embed their index.
func (h *MailHandler) hideCardPart(detail *templates.MessageDetail, env *enmime.Envelope) {
	part, _ := imip.FindCalendarPart(env)
	if part == nil || part.FileName != "" {
		return
	}
	for i, p := range servableParts(env) {
		if p != part {
			continue
		}
		u := h.detailAttachmentURL(detail, i, "")
		detail.Attachments = slices.DeleteFunc(detail.Attachments, func(a templates.Attachment) bool { return a.URL == u })
		return
	}
}

// servableParts returns the parts addressable as /attachment/{idx}: the
// envelope's attachments first (so existing indexes stay stable), then any
// inline-disposition part that carries a filename, then any part with a
// filename but no Content-Disposition (enmime files those under OtherParts),
// and last any nameless calendar part (the inline text/calendar of
// multipart/alternative), so a malformed invitation is still reachable.
// attsplit stores all of these as attachments, so they must be reachable
// through the decoding route. The result does not depend on whether an
// invitation card is shown.
func servableParts(env *enmime.Envelope) []*enmime.Part {
	parts := make([]*enmime.Part, 0, len(env.Attachments)+len(env.Inlines)+len(env.OtherParts))
	parts = append(parts, env.Attachments...)
	for _, group := range [][]*enmime.Part{env.Inlines, env.OtherParts} {
		for _, p := range group {
			if p.FileName != "" {
				parts = append(parts, p)
			}
		}
	}
	for _, group := range [][]*enmime.Part{env.Inlines, env.OtherParts} {
		for i, p := range group {
			if i >= 200 {
				break
			}
			ct := strings.ToLower(p.ContentType)
			if p.FileName == "" && (ct == "text/calendar" || ct == "application/ics") && !slices.Contains(parts, p) {
				parts = append(parts, p)
			}
		}
	}
	return parts
}

// attachmentURL returns the download endpoint for an attachment. When the
// attachment has its own content-addressed blob (as sent mail does) it points at
// /mail/blob/{hash}. Inbound mail does not store its parts as separate blobs, so
// it points at the message-scoped route (served by ServeAttachment) which
// extracts the attachment from the raw message by index.
func (h *MailHandler) attachmentURL(mailbox string, uid uint32, index int, hash string) string {
	if hash != "" {
		return "/mail/blob/" + hash
	}
	if index < 0 {
		return ""
	}
	return fmt.Sprintf("/mail/%s/%d/attachment/%d", url.PathEscape(mailbox), uid, index)
}

// detailAttachmentURL is attachmentURL for a message being rendered. A message
// of a shared folder (detail.AttachmentBase set) never links /mail/blob or
// /mail/{folder}: those authorise against the session user's own mail, and a
// blob is shared across users. Its parts are served by index under the shared
// folder's own prefix, and a part with no index has no link.
func (h *MailHandler) detailAttachmentURL(detail *templates.MessageDetail, index int, hash string) string {
	if detail.AttachmentBase != "" {
		if index < 0 {
			return ""
		}
		return fmt.Sprintf("%s/%d/attachment/%d", detail.AttachmentBase, detail.UID, index)
	}
	return h.attachmentURL(detail.Mailbox, detail.UID, index, hash)
}

func (h *MailHandler) messageDetailFromMeta(userID, mailbox string, msg *bongov1.MailboxMessage, meta *bongov1.MailMeta) templates.MessageDetail {
	detail := templates.MessageDetail{
		UID:         msg.Uid,
		Mailbox:     mailbox,
		RealMailbox: mailbox,
		Subject:     meta.Subject,
		From:        meta.From,
		To:          meta.To,
		Date:        time.Unix(meta.ReceivedAt, 0),
		Seen:        msg.Flags&store.FlagSeen != 0,
		Flagged:     msg.Flags&store.FlagFlagged != 0,
	}

	if len(meta.Tags) > 0 && h.tags != nil {
		for _, name := range meta.Tags {
			ti := templates.TagInfo{Name: name}
			if tm, err := h.tags.GetTag(userID, name); err == nil {
				ti.ColourIndex = tm.ColourIndex
			}
			detail.Tags = append(detail.Tags, ti)
		}
	}

	h.applyEnvelopeBody(&detail, meta)
	return detail
}

// BulkAction handles bulk operations on selected messages.
// POST /mail/{mailbox}/bulk takes plain UIDs of that folder; for a virtual
// mailbox (unread, starred, all-mail) it takes uid:mailbox targets instead.
func (h *MailHandler) BulkAction(w http.ResponseWriter, r *http.Request) {
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	h.bulkAction(w, r, mailbox, store.VirtualMailboxes[mailbox], true)
}

// bulkAction applies a bulk operation. In a list that spans mailboxes (a
// header view, a tag view or a virtual mailbox; targetsOnly) a UID alone is
// ambiguous, so the client names each message by its real mailbox in
// "targets" and bare "uids" are not read. expandThreads makes a delete take the
// whole thread of each selected message, which suits a thread-grouped list; a
// list with one row per message passes false so only the selected rows go. The
// mailbox argument is never logged: a folder name is user data.
func (h *MailHandler) bulkAction(w http.ResponseWriter, r *http.Request, mailbox string, targetsOnly, expandThreads bool) {
	userID, _ := middleware.UserFromContext(r.Context())

	if !parseBulkForm(w, r) {
		return
	}

	req, err := h.readBulkRequest(userID, r, mailbox, targetsOnly)
	if err != nil {
		h.logger.Warn("web: bulk action could not list folders", "user", userID, "error", err)
		http.Error(w, i18n.T(middleware.LocaleFromContext(r.Context()), "mail.errBulkUpdate"), http.StatusInternalServerError)
		return
	}
	changed, _, count, failMsg, status := h.applyBulk(userID, req.sources, req.requested, req.action, req.moveTo, req.own, expandThreads)
	if status != http.StatusOK {
		http.Error(w, failMsg, status)
		return
	}

	h.logger.Info("web: bulk action", "action", req.action, "user", userID, "count", count, "changed", changed)
	w.WriteHeader(http.StatusOK)
}

// bulkRequest is a bulk request once its form is read: the messages it named,
// how many that was, the action and the user's own folders.
type bulkRequest struct {
	sources   []bulkMessageTarget
	requested int
	action    string
	moveTo    string
	own       map[string]bool
}

// readBulkRequest reads the action, destination and named messages of a parsed
// bulk form. A name that is not one of the user's folders is dropped. It fails
// only when the user's folders are needed and cannot be listed.
func (h *MailHandler) readBulkRequest(userID string, r *http.Request, mailbox string, targetsOnly bool) (bulkRequest, error) {
	req := bulkRequest{action: r.FormValue("action"), moveTo: r.FormValue("destination")}
	uidStrs := r.Form["uids"]
	var pairStrs []string
	req.requested = len(uidStrs)
	if targetsOnly {
		pairStrs = r.Form["targets"]
		req.requested += len(pairStrs)
		uidStrs = nil
	}
	// The user's own folders, read once for the pairs and the destination.
	if len(pairStrs) > 0 || (req.action == "move" && req.moveTo != "") {
		own, err := h.ownMailboxes(userID)
		if err != nil {
			return bulkRequest{}, err
		}
		req.own = own
	}
	req.sources = h.bulkSources(mailbox, uidStrs, pairStrs, req.own)
	return req, nil
}

// parseBulkForm reads a bulk request's form, bounded before anything is parsed
// or written because each target is its own Raft command. It answers 400 and
// returns false when the form is unreadable or names too many messages.
func parseBulkForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, bulkFormMaxBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return false
	}
	if len(r.Form["uids"])+len(r.Form["targets"]) > maxBulkTargets {
		http.Error(w, "Too many messages selected", http.StatusBadRequest)
		return false
	}
	return true
}

// applyBulk runs action over sources, one Raft command per message, and is the
// only place the per-message switch lives. requested is how many messages the
// client named: a request that named some and kept none is refused. changed
// counts messages a write was made for, so a skipped same-folder move or an
// already archived message is not counted. The run is not atomic: it stops at
// the first error, so count is how many messages it acted on, notDone is the target that failed and every one after it,
// and failMsg and status describe the failure. status is 200 on success.
func (h *MailHandler) applyBulk(userID string, sources []bulkMessageTarget, requested int, action, moveTo string, own map[string]bool, expandThreads bool) (changed, notDone, count int, failMsg string, status int) {
	targets := h.bulkActionTargets(userID, sources, action, expandThreads)
	if len(targets) == 0 && requested > 0 {
		return 0, 0, 0, "Bulk update failed", http.StatusBadRequest
	}

	if action == "move" && moveTo != "" && !own[moveTo] {
		return 0, 0, 0, "Bulk update failed", http.StatusBadRequest
	}

	if action == "archive" {
		// Archive is created once, before the loop. A bulk move is not atomic
		// across messages: each move is its own Raft command, so a failure
		// part-way leaves the earlier messages archived.
		if err := h.ensureArchive(userID); err != nil {
			h.logger.Warn("web: bulk archive failed to prepare Archive", "user", userID, "error", err)
			return 0, len(targets), len(targets), "Bulk archive failed", http.StatusInternalServerError
		}
	}

	for i, target := range targets {
		uid := target.uid
		targetMailbox := target.mailbox
		fail := func(msg string) (int, int, int, string, int) {
			return changed, len(targets) - i, len(targets), msg, http.StatusInternalServerError
		}
		wrote := true

		switch action {
		case "archive":
			if targetMailbox == archiveMailbox {
				wrote = false
				break
			}
			if err := h.mailboxes.MoveMessage(userID, targetMailbox, uid, archiveMailbox); err != nil {
				h.logger.Warn("web: bulk archive failed", "uid", uid, "user", userID, "error", err)
				return fail("Bulk archive failed")
			}
		case "unarchive":
			if targetMailbox != archiveMailbox {
				wrote = false
				break
			}
			if err := h.mailboxes.MoveMessage(userID, targetMailbox, uid, "INBOX"); err != nil {
				h.logger.Warn("web: bulk unarchive failed", "uid", uid, "user", userID, "error", err)
				return fail("Bulk unarchive failed")
			}
		case "mark-read":
			if err := h.mailboxes.AddFlags(userID, targetMailbox, uid, store.FlagSeen); err != nil {
				return fail("Bulk update failed")
			}
		case "mark-unread":
			if err := h.mailboxes.RemoveFlags(userID, targetMailbox, uid, store.FlagSeen); err != nil {
				return fail("Bulk update failed")
			}
		case "flag":
			if err := h.mailboxes.AddFlags(userID, targetMailbox, uid, store.FlagFlagged); err != nil {
				return fail("Bulk update failed")
			}
		case "unflag":
			if err := h.mailboxes.RemoveFlags(userID, targetMailbox, uid, store.FlagFlagged); err != nil {
				return fail("Bulk update failed")
			}
		case "delete":
			if targetMailbox == trashMailbox {
				if err := h.mailboxes.AddFlags(userID, targetMailbox, uid, store.FlagDeleted); err != nil {
					return fail("Bulk delete failed")
				}
				if _, err := h.mailboxes.Expunge(userID, targetMailbox); err != nil {
					return fail("Bulk delete failed")
				}
			} else {
				if err := h.ensureTrash(userID); err != nil {
					return fail("Bulk delete failed")
				}
				if err := h.mailboxes.MoveMessage(userID, targetMailbox, uid, trashMailbox); err != nil {
					return fail("Bulk delete failed")
				}
			}
		case "move":
			// A move into the folder the message is already in would give it a
			// new UID for nothing, so it is skipped.
			dest := moveTo
			if dest == "" || dest == targetMailbox {
				wrote = false
				break
			}
			if err := h.mailboxes.MoveMessage(userID, targetMailbox, uid, dest); err != nil {
				return fail("Bulk move failed")
			}
		case "spam":
			wrote = false
			if targetMailbox != "Junk" {
				if err := h.mailboxes.MoveMessage(userID, targetMailbox, uid, "Junk"); err != nil {
					return fail("Bulk spam action failed")
				}
				wrote = true
			}
			if msg, err := h.mailboxes.GetMessage(userID, targetMailbox, uid); err == nil && h.applier != nil {
				if err := antispam.UpdateSpamScore(h.pebble, h.applier, userID, msg.MailGuid, 1.0); err != nil {
					return fail("Bulk spam action failed")
				}
				wrote = true
			}
		case "not-spam":
			wrote = false
			if targetMailbox != "INBOX" {
				if err := h.mailboxes.MoveMessage(userID, targetMailbox, uid, "INBOX"); err != nil {
					return fail("Bulk not-spam action failed")
				}
				wrote = true
			}
			if msg, err := h.mailboxes.GetMessage(userID, targetMailbox, uid); err == nil && h.applier != nil {
				if err := antispam.UpdateSpamScore(h.pebble, h.applier, userID, msg.MailGuid, 0.0); err != nil {
					return fail("Bulk not-spam action failed")
				}
				wrote = true
			}
		default:
			wrote = false
		}
		if wrote {
			changed++
		}
	}
	return changed, 0, len(targets), "", http.StatusOK
}

// maxBulkTargets caps the messages one bulk request may name (uids and
// targets together), so one request cannot queue an unbounded number of Raft
// commands. It is well above what a search lists (200) and what a folder
// loads by infinite scroll in normal use; a larger selection is refused and
// must be acted on in smaller parts.
const maxBulkTargets = 1000

// bulkFormMaxBytes bounds a bulk request body: maxBulkTargets uid:mailbox
// pairs with long folder names fit inside it.
const bulkFormMaxBytes = 512 << 10

type bulkMessageTarget struct {
	mailbox string
	uid     uint32
}

// bulkSources names the messages a bulk request selected, each with the
// mailbox it was selected in. Plain UIDs belong to the request's mailbox. A
// "uid:mailbox" pair carries its own mailbox, which must be in own, the user's
// own mailboxes: the user always comes from the session, so a pair can never
// reach another account, and a name that is not one of their mailboxes is
// dropped.
func (h *MailHandler) bulkSources(mailbox string, uidStrs, pairStrs []string, own map[string]bool) []bulkMessageTarget {
	sources := make([]bulkMessageTarget, 0, len(uidStrs)+len(pairStrs))
	for _, uidStr := range uidStrs {
		uid64, err := strconv.ParseUint(uidStr, 10, 32)
		if err != nil {
			continue
		}
		sources = append(sources, bulkMessageTarget{mailbox: mailbox, uid: uint32(uid64)})
	}
	for _, pair := range pairStrs {
		uidStr, name, ok := strings.Cut(pair, ":")
		if !ok || !own[name] {
			continue
		}
		uid64, err := strconv.ParseUint(uidStr, 10, 32)
		if err != nil {
			continue
		}
		sources = append(sources, bulkMessageTarget{mailbox: name, uid: uint32(uid64)})
	}
	return sources
}

// ownMailboxes is the set of the user's own mailbox names. A listing error is
// returned, never an empty set: a bulk request must fail rather than report
// that it changed nothing.
func (h *MailHandler) ownMailboxes(userID string) (map[string]bool, error) {
	list := h.listFolders
	if list == nil {
		list = h.mailboxes.ListMailboxes
	}
	boxes, err := list(userID)
	if err != nil {
		return nil, fmt.Errorf("listing folders: %w", err)
	}
	own := make(map[string]bool, len(boxes))
	for _, mb := range boxes {
		own[mb.Name] = true
	}
	return own, nil
}

func (h *MailHandler) bulkActionTargets(userID string, sources []bulkMessageTarget, action string, expandThreads bool) []bulkMessageTarget {
	targets := make([]bulkMessageTarget, 0, len(sources))
	seen := make(map[string]bool)
	addTarget := func(mailbox string, uid uint32) {
		key := fmt.Sprintf("%s:%d", mailbox, uid)
		if seen[key] {
			return
		}
		seen[key] = true
		targets = append(targets, bulkMessageTarget{mailbox: mailbox, uid: uid})
	}

	for _, src := range sources {
		mailbox, uid := src.mailbox, src.uid

		if action == "archive" || action == "unarchive" {
			// Resolve the message so an unknown UID is dropped and a
			// request with no valid target fails.
			if _, realMailbox, err := h.resolveMessage(userID, mailbox, uid); err == nil {
				addTarget(realMailbox, uid)
			}
			continue
		}

		if action != "delete" || h.threads == nil || !expandThreads {
			addTarget(mailbox, uid)
			continue
		}

		msg, realMailbox, err := h.resolveMessage(userID, mailbox, uid)
		if err != nil || msg == nil {
			addTarget(mailbox, uid)
			continue
		}

		summary, err := h.threads.BuildThread(userID, msg.MailGuid)
		if err != nil || len(summary.AllNodes) <= 1 {
			addTarget(realMailbox, uid)
			continue
		}
		for _, node := range summary.AllNodes {
			nodeMailbox, nodeMsg := h.findMailboxMessageByGUID(userID, realMailbox, node.GUID)
			if nodeMsg == nil {
				continue
			}
			addTarget(nodeMailbox, nodeMsg.Uid)
		}
	}
	return targets
}

// EmptyTrash permanently removes every message currently in Trash.
func (h *MailHandler) EmptyTrash(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	if err := h.ensureTrash(userID); err != nil {
		http.Error(w, "Empty Trash failed", http.StatusInternalServerError)
		return
	}
	msgs, err := h.mailboxes.ListMessages(userID, trashMailbox)
	if err != nil {
		http.Error(w, "Empty Trash failed", http.StatusInternalServerError)
		return
	}
	for _, msg := range msgs {
		if err := h.mailboxes.AddFlags(userID, trashMailbox, msg.Uid, store.FlagDeleted); err != nil {
			http.Error(w, "Empty Trash failed", http.StatusInternalServerError)
			return
		}
	}
	if _, err := h.mailboxes.Expunge(userID, trashMailbox); err != nil {
		http.Error(w, "Empty Trash failed", http.StatusInternalServerError)
		return
	}

	h.logger.Info("web: emptied trash", "user", userID, "count", len(msgs))
	w.Header().Set("HX-Redirect", withFlash("/mail/Trash", flashTrashEmptied))
	w.WriteHeader(http.StatusOK)
}

// ShowThread returns an HTMX partial with child messages for thread expansion.
func (h *MailHandler) ShowThread(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	rootGUID := chi.URLParam(r, "rootGUID")

	if h.threads == nil {
		http.Error(w, "Threading not available", http.StatusInternalServerError)
		return
	}

	summary, err := h.threads.BuildThread(userID, rootGUID)
	if err != nil {
		http.Error(w, "Thread not found", http.StatusNotFound)
		return
	}

	// Build child summaries (skip root).
	var children []templates.ThreadChild
	for _, node := range summary.AllNodes {
		if node.GUID == summary.Root.GUID {
			continue
		}
		children = append(children, templates.ThreadChild{
			GUID:    node.GUID,
			From:    node.From,
			Subject: node.Subject,
			Date:    time.Unix(node.ReceivedAt, 0),
			Depth:   node.Depth,
			Mailbox: mailbox,
		})
	}

	templ.Handler(templates.ThreadChildren(children, mailbox)).ServeHTTP(w, r)
}

// ImportPage renders the mbox import form.
func (h *MailHandler) ImportPage(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())
	mailboxInfos := h.loadMailboxInfos(userID, "")
	var names []string
	for _, mb := range mailboxInfos {
		names = append(names, mb.Name)
	}
	templ.Handler(templates.ImportPage(names, email)).ServeHTTP(w, r)
}

// SetQuotaChecker enables the domain storage-quota check on mbox import.
func (h *MailHandler) SetQuotaChecker(qc QuotaChecker) { h.quota = qc }

// SetNamespacePrefixes sets the IMAP namespace prefixes that folder names
// created from the web must not collide with. Empty values mean the defaults.
// Every new name goes through store.ValidateMailboxName: web create and rename
// (FolderShareHandler), the mbox import target and IMAP CREATE and RENAME.
func (h *MailHandler) SetNamespacePrefixes(otherUsers, shared string) {
	h.namespaces = store.IMAPNamespaces{OtherUsers: otherUsers, Shared: shared}
}

// ImportMbox processes an uploaded mbox file and imports messages.
//
// The upload is streamed: the multipart form spools anything over
// uploadMaxMemory to a temporary file and messages are read from it one at a
// time, so memory use does not grow with the file. Because of that the import is
// not all or nothing once it has started: the quota check up front is all or
// nothing, but a read error part-way leaves the messages already delivered in
// place. The failure is logged and counted in the summary.
func (h *MailHandler) ImportMbox(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())

	r.Body = http.MaxBytesReader(w, r.Body, importMboxMultipartMaxBytes)
	if err := r.ParseMultipartForm(uploadMaxMemory); err != nil { // #nosec G120 -- request body is capped by MaxBytesReader above
		http.Error(w, "File too large or invalid form", http.StatusBadRequest)
		return
	}
	defer removeUploadTemp(r)

	targetMailbox := r.FormValue("mailbox")
	if newMb := r.FormValue("new_mailbox"); newMb != "" {
		targetMailbox = newMb
	}
	if targetMailbox == "" {
		targetMailbox = "INBOX"
	}

	file, hdr, err := r.FormFile("mbox")
	if err != nil {
		http.Error(w, "No file uploaded", http.StatusBadRequest)
		return
	}
	defer file.Close()

	// A target that does not exist is created below, so a reserved name is
	// refused here, before the quota check and any write. The message is fixed
	// text: the posted name is never echoed.
	if _, err := h.mailboxes.GetMailbox(userID, targetMailbox); err != nil {
		if nameErr := store.ValidateMailboxName(h.namespaces, targetMailbox); nameErr != nil {
			msgID := "import.errInvalidMailbox"
			if errors.Is(nameErr, store.ErrMailboxNameReserved) {
				msgID = "import.errReservedMailbox"
			}
			http.Error(w, i18n.T(middleware.LocaleFromContext(r.Context()), msgID), http.StatusBadRequest)
			return
		}
	}

	// Quota: all or nothing. Refuse up front when the whole upload would not
	// fit, before the target mailbox, any blob or any MailMeta is written. The
	// usage figure is the periodic recompute (up to ~10 minutes stale), so this
	// is best effort: two imports running at once can both pass.
	if quotaExceeded(h.quota, h.logger, userID, hdr.Size) {
		refuseQuota(w, r)
		return
	}

	// Ensure target mailbox exists.
	if _, err := h.mailboxes.GetMailbox(userID, targetMailbox); err != nil {
		if err := h.mailboxes.CreateMailbox(userID, targetMailbox); err != nil {
			http.Error(w, "Failed to create target mailbox", http.StatusInternalServerError)
			return
		}
	}

	imported := 0
	failed := 0
	// A message larger than importMboxMaxMessageBytes is skipped and counted as
	// failed, so one huge message cannot exhaust memory.
	scanErr := scanMbox(importMboxReader(file), importMboxMaxMessageBytes, func(rawMsg []byte, oversized bool) error {
		if oversized {
			failed++
			return nil
		}

		// Store raw blob.
		hash, err := h.blobs.Put(rawMsg)
		if err != nil {
			failed++
			return nil
		}

		// Parse headers for metadata.
		env, _, err := mimesafe.ReadEnvelope(rawMsg)
		if err != nil {
			failed++
			return nil
		}

		guid := fmt.Sprintf("import-%d-%s", time.Now().UnixNano(), hash[:8])

		// Parse date.
		receivedAt := time.Now().Unix()
		if dateStr := env.GetHeader("Date"); dateStr != "" {
			for _, layout := range []string{time.RFC1123Z, time.RFC1123, time.RFC822Z, time.RFC822, "Mon, 2 Jan 2006 15:04:05 -0700"} {
				if t, err := time.Parse(layout, dateStr); err == nil {
					receivedAt = t.Unix()
					break
				}
			}
		}

		toAddrs, ccAddrs, listID := store.MailAddressHeaders(env)

		meta := &bongov1.MailMeta{
			Guid:       guid,
			MessageId:  env.GetHeader("Message-ID"),
			Subject:    env.GetHeader("Subject"),
			From:       env.GetHeader("From"),
			To:         toAddrs,
			Cc:         ccAddrs,
			ListId:     listID,
			ReceivedAt: receivedAt,
			RawMessage: &bongov1.BlobRef{
				Hash: hash,
				Size: int64(len(rawMsg)),
			},
		}

		if _, err := h.mailboxes.DeliverMessage(userID, targetMailbox, meta, 0); err != nil {
			failed++
			return nil
		}
		imported++
		return nil
	})
	if scanErr != nil {
		failed++
		h.logger.Error("web: mbox import read failed part-way", "mailbox", targetMailbox, "user", userID, "imported", imported, "error", scanErr)
	}

	h.logger.Info("web: mbox imported", "mailbox", targetMailbox, "user", userID, "imported", imported, "failed", failed)

	templ.Handler(templates.ImportResult(imported, failed, targetMailbox, email)).ServeHTTP(w, r)
}

// ExportEML downloads a message as a .eml file (raw RFC 5322).
func (h *MailHandler) ExportEML(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, err := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)
	if err != nil {
		http.Error(w, "Invalid UID", http.StatusBadRequest)
		return
	}

	msg, _, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}

	h.writeEML(w, userID, msg.MailGuid)
}

// writeEML downloads a message's raw RFC 5322 form. The caller has authorised
// the message and loaded its metadata from the owner's keyspace.
func (h *MailHandler) writeEML(w http.ResponseWriter, ownerID, guid string) {
	meta := h.loadMailMeta(ownerID, guid)
	if meta == nil || meta.RawMessage == nil || meta.RawMessage.Hash == "" {
		http.Error(w, "Message data not found", http.StatusNotFound)
		return
	}

	rawMsg, err := store.RawMessageBytes(h.blobs, meta)
	if err != nil {
		http.Error(w, "Message blob not found", http.StatusNotFound)
		return
	}

	// Sanitize filename from subject.
	filename := sanitizeFilename(meta.Subject) + ".eml"

	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	// Length of the reconstructed message (skeleton size would be wrong for split records).
	w.Header().Set("Content-Length", strconv.FormatInt(int64(len(rawMsg)), 10))
	if _, err := w.Write(rawMsg); err != nil {
		return
	}
}

// messageSourceMaxBytes caps how much of a message's raw RFC 5322 source is
// rendered by ViewSource, measured in raw bytes before HTML escaping.
//
// 256 KiB was chosen deliberately, not as an arbitrary round number. The
// headers -- Authentication-Results and X-Spam-Score/Status/Reasons, the whole
// diagnostic point of this view -- live at the very start of the message, so
// head-truncation never costs the diagnostic payload. HTML escaping can expand a
// byte up to ~6x in the worst case (`<` -> `&lt;`), so 256 KiB of raw input
// bounds the rendered page at roughly 1.5 MB even for pathological input,
// versus the 25 MB default max_message_size (config.go) which could otherwise
// produce a ~150 MB DOM that hangs or crashes the tab. The cap is far larger
// than a typical message's headers plus visible text; it only bites on messages
// that are large because of base64 attachment payloads, which are unreadable in
// a <pre> anyway -- those users are pointed at the Export route for the full
// message.
const messageSourceMaxBytes = 256 << 10

// ViewSource renders a message's full raw RFC 5322 source (headers and body)
// as an HTML page for in-browser diagnosis -- e.g. reading the
// Authentication-Results / X-Spam-* headers to see why a message was filed as
// spam. The source is capped at messageSourceMaxBytes and rendered with plain
// templ string interpolation inside a <pre>, which HTML-escapes it: the raw
// source is entirely attacker-controlled, so no templ.Raw / @templ.Raw is used
// here (see ExportEML for the byte-identical download path this view links to
// for the untruncated message).
func (h *MailHandler) ViewSource(w http.ResponseWriter, r *http.Request) {
	userID, email := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, err := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)
	if err != nil {
		http.Error(w, "Invalid UID", http.StatusBadRequest)
		return
	}

	msg, _, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}

	meta := h.loadMailMeta(userID, msg.MailGuid)
	if meta == nil || meta.RawMessage == nil || meta.RawMessage.Hash == "" {
		http.Error(w, "Message data not found", http.StatusNotFound)
		return
	}

	rawMsg, err := store.RawMessageBytes(h.blobs, meta)
	if err != nil {
		http.Error(w, "Message blob not found", http.StatusNotFound)
		return
	}

	src, truncated := truncateMessageSource(rawMsg, messageSourceMaxBytes)

	detail := templates.MessageSourceDetail{
		UID:       msg.Uid,
		Mailbox:   mailbox,
		Subject:   meta.Subject,
		Source:    src,
		Truncated: truncated,
		TotalSize: int64(len(rawMsg)),
		ShownSize: int64(len(src)),
	}

	// The page holds full message content, including headers and body of a
	// potentially spam/phishing sample -- avoid it lingering in a shared
	// machine's disk cache.
	w.Header().Set("Cache-Control", "no-store")
	templ.Handler(templates.MessageSourceFullPage(detail, email)).ServeHTTP(w, r)
}

// truncateMessageSource caps raw at maxBytes, cutting on the last newline at
// or before the cap so no header or base64 line is split mid-line, then
// scrubs any invalid UTF-8 produced by the byte-boundary cut (or present in
// an 8-bit legacy body) so the result is always safe to embed in the HTML
// page. Returns the (possibly truncated) text and whether truncation occurred.
func truncateMessageSource(raw []byte, maxBytes int) (string, bool) {
	if len(raw) <= maxBytes {
		return strings.ToValidUTF8(string(raw), "�"), false
	}
	cut := bytes.LastIndexByte(raw[:maxBytes], '\n')
	if cut <= 0 {
		cut = maxBytes
	}
	return strings.ToValidUTF8(string(raw[:cut]), "�"), true
}

// sanitizeFilename removes unsafe characters and limits length for use as a download filename.
func sanitizeFilename(s string) string {
	if s == "" {
		return "message"
	}
	// Replace unsafe characters.
	replacer := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	s = replacer.Replace(s)
	if len(s) > 100 {
		s = s[:100]
	}
	return strings.TrimSpace(s)
}

// safeInlineTypes are rendered directly by the browser (via <img>/<iframe>),
// so they may be served with Content-Disposition: inline. text/html is
// intentionally absent: rendering an attacker-supplied HTML attachment inline
// would execute its scripts in our own origin with the user's session (stored
// XSS). HTML attachments are always served as downloads.
var safeInlineTypes = map[string]bool{
	"image/jpeg":      true,
	"image/png":       true,
	"image/gif":       true,
	"image/webp":      true,
	"application/pdf": true,
}

// inlineTextTypes are shown as text previews that htmx swaps into the page DOM
// (hx-swap="innerHTML"). Their bytes are served HTML-escaped so untrusted
// markup can never execute in our origin. text/html is intentionally absent.
var inlineTextTypes = map[string]bool{
	"text/plain":       true,
	"text/csv":         true,
	"application/json": true,
	"application/xml":  true,
}

// ServeBlob streams a blob with the correct content type.
func (h *MailHandler) ServeBlob(w http.ResponseWriter, r *http.Request) {
	hash := chi.URLParam(r, "hash")
	if !store.IsValidHash(hash) {
		http.Error(w, "invalid blob hash", http.StatusBadRequest)
		return
	}

	// Blobs are content-addressable and shared across all users, so the hash
	// alone is not an authorization token: require that the requesting user
	// actually owns a message referencing this blob. Otherwise any
	// authenticated user could read another user's attachments by hash. A 404
	// (not 403) avoids confirming that the blob exists.
	userID, _ := middleware.UserFromContext(r.Context())
	var owned *ownedBlob
	if userID != "" {
		owned = h.findOwnedBlob(userID, hash)
	}
	if owned == nil {
		http.Error(w, "Blob not found", http.StatusNotFound)
		return
	}

	var rc io.ReadCloser
	switch {
	case owned.split && owned.raw:
		// The stored blob is only the skeleton; serve the reconstructed message.
		full, err := store.RawMessageBytes(h.blobs, owned.meta)
		if err != nil {
			http.Error(w, "Blob not found", http.StatusNotFound)
			return
		}
		rc = io.NopCloser(bytes.NewReader(full))
	case owned.split:
		// Encoded span of a split message: never serve base64 as a file. The
		// UI links the decoding message-scoped route instead.
		http.Error(w, "Blob not found", http.StatusNotFound)
		return
	default:
		var err error
		rc, err = h.blobs.Get(hash)
		if err != nil {
			http.Error(w, "Blob not found", http.StatusNotFound)
			return
		}
	}
	defer rc.Close()

	// Determine content type from query parameter or detect from content.
	contentType := r.URL.Query().Get("ct")
	inline := r.URL.Query().Get("inline") == "1"

	// Never let the browser MIME-sniff a blob into an executable type (e.g. a
	// text/plain attachment whose bytes look like HTML); serve exactly the
	// declared type.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")

	switch {
	case inline && inlineTextTypes[contentType]:
		// The text preview is swapped into the authenticated page via
		// hx-swap="innerHTML", so raw markup would execute in our origin.
		// Serve the content HTML-escaped inside a <pre>.
		data, err := io.ReadAll(rc)
		if err != nil {
			http.Error(w, "Blob not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<pre class=\"attachment-text\">%s</pre>", html.EscapeString(string(data)))
	case inline && contentType != "" && safeInlineTypes[contentType]:
		// Images and PDFs are rendered by <img>/<iframe>, not innerHTML-swapped.
		w.Header().Set("Content-Disposition", "inline")
		w.Header().Set("Content-Type", contentType)
		if contentType == "application/pdf" {
			w.Header().Set("Content-Security-Policy", "sandbox")
		}
		if _, err := io.Copy(w, rc); err != nil {
			return
		}
	default:
		// Force a download with a non-renderable type so the browser never
		// interprets the bytes (and does not content-sniff them into HTML).
		w.Header().Set("Content-Disposition", "attachment")
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := io.Copy(w, rc); err != nil {
			return
		}
	}
}

// ServeAttachment streams a single attachment extracted from a message's raw
// blob by index. Inbound mail does not store its attachments as separate
// content-addressed blobs, so they cannot be served via /mail/blob/{hash};
// this route parses the owning message's raw content and returns part {idx}.
// Ownership is enforced by resolving the message for the authenticated user, so
// a user can only reach attachments of their own messages. The bytes are always
// served as an octet-stream download so the browser never interprets them.
func (h *MailHandler) ServeAttachment(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	if userID == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, err := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)
	if err != nil {
		http.Error(w, "Invalid UID", http.StatusBadRequest)
		return
	}
	idx, err := strconv.Atoi(chi.URLParam(r, "idx"))
	if err != nil || idx < 0 {
		http.Error(w, "Invalid attachment", http.StatusBadRequest)
		return
	}

	msg, _, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}
	h.writeAttachmentPart(w, userID, msg.MailGuid, idx, r.URL.Query().Get("inline") == "1")
}

// writeAttachmentPart serves part idx of the message as a download, or inline
// for the safe image and PDF types on request. The caller has authorised the
// message and loaded its metadata from the owner's keyspace.
func (h *MailHandler) writeAttachmentPart(w http.ResponseWriter, ownerID, guid string, idx int, inline bool) {
	meta := h.loadMailMeta(ownerID, guid)
	if meta == nil || meta.RawMessage == nil || meta.RawMessage.Hash == "" || h.blobs == nil {
		http.Error(w, "Attachment not found", http.StatusNotFound)
		return
	}

	rawMsg, err := store.RawMessageBytes(h.blobs, meta)
	if err != nil {
		http.Error(w, "Attachment not found", http.StatusNotFound)
		return
	}

	env, _, err := mimesafe.ReadEnvelope(rawMsg)
	if err != nil {
		http.Error(w, "Attachment not found", http.StatusNotFound)
		return
	}
	parts := servableParts(env)
	if idx >= len(parts) {
		http.Error(w, "Attachment not found", http.StatusNotFound)
		return
	}
	att := parts[idx]

	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The URL is keyed by mailbox/uid/index, not content, so never let a
	// shared cache keep it.
	w.Header().Set("Cache-Control", "private, no-store")

	// Inline display is opt-in (?inline=1) and restricted to the safe raster
	// image and PDF allowlist — never SVG or arbitrary types — so an
	// attacker-supplied attachment is never interpreted as active content. The
	// content type comes from the parsed message (server-authoritative), not a
	// client-supplied query parameter. Everything else is an octet-stream
	// download; the filename is supplied by the link's download attribute, so no
	// user-controlled value reaches a response header.
	if inline && safeInlineTypes[att.ContentType] {
		w.Header().Set("Content-Disposition", "inline")
		w.Header().Set("Content-Type", att.ContentType)
		if att.ContentType == "application/pdf" {
			w.Header().Set("Content-Security-Policy", "sandbox")
		}
		if _, err := w.Write(att.Content); err != nil {
			return
		}
		return
	}

	w.Header().Set("Content-Disposition", "attachment")
	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err := w.Write(att.Content); err != nil {
		return
	}
}

// ToggleFlags handles flag toggling via HTMX.
func (h *MailHandler) ToggleFlags(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, _ := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)

	action := r.FormValue("action")
	flag := r.FormValue("flag")

	// A missing message is not found, and so is one under a list mailbox
	// that names no message (a virtual mailbox, or a tag view's "tag:<name>"
	// when no folder has that name; see resolveMessage).
	_, realMailbox, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}

	var flagBit uint32
	switch flag {
	case "seen":
		flagBit = store.FlagSeen
	case "flagged":
		flagBit = store.FlagFlagged
	case "deleted":
		flagBit = store.FlagDeleted
	case "answered":
		flagBit = store.FlagAnswered
	default:
		http.Error(w, "Unknown flag", http.StatusBadRequest)
		return
	}

	switch action {
	case "add":
		if err := h.mailboxes.AddFlags(userID, realMailbox, uint32(uid), flagBit); err != nil {
			http.Error(w, "Failed to update flag", http.StatusInternalServerError)
			return
		}
	case "remove":
		if err := h.mailboxes.RemoveFlags(userID, realMailbox, uint32(uid), flagBit); err != nil {
			http.Error(w, "Failed to update flag", http.StatusInternalServerError)
			return
		}
	}

	h.logger.Info("web: flag toggled", "flag", flag, "action", action, "mailbox", mailbox, "uid", uid, "user", userID)

	// Return the same star button used by the message row. Keeping the HTMX
	// replacement's class and attributes intact lets keyboard shortcuts and
	// subsequent clicks toggle it again.
	msg, _ := h.mailboxes.GetMessage(userID, realMailbox, uint32(uid))
	flagged := msg != nil && msg.Flags&store.FlagFlagged != 0
	if err := templates.MessageStarButton(mailbox, uint32(uid), flagged).Render(r.Context(), w); err != nil {
		h.logger.Error("web: render updated star button", "error", err, "mailbox", mailbox, "uid", uid, "user", userID)
	}
}

// MoveMessage moves a message to another mailbox.
func (h *MailHandler) MoveMessage(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, _ := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)
	dest := r.FormValue("destination")
	if dest == "" {
		http.Error(w, "Missing destination", http.StatusBadRequest)
		return
	}

	// A missing message is not found, and so is one under a list mailbox
	// that names no message (a virtual mailbox, or a tag view's "tag:<name>"
	// when no folder has that name; see resolveMessage).
	_, realMailbox, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}

	if err := h.mailboxes.MoveMessage(userID, realMailbox, uint32(uid), dest); err != nil {
		h.logger.Warn("web: move failed", "mailbox", mailbox, "uid", uid, "dest", dest, "user", userID, "error", err)
		http.Error(w, "Move failed", http.StatusInternalServerError)
		return
	}

	h.logger.Info("web: message moved", "src", mailbox, "dest", dest, "uid", uid, "user", userID)

	// Redirect back to mailbox with flash.
	w.Header().Set("HX-Redirect", mailboxRedirect(mailbox, flashMessageMoved))
	w.WriteHeader(http.StatusOK)
}

// ArchiveMessage handles POST /mail/{mailbox}/{uid}/archive: it moves the
// message to Archive, creating the mailbox first when it is absent. Creating
// and moving are two Raft commands, not one atomic step; a failed move after a
// successful create leaves an empty Archive mailbox, which is harmless. The
// move itself is a single composite command.
//
// Archive and unarchive are separate endpoints rather than one toggle so a
// double click or an htmx retry cannot undo itself.
func (h *MailHandler) ArchiveMessage(w http.ResponseWriter, r *http.Request) {
	h.archiveOrUnarchive(w, r, true)
}

// UnarchiveMessage handles POST /mail/{mailbox}/{uid}/unarchive: it moves a
// message out of Archive into INBOX. Any other source mailbox is a 400.
func (h *MailHandler) UnarchiveMessage(w http.ResponseWriter, r *http.Request) {
	h.archiveOrUnarchive(w, r, false)
}

func (h *MailHandler) archiveOrUnarchive(w http.ResponseWriter, r *http.Request, archive bool) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, err := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)
	if err != nil {
		http.Error(w, "Invalid UID", http.StatusBadRequest)
		return
	}

	_, realMailbox, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}

	dest, flash := archiveMailbox, flashArchived
	if archive {
		if realMailbox == archiveMailbox {
			http.Error(w, "Already archived", http.StatusBadRequest)
			return
		}
		if err := h.ensureArchive(userID); err != nil {
			h.logger.Warn("web: archive failed to prepare Archive", "mailbox", mailbox, "uid", uid, "user", userID, "error", err)
			http.Error(w, "Archive failed", http.StatusInternalServerError)
			return
		}
	} else {
		if realMailbox != archiveMailbox {
			http.Error(w, "Not in Archive", http.StatusBadRequest)
			return
		}
		dest, flash = "INBOX", flashUnarchived
	}

	if err := h.mailboxes.MoveMessage(userID, realMailbox, uint32(uid), dest); err != nil {
		h.logger.Warn("web: archive move failed", "mailbox", realMailbox, "dest", dest, "uid", uid, "user", userID, "error", err)
		http.Error(w, "Move failed", http.StatusInternalServerError)
		return
	}

	h.logger.Info("web: message moved", "src", realMailbox, "dest", dest, "uid", uid, "user", userID)
	w.Header().Set("HX-Redirect", mailboxRedirect(mailbox, flash))
	w.WriteHeader(http.StatusOK)
}

// messageTagRequest is the JSON body for the UpdateMessageTags endpoint.
type messageTagRequest struct {
	Action string   `json:"action"`
	Tags   []string `json:"tags"`
}

// messageTagListResponse is the JSON body returned by the UpdateMessageTags endpoint.
type messageTagListResponse struct {
	Tags []string `json:"tags"`
}

// UpdateMessageTags handles POST /mail/{mailbox}/{uid}/tags.
// It adds or removes tags on a single message and updates Pebble, SQLite,
// and Bleve. New tag names are auto-created in the TagStore on "add".
func (h *MailHandler) UpdateMessageTags(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, err := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)
	if err != nil {
		http.Error(w, "Invalid UID", http.StatusBadRequest)
		return
	}

	var req messageTagRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON body", http.StatusBadRequest)
		return
	}

	if req.Action != "add" && req.Action != "remove" {
		http.Error(w, `action must be "add" or "remove"`, http.StatusBadRequest)
		return
	}

	if len(req.Tags) == 0 {
		http.Error(w, "tags must not be empty", http.StatusBadRequest)
		return
	}

	// Fold typed names ("Bob", "My Tag") into stored form, then validate.
	tags, err := normaliseTagInputs(req.Tags)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Tags = tags

	// Resolve mailbox message to get the mail GUID.
	msg, realMailbox, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}
	mailGUID := msg.MailGuid

	// Load the MailMeta from Pebble.
	meta := h.loadMailMeta(userID, mailGUID)
	if meta == nil {
		http.Error(w, "Message metadata not found", http.StatusInternalServerError)
		return
	}

	switch req.Action {
	case "add":
		// Enforce per-user distinct tag limit for new tag names.
		if h.mailboxes != nil {
			currentDistinct, err := h.mailboxes.CountUserDistinctTags(userID)
			if err != nil {
				h.logger.Warn("web: counting user tags failed", "user", userID, "error", err)
			} else {
				// Count how many of the requested tags are new (not yet used by this user).
				newTagCount := 0
				for _, name := range req.Tags {
					found := false
					for _, existing := range meta.Tags {
						if existing == name {
							found = true
							break
						}
					}
					if !found {
						newTagCount++
					}
				}
				if currentDistinct+newTagCount > store.MaxTagsPerUser {
					http.Error(w, fmt.Sprintf("adding these tags would exceed the per-user limit of %d distinct tags", store.MaxTagsPerUser), http.StatusUnprocessableEntity)
					return
				}
			}
		}

		if err := store.AddTags(meta, req.Tags); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}

		// Auto-create tag definitions for any new names.
		if h.tags != nil {
			for _, name := range req.Tags {
				if _, err := h.tags.GetTag(userID, name); err != nil {
					// Tag does not exist yet — create it. Ignore error if it was
					// created concurrently between the check and the create.
					if _, cerr := h.tags.CreateTag(userID, name); cerr != nil {
						h.logger.Warn("web: auto-creating tag", "tag", name, "user", userID, "error", cerr)
					}
				}
			}
		}

	case "remove":
		if err := store.RemoveTags(meta, req.Tags); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	}

	if err := h.persistMessageTags(userID, realMailbox, uint32(uid), msg.MailGuid, msg, meta); err != nil {
		http.Error(w, "Failed to update message", http.StatusInternalServerError)
		return
	}

	h.logger.Info("web: message tags updated", "action", req.Action, "mailbox", mailbox, "uid", uid, "user", userID, "tag_count", len(req.Tags))

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(messageTagListResponse{Tags: meta.Tags}); err != nil {
		h.logger.Warn("web: encoding tag response", "error", err)
	}
}

// persistMessageTags writes meta, whose tags the caller has already changed,
// to every place that holds them. The MailMeta write is the source of truth
// and its failure is returned; the MailboxMessage tag cache, the SQLite index
// and the Bleve index are derived, so their failures are logged and the call
// still succeeds. Nothing here is atomic across the steps. guid is the one the
// record was read by (the message's MailGuid) and names every key written: a
// record whose own Guid is empty is written back under it, and one whose Guid
// names another message is refused before anything is written.
func (h *MailHandler) persistMessageTags(userID, mailbox string, uid uint32, guid string, msg *bongov1.MailboxMessage, meta *bongov1.MailMeta) error {
	if guid == "" {
		return errors.New("persisting tags: message has no mail guid")
	}
	if meta.Guid != "" && meta.Guid != guid {
		return errors.New("persisting tags: mail meta guid does not match the message")
	}
	metaBytes, err := proto.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshaling mail meta: %w", err)
	}
	if err := h.applier.ApplyCommand(&bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   []byte(fmt.Sprintf("/user/%s/mail/%s", userID, guid)),
		Value: metaBytes,
	}, 5*time.Second); err != nil {
		h.logger.Error("web: applying mail meta tag update", "error", err, "user", userID, "uid", uid)
		return fmt.Errorf("applying mail meta tag update: %w", err)
	}

	// The MailboxMessage tags are a cache of MailMeta, so a failure here is
	// not fatal.
	msg.Tags = meta.Tags
	if msgBytes, merr := proto.Marshal(msg); merr != nil {
		h.logger.Error("web: marshaling mailbox message", "error", merr)
	} else if err := h.applier.ApplyCommand(&bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   []byte(fmt.Sprintf("/user/%s/mailbox/%s/msg/%010d", userID, mailbox, uid)),
		Value: msgBytes,
	}, 5*time.Second); err != nil {
		h.logger.Warn("web: updating mailbox message tags", "error", err)
	}

	if h.metadata != nil {
		if err := h.metadata.IndexMailTags(userID, guid, meta.Tags); err != nil {
			h.logger.Warn("web: indexing mail tags in SQLite", "error", err)
		}
	}
	h.reindexTaggedMail(userID, guid, meta)
	return nil
}

// AddMessageTags adds already-normalised tag names to one stored message
// through the same path as web tagging: the per-message cap applies, new names
// get a tag definition, and the tags reach MailMeta, the mailbox cache and
// both indexes. The per-user cap is the caller's to check.
func (h *MailHandler) AddMessageTags(userID, mailbox string, uid uint32, tags []string) error {
	msg, err := h.mailboxes.GetMessage(userID, mailbox, uid)
	if err != nil {
		return fmt.Errorf("add tags: %w", err)
	}
	meta := h.loadMailMeta(userID, msg.MailGuid)
	if meta == nil {
		return fmt.Errorf("add tags: mail meta for uid %d: %w", uid, store.ErrNotFound)
	}
	if err := store.AddTags(meta, tags); err != nil {
		return fmt.Errorf("add tags: %w", err)
	}
	if h.tags != nil {
		for _, name := range tags {
			if _, err := h.tags.GetTag(userID, name); err != nil {
				if _, cerr := h.tags.CreateTag(userID, name); cerr != nil {
					h.logger.Warn("web: auto-creating tag", "user", userID, "error", cerr)
				}
			}
		}
	}
	return h.persistMessageTags(userID, mailbox, uid, msg.MailGuid, msg, meta)
}

// reindexTaggedMail re-indexes a message whose tags changed. Bleve's Index
// replaces a document and the index stores no body text, so the body is read
// from the blob (one read, one MIME parse) and indexed again with the new
// tags; a bulk tag change therefore costs one blob read and parse per message
// in the request. The FSM's index worker re-indexes the same MailMeta write
// from the same blob, so this is a second write of the same document.
//
// A blob that cannot be read skips the write and logs: indexing an empty body
// would blank a good document, and the worker re-indexes from the MailMeta
// write that already landed.
func (h *MailHandler) reindexTaggedMail(userID, guid string, meta *bongov1.MailMeta) {
	if h.search == nil {
		return
	}
	content, err := store.MailIndexContent(h.blobs, meta)
	if err != nil && !errors.Is(err, store.ErrMailNoRawMessage) && !errors.Is(err, store.ErrMailUnparseable) {
		h.logger.Warn("web: skipping bleve re-index after tag update, message body unreadable",
			"user", userID, "guid", guid, "error", err)
		return
	}
	// No raw message, or one that will never parse, has no body to carry:
	// index it by subject and correspondents as delivery does.
	if err := h.search.IndexMail(
		userID, guid,
		meta.Subject, meta.From, meta.To,
		content.Body,
		meta.ReceivedAt,
		len(meta.Attachments) > 0,
		meta.Tags,
		float64(meta.SpamScore),
	); err != nil {
		h.logger.Warn("web: re-indexing mail in bleve after tag update", "user", userID, "guid", guid, "error", err)
	}
}

// bulkTagMessageID identifies a single message in a bulk tag request.
type bulkTagMessageID struct {
	Mailbox string `json:"mailbox"`
	UID     uint32 `json:"uid"`
}

// bulkTagRequest is the JSON body for the BulkTagAction endpoint.
type bulkTagRequest struct {
	Action     string             `json:"action"`
	Tags       []string           `json:"tags"`
	MessageIDs []bulkTagMessageID `json:"message_ids"`
}

// bulkTagResponse is the JSON body returned by BulkTagAction.
type bulkTagResponse struct {
	Updated int      `json:"updated"`
	Failed  int      `json:"failed"`
	Errors  []string `json:"errors,omitempty"`
}

// BulkTagAction handles POST /mail/bulk/tags.
// It adds or removes tags on a set of messages identified by mailbox+uid pairs.
// New tag names are auto-created in the TagStore on "add".
func (h *MailHandler) BulkTagAction(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())

	var req bulkTagRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON body", http.StatusBadRequest)
		return
	}

	if req.Action != "add" && req.Action != "remove" {
		http.Error(w, `action must be "add" or "remove"`, http.StatusBadRequest)
		return
	}

	if len(req.Tags) == 0 {
		http.Error(w, "tags must not be empty", http.StatusBadRequest)
		return
	}

	if len(req.MessageIDs) == 0 {
		http.Error(w, "message_ids must not be empty", http.StatusBadRequest)
		return
	}

	// Fold typed names ("Bob", "My Tag") into stored form, then validate.
	tags, err := normaliseTagInputs(req.Tags)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Tags = tags

	// Auto-create tag definitions once before the loop (add only).
	if req.Action == "add" && h.tags != nil {
		for _, name := range req.Tags {
			if _, err := h.tags.GetTag(userID, name); err != nil {
				if _, cerr := h.tags.CreateTag(userID, name); cerr != nil {
					h.logger.Warn("web: auto-creating tag in bulk", "tag", name, "user", userID, "error", cerr)
				}
			}
		}
	}

	var updated, failed int
	var errs []string

	for _, msgID := range req.MessageIDs {
		mailbox := msgID.Mailbox
		uid := msgID.UID

		msg, err := h.mailboxes.GetMessage(userID, mailbox, uid)
		if err != nil {
			failed++
			errs = append(errs, fmt.Sprintf("%s/%d: message not found", mailbox, uid))
			continue
		}
		mailGUID := msg.MailGuid

		meta := h.loadMailMeta(userID, mailGUID)
		if meta == nil {
			failed++
			errs = append(errs, fmt.Sprintf("%s/%d: metadata not found", mailbox, uid))
			continue
		}

		switch req.Action {
		case "add":
			if err := store.AddTags(meta, req.Tags); err != nil {
				failed++
				errs = append(errs, fmt.Sprintf("%s/%d: %s", mailbox, uid, err.Error()))
				continue
			}
		case "remove":
			if err := store.RemoveTags(meta, req.Tags); err != nil {
				failed++
				errs = append(errs, fmt.Sprintf("%s/%d: %s", mailbox, uid, err.Error()))
				continue
			}
		}

		if err := h.persistMessageTags(userID, mailbox, uid, msg.MailGuid, msg, meta); err != nil {
			failed++
			errs = append(errs, fmt.Sprintf("%s/%d: store error", mailbox, uid))
			continue
		}

		updated++
	}

	h.logger.Info("web: bulk tag action", "action", req.Action, "tag_count", len(req.Tags), "user", userID, "updated", updated, "failed", failed)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(bulkTagResponse{Updated: updated, Failed: failed, Errors: errs}); err != nil {
		h.logger.Warn("web: encoding bulk tag response", "error", err)
	}
}

// DeleteMessage marks a message as deleted and expunges.
func (h *MailHandler) DeleteMessage(w http.ResponseWriter, r *http.Request) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, _ := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)

	// A missing message is not found, and so is one under a list mailbox
	// that names no message (a virtual mailbox, or a tag view's "tag:<name>"
	// when no folder has that name; see resolveMessage).
	_, realMailbox, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}

	flash := flashMessageTrashed
	if realMailbox == trashMailbox {
		// Already in Trash: remove permanently.
		if err := h.mailboxes.AddFlags(userID, realMailbox, uint32(uid), store.FlagDeleted); err != nil {
			http.Error(w, "failed to mark message deleted", http.StatusInternalServerError)
			return
		}
		if _, err := h.mailboxes.Expunge(userID, realMailbox); err != nil {
			http.Error(w, "failed to delete message", http.StatusInternalServerError)
			return
		}
		flash = flashMessageDeleted
		h.logger.Info("web: message permanently deleted", "mailbox", realMailbox, "uid", uid, "user", userID)
	} else {
		// Move to Trash instead of permanently deleting.
		if err := h.ensureTrash(userID); err != nil {
			http.Error(w, "failed to prepare Trash", http.StatusInternalServerError)
			return
		}
		if err := h.mailboxes.MoveMessage(userID, realMailbox, uint32(uid), trashMailbox); err != nil {
			http.Error(w, "failed to move message to Trash", http.StatusInternalServerError)
			return
		}
		h.logger.Info("web: message moved to Trash", "mailbox", realMailbox, "uid", uid, "user", userID)
	}

	w.Header().Set("HX-Redirect", mailboxRedirect(mailbox, flash))
	w.WriteHeader(http.StatusOK)
}

// remoteImgRe matches <img ...> tags whose src attribute begins with http:// or https://.
// It deliberately does not match src="cid:..." or src="data:..." values.
var remoteImgRe = regexp.MustCompile(`(?i)<img([^>]*?)src\s*=\s*["'](https?://[^"'>\s]*)["']([^>]*)>`)

// blockRemoteImages replaces remote <img> tags with placeholder divs and
// returns the modified HTML together with a bool indicating whether any
// remote images were found. Images whose src begins with "cid:" or "data:"
// are left untouched.
func blockRemoteImages(html string) (string, bool) {
	blocked := false
	result := remoteImgRe.ReplaceAllStringFunc(html, func(match string) string {
		sub := remoteImgRe.FindStringSubmatch(match)
		if len(sub) < 3 {
			return match
		}
		originalURL := sub[2]
		blocked = true
		return fmt.Sprintf(
			`<div class="blocked-image" data-src="%s">[Remote image blocked]</div>`,
			strings.ReplaceAll(originalURL, `"`, `&quot;`),
		)
	})
	return result, blocked
}

// styleBlockRe matches <style>...</style> blocks in HTML.
var styleBlockRe = regexp.MustCompile(`(?is)<style[^>]*>(.*?)</style>`)

// cssRuleRe matches simple CSS rules: selector { declarations }.
var cssRuleRe = regexp.MustCompile(`([^{]+)\{([^}]+)\}`)

const (
	// maxStyleSelectors bounds the selectors taken from a message's style sheets,
	// and maxInlinedStyle the bytes that all of them together may add to it.
	// Newsletters stay well below both; past either the message shows unstyled.
	maxStyleSelectors = 2000
	maxInlinedStyle   = 4 << 20
)

// styleRules holds the declarations of simple selectors, in the order found.
type styleRules struct {
	declarations []string
	bySelector   map[string][]int // "p", ".class" or "#id" to declarations
}

func (r *styleRules) add(selector, declarations string) {
	if !strings.HasPrefix(selector, ".") && !strings.HasPrefix(selector, "#") {
		selector = strings.ToLower(selector)
	}
	r.bySelector[selector] = append(r.bySelector[selector], len(r.declarations))
	r.declarations = append(r.declarations, declarations)
}

// apply adds the declarations of every rule that matches t to its style
// attribute, the last rule first and the tag's own style after them. It returns
// what is left of room, in bytes: zero as soon as a rule does not fit, after
// which there is nothing more to match.
func (r *styleRules) apply(t *html.Token, room int) int {
	matched := slices.Clone(r.bySelector[t.Data])
	style := -1
	for i, a := range t.Attr {
		switch a.Key {
		case "class":
			for c := range strings.FieldsSeq(a.Val) {
				if len(matched) > maxStyleSelectors {
					break
				}
				matched = append(matched, r.bySelector["."+c]...)
			}
		case "id":
			matched = append(matched, r.bySelector["#"+a.Val]...)
		case "style":
			style = i
		}
	}
	if len(matched) == 0 {
		return room
	}
	slices.Sort(matched)
	var b strings.Builder
	for _, i := range slices.Backward(slices.Compact(matched)) {
		d := strings.TrimSuffix(r.declarations[i], ";")
		if len(d)+2 > room {
			room = 0
			break
		}
		room -= len(d) + 2
		b.WriteString(d + "; ")
	}
	if style >= 0 {
		b.WriteString(t.Attr[style].Val)
		t.Attr[style].Val = b.String()
	} else {
		t.Attr = append(t.Attr, html.Attribute{Key: "style", Val: strings.TrimSpace(b.String())})
	}
	return room
}

// inlineStyleBlocks applies the rules of <style> blocks as inline style
// attributes on matching elements, and removes the <style> blocks. It rewrites
// the tags one by one and builds no tree: an HTML tree can be far larger than
// its source, and anyone can send the source. The caller sanitises the result.
func inlineStyleBlocks(htmlStr string) string {
	rules := styleRules{bySelector: map[string][]int{}}
	for _, m := range styleBlockRe.FindAllStringSubmatch(htmlStr, -1) {
		for _, rm := range cssRuleRe.FindAllStringSubmatch(m[1], -1) {
			sel, decl := strings.TrimSpace(rm[1]), strings.TrimSpace(rm[2])
			// Only simple selectors are handled: element, .class, #id. Skip
			// pseudo-classes, combinators, media queries and the like.
			if strings.ContainsAny(sel, ":@+~>[]") {
				continue
			}
			for one := range strings.SplitSeq(sel, ",") {
				if one = strings.TrimSpace(one); one != "" && len(rules.declarations) < maxStyleSelectors {
					rules.add(one, decl)
				}
			}
		}
	}
	htmlStr = styleBlockRe.ReplaceAllString(htmlStr, "")
	if len(rules.declarations) == 0 {
		return htmlStr
	}

	var out strings.Builder
	room := maxInlinedStyle
	z := html.NewTokenizer(strings.NewReader(htmlStr))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return out.String()
		}
		// Raw is only valid until Token is called.
		raw := string(z.Raw())
		if room > 0 && (tt == html.StartTagToken || tt == html.SelfClosingTagToken) {
			t := z.Token()
			if left := rules.apply(&t, room); left != room {
				room = left
				raw = t.String()
			}
		}
		out.WriteString(raw)
	}
}

// decodeMailbox URL-decodes a mailbox name from a chi URL parameter.
// Sidebar links encode '/' as %2F so nested mailboxes like INBOX/Important
// are routed as a single path segment.
// mailboxRedirect returns the URL of a mailbox with a flash message. The name
// is path-escaped so a folder such as "INBOX/Important" stays one segment;
// unescaped, the router reads "Important" as a message UID.
func mailboxRedirect(mailbox string, flash ...flashKey) string {
	return withFlash("/mail/"+url.PathEscape(mailbox), flash...)
}

func decodeMailbox(encoded string) string {
	if decoded, err := url.PathUnescape(encoded); err == nil {
		return decoded
	}
	return encoded
}

// resolveMessage returns the mailbox message and the mailbox it lives in. A
// virtual mailbox (unread, starred, all-mail) names no message: it spans every
// folder and UIDs are only unique within one, so a UID there could mean
// several messages. Its rows name their real mailbox instead, and a request
// that still names the virtual one is not found rather than guessed at. A tag
// view's list mailbox, "tag:<name>", gets no such branch: it is looked up as a
// folder, because a folder may really have that name, and is otherwise not
// found. Tag view rows name their real mailbox too.
func (h *MailHandler) resolveMessage(userID, mailbox string, uid uint32) (*bongov1.MailboxMessage, string, error) {
	if store.VirtualMailboxes[mailbox] {
		return nil, "", fmt.Errorf("message uid %d in virtual mailbox %s: %w", uid, mailbox, store.ErrNotFound)
	}
	msg, err := h.mailboxes.GetMessage(userID, mailbox, uid)
	return msg, mailbox, err
}

// ownedBlob describes how a user's message references a blob hash.
type ownedBlob struct {
	meta  *bongov1.MailMeta
	raw   bool // the hash is the message's RawMessage (the skeleton when split)
	split bool // the referencing message is a split (de-MIME'd) record
}

// findOwnedBlob returns how the user's mail references the given blob hash, or
// nil when no message of theirs does. Used to authorize blob downloads: blobs
// are shared/deduplicated across users, so ownership must be proven per
// request rather than trusting the hash. A non-split reference is preferred
// over a split one, since the same hash may be referenced by several messages.
func (h *MailHandler) findOwnedBlob(userID, hash string) *ownedBlob {
	iter, err := h.pebble.PrefixScan([]byte(fmt.Sprintf("/user/%s/mail/", userID)))
	if err != nil {
		return nil
	}
	defer iter.Close()

	var found *ownedBlob
	for iter.Next() {
		val, err := iter.Value()
		if err != nil {
			continue
		}
		var meta bongov1.MailMeta
		if err := proto.Unmarshal(val, &meta); err != nil {
			continue
		}
		isRaw := meta.RawMessage != nil && meta.RawMessage.Hash == hash
		isAtt := false
		for _, att := range meta.Attachments {
			if att.Hash == hash {
				isAtt = true
				break
			}
		}
		if !isRaw && !isAtt {
			continue
		}
		cand := &ownedBlob{meta: &meta, raw: isRaw, split: len(meta.Layout) > 0}
		if !cand.split {
			return cand
		}
		if found == nil {
			found = cand
		}
	}
	return found
}

// countListMessages totals the unread and all messages in a candidate list. It
// runs on the raw list so the header counts messages, not thread-collapsed rows
// or the rows of one page.
func countListMessages(msgs []*bongov1.MailboxMessage) templates.ListCounts {
	counts := templates.ListCounts{Total: len(msgs)}
	for _, m := range msgs {
		if m.GetFlags()&store.FlagSeen == 0 {
			counts.Unread++
		}
	}
	return counts
}

// pageSummaries builds the summaries for msgs, clamps page into range and
// returns that page with previews filled from the index. Both list views share
// it so neither can skip the preview step.
func (h *MailHandler) pageSummaries(userID string, msgs []*bongov1.MailboxMessage, realMailboxes []string, page, perPage int) ([]templates.MessageSummary, int, int) {
	all := h.buildMessageSummaries(userID, msgs, realMailboxes)
	totalPages := (len(all) + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	summaries := paginateMessageSummaries(all, (page-1)*perPage, perPage)
	h.fillPreviews(userID, summaries)
	return summaries, page, totalPages
}

// fillPreviews copies the stored preview and attachment flag from the user's
// SQLite index onto one page of summaries. It never reads message blobs; rows
// without a computed preview are left blank until the backfill reaches them.
func (h *MailHandler) fillPreviews(userID string, summaries []templates.MessageSummary) {
	if h.metadata == nil || len(summaries) == 0 {
		return
	}
	guids := make([]string, 0, len(summaries))
	for _, s := range summaries {
		guids = append(guids, s.MailGUID)
	}
	rows, err := h.metadata.MailPreviews(userID, guids)
	if err != nil {
		h.logger.Debug("mail list: previews unavailable", "user", userID, "error", err)
		return
	}
	for i := range summaries {
		if r, ok := rows[summaries[i].MailGUID]; ok {
			summaries[i].Preview = r.Preview
			summaries[i].HasAttachments = r.HasAttachments
		}
	}
}

func (h *MailHandler) loadMailMeta(userID, guid string) *bongov1.MailMeta {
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

func (h *MailHandler) loadMailboxInfos(userID, selected string) []templates.MailboxInfo {
	return LoadMailboxInfos(h.mailboxes, userID, selected)
}

func (h *MailHandler) loadSidebarTags(userID, selected string) []templates.SidebarTagInfo {
	return LoadSidebarTags(h.tags, userID, selected)
}

// backfillThreadingFields parses In-Reply-To, References, and Cc from the raw
// blob and updates the Pebble key via Raft. This handles messages stored before
// threading metadata was recorded.
func (h *MailHandler) backfillThreadingFields(userID, guid string, meta *bongov1.MailMeta) {
	if h.applier == nil {
		return
	}

	rawMsg, err := store.RawMessageBytes(h.blobs, meta)
	if err != nil {
		return
	}

	env, _, err := mimesafe.ReadEnvelope(rawMsg)
	if err != nil {
		return
	}

	irt := env.GetHeader("In-Reply-To")
	refs := env.GetHeader("References")
	if irt == "" && refs == "" {
		return
	}

	meta.InReplyTo = irt
	meta.References = refs

	// Also backfill Cc if missing.
	if len(meta.Cc) == 0 {
		meta.Cc = store.EnvelopeAddresses(env, "Cc")
	}

	metaBytes, err := proto.Marshal(meta)
	if err != nil {
		return
	}

	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   []byte(fmt.Sprintf("/user/%s/mail/%s", userID, guid)),
		Value: metaBytes,
	}
	if err := h.applier.ApplyCommand(cmd, 5*time.Second); err != nil {
		h.logger.Warn("web: failed to backfill message references", "user", userID, "guid", guid, "error", err)
	}
}

// MarkSpam moves a message to Junk, updates spam score to 1.0, and trains Bayes.
func (h *MailHandler) MarkSpam(w http.ResponseWriter, r *http.Request) {
	h.setSpamStatus(w, r, true)
}

// MarkNotSpam moves a message to INBOX, updates spam score to 0.0, and trains Bayes.
func (h *MailHandler) MarkNotSpam(w http.ResponseWriter, r *http.Request) {
	h.setSpamStatus(w, r, false)
}

// setSpamStatus moves a message to the spam-appropriate mailbox, updates its
// spam score, and trains the Bayes filter.
func (h *MailHandler) setSpamStatus(w http.ResponseWriter, r *http.Request, isSpam bool) {
	userID, _ := middleware.UserFromContext(r.Context())
	mailbox := decodeMailbox(chi.URLParam(r, "mailbox"))
	uid, _ := strconv.ParseUint(chi.URLParam(r, "uid"), 10, 32)

	target, score, action, flash := "INBOX", float32(0.0), "marked as not spam", []flashKey{flashMarkedNotSpam}
	if isSpam {
		target, score, action, flash = "Junk", 1.0, "marked as spam", []flashKey{flashMarkedSpam}
	}

	// Get the mail GUID from the mailbox message.
	msg, realMailbox, err := h.resolveMessage(userID, mailbox, uint32(uid))
	if err != nil {
		http.Error(w, "Message not found", http.StatusNotFound)
		return
	}

	if realMailbox != target {
		if err := h.mailboxes.MoveMessage(userID, realMailbox, uint32(uid), target); err != nil {
			http.Error(w, "Move failed", http.StatusInternalServerError)
			return
		}
	}

	if h.applier != nil {
		if err := antispam.UpdateSpamScore(h.pebble, h.applier, userID, msg.MailGuid, score); err != nil {
			h.logger.Warn("web: failed to update spam score", "mailbox", mailbox, "uid", uid, "user", userID, "error", err)
		}
	}

	// The move, the score update and training are separate Raft commands and
	// are not atomic. If training fails the message has already moved and
	// carries its new score; the request fails so the user can retry, and the
	// retry skips the move (realMailbox == target) and applies training once,
	// because training is a single idempotent command.
	if h.spam != nil {
		out, err := h.spam.Report(r.Context(), userID, msg.MailGuid, isSpam)
		switch {
		case err != nil:
			h.logger.Error("web: bayes training failed", "user", userID, "guid", msg.MailGuid, "spam", isSpam, "error", err)
			http.Error(w, "Training failed", http.StatusInternalServerError)
			return
		case out == antispam.OutcomeRateLimited:
			h.logger.Warn("web: bayes training rate limit reached, skipping training", "user", userID, "mailbox", mailbox, "uid", uid)
			flash = append(flash, flashTrainingSkipped)
		}
	}

	h.logger.Info("web: "+action, "mailbox", mailbox, "uid", uid, "user", userID)

	w.Header().Set("HX-Redirect", mailboxRedirect(mailbox, flash...))
	w.WriteHeader(http.StatusOK)
}
