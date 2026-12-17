package cluster

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"

	"github.com/bongo-project/bongo/internal/store"
)

// rebuildDerivedIndexes scans all Pebble keys and rebuilds SQLite and Bleve indexes.
// Called after Restore() to ensure derived indexes are consistent with the primary store.
func rebuildDerivedIndexes(ps *store.PebbleStore, blobs *store.BlobStore, metadata *store.MetadataManager, search SearchIndexer, logger *slog.Logger) error {
	// Rebuild user profiles into system.db.
	profileCount, err := rebuildProfiles(ps, metadata, search, logger)
	if err != nil {
		return err
	}

	// Rebuild mail indexes, and the contact and event documents that share
	// the per-user Bleve index.
	counts, err := rebuildMail(ps, blobs, metadata, search, logger)
	if err != nil {
		return err
	}

	// The per-user indexes now hold everything the current mapping needs. A
	// crash before this point leaves the mapping stale, so the next start
	// resets and rebuilds again.
	if mm, ok := search.(mappingManager); ok && search != nil && mm.MappingStale() {
		if err := mm.MarkMappingCurrent(); err != nil {
			return fmt.Errorf("recording search mapping version: %w", err)
		}
	}

	logger.Info("fsm: derived indexes rebuilt", "profiles", profileCount, "mails", counts.mails,
		"contacts", counts.contacts, "events", counts.events)
	return nil
}

// mappingManager is implemented by a search index whose per-user mapping is
// versioned (store.SearchManager). Test indexers need not implement it.
type mappingManager interface {
	MappingVersion() int
	MappingStale() bool
	ResetUserIndexes() error
	MarkMappingCurrent() error
}

// contactEventIndexer is the Bleve-only re-index of contacts and events, which
// the rebuild needs after a reset because only the stores write those
// documents.
type contactEventIndexer interface {
	IndexContact(userID, guid, displayName, email, phone, company string) error
	IndexEvent(userID, guid, title, description, location string, startTime, endTime int64) error
}

// rebuildCounts is what one rebuild pass indexed.
type rebuildCounts struct {
	mails, contacts, events int
}

const (
	rebuildProgressEvery    = 10 * time.Second
	rebuildProgressMessages = 10000
)

// forEachProfile calls fn for every parseable /user/{id}/profile record.
// Unreadable or unparseable records are logged and skipped.
func forEachProfile(ps *store.PebbleStore, logger *slog.Logger, fn func(userID string, profile *bongov1.UserProfile)) error {
	iter, err := ps.PrefixScan([]byte("/user/"))
	if err != nil {
		return err
	}
	defer iter.Close()

	for iter.Next() {
		key := string(iter.Key())
		// Exactly /user/{id}/profile, as in runDerivedIndexes. A suffix match
		// would also take /user/{id}/tag/profile and
		// /user/{id}/bayes/{cat}/profile and index them as the user's profile.
		parts := strings.SplitN(key, "/", 5)
		if len(parts) != 4 || parts[3] != "profile" {
			continue
		}

		val, err := iter.Value()
		if err != nil {
			logger.Warn("fsm rebuild: error reading profile value", "key", key, "error", err)
			continue
		}

		userID := parts[2]

		var profile bongov1.UserProfile
		if err := proto.Unmarshal(val, &profile); err != nil {
			logger.Warn("fsm rebuild: failed to parse UserProfile", "user", userID, "error", err)
			continue
		}
		fn(userID, &profile)
	}
	return nil
}

// profileEnabled is the users.enabled value derived from a Pebble profile. The
// profile is the source of truth, so a stale row can never re-enable an account.
func profileEnabled(profile *bongov1.UserProfile) int {
	if profile.Disabled {
		return 0
	}
	return 1
}

func rebuildProfiles(ps *store.PebbleStore, metadata *store.MetadataManager, search SearchIndexer, logger *slog.Logger) (int, error) {
	count := 0
	err := forEachProfile(ps, logger, func(userID string, profile *bongov1.UserProfile) {
		enabled := profileEnabled(profile)
		if metadata != nil && metadata.System != nil {
			_, err := metadata.System.DB().Exec(`
				INSERT INTO users (id, username, display_name, enabled, created_at, modified_at)
				VALUES (?, ?, ?, ?, unixepoch(), unixepoch())
				ON CONFLICT(id) DO UPDATE SET
					display_name = excluded.display_name,
				enabled = excluded.enabled,
					modified_at = unixepoch()
			`, userID, profile.Email, profile.DisplayName, enabled)
			if err != nil {
				logger.Warn("fsm rebuild: failed to update system.db user", "user", userID, "error", err)
			}
		}

		// Index in Bleve GAL.
		if search != nil {
			if err := search.IndexProfile(userID, profile.Email, profile.DisplayName); err != nil {
				logger.Warn("fsm rebuild: failed to index profile", "user", userID, "error", err)
			}
		}

		count++
	})
	return count, err
}

// ReconcileUserEnabled makes users.enabled in system.db agree with the Pebble
// profiles. FSM replay skips entries up to the persisted applied index, so a
// node that restarts without a snapshot would otherwise keep a stale
// enabled=1 row for an account disabled while the index was behind. It only
// UPDATEs existing rows (no inserts, no search work) and returns how many it
// changed. Call it before the Raft node starts so it cannot race FSM applies.
func ReconcileUserEnabled(ps *store.PebbleStore, metadata *store.MetadataManager, logger *slog.Logger) (int, error) {
	if metadata == nil || metadata.System == nil {
		return 0, nil
	}
	changed := 0
	err := forEachProfile(ps, logger, func(userID string, profile *bongov1.UserProfile) {
		enabled := profileEnabled(profile)
		res, err := metadata.System.DB().Exec(
			`UPDATE users SET enabled = ?, modified_at = unixepoch() WHERE id = ? AND enabled <> ?`,
			enabled, userID, enabled)
		if err != nil {
			logger.Warn("fsm reconcile: failed to update users.enabled", "user", userID, "error", err)
			return
		}
		if n, err := res.RowsAffected(); err == nil {
			changed += int(n)
		}
	})
	return changed, err
}

// mailBorrower is implemented by a search index that can lend one user's index
// to a background walk (store.SearchManager). rebuildMail uses it when
// available so a rebuild never holds more than one per-user index open and
// does not flush the live cache; other indexers are called per message.
type mailBorrower interface {
	BorrowMail(userID string) (*store.BorrowedMailIndex, func(), error)
}

// rebuildMailScope holds the per-user databases a rebuild has borrowed. The
// scan visits a user's mail keys together, so it switches on a change of user,
// releasing the previous user first: at most one SQLite database and one
// search index are pinned at any time, and every return path calls close.
type rebuildMailScope struct {
	metadata *store.MetadataManager
	borrower mailBorrower
	logger   *slog.Logger

	userID     string
	sqlite     *store.UserIndex
	releaseSQL func()
	// sqlTried is set once the current user's SQLite database has been looked
	// for, so a failed borrow is recorded once, not once per message.
	sqlTried   bool
	bleve      *store.BorrowedMailIndex
	releaseIdx func()

	// failed is the first index that could not be borrowed or flushed. The
	// whole-node rebuild logs it and goes on; a per-user catch-up returns it,
	// so the user stays unfinished and no clean-shutdown marker is written.
	failed error
}

func (sc *rebuildMailScope) fail(err error) {
	if sc.failed == nil {
		sc.failed = err
	}
}

func (sc *rebuildMailScope) close() {
	if sc.releaseSQL != nil {
		sc.releaseSQL()
	}
	if sc.bleve != nil {
		sc.flush()
	}
	if sc.releaseIdx != nil {
		sc.releaseIdx()
	}
	sc.sqlite, sc.releaseSQL, sc.bleve, sc.releaseIdx = nil, nil, nil, nil
	sc.sqlTried = false
}

// flush writes the current user's queued mail documents.
func (sc *rebuildMailScope) flush() {
	n := sc.bleve.Pending()
	if err := sc.bleve.Flush(); err != nil {
		sc.logger.Warn("fsm rebuild: failed to index mail in bleve", "user", sc.userID, "messages", n, "error", err)
		sc.fail(fmt.Errorf("flushing search index: %w", err))
	}
}

// use makes userID the current user, borrowing its databases.
func (sc *rebuildMailScope) use(userID string) (switched bool) {
	if sc.userID == userID {
		return false
	}
	sc.close()
	sc.userID = userID
	if sc.metadata != nil {
		// An existing database is borrowed up front, so stale rows in it are
		// found even when Pebble holds no mail for the user. A user without
		// one gets none here: contacts and events index through Bleve only,
		// and ensureSQLite creates the database on the first mail record.
		idx, release, err := sc.metadata.BorrowRead(userID)
		sc.sqlTried = err != nil
		if err != nil {
			sc.logger.Warn("fsm rebuild: failed to open user sqlite index", "user", userID, "error", err)
			sc.fail(fmt.Errorf("opening sqlite index: %w", err))
		} else {
			sc.sqlite, sc.releaseSQL = idx, release
		}
	}
	if sc.borrower != nil {
		idx, release, err := sc.borrower.BorrowMail(userID)
		if err != nil {
			sc.logger.Warn("fsm rebuild: failed to open user search index", "user", userID, "error", err)
			sc.fail(fmt.Errorf("opening search index: %w", err))
		} else {
			sc.bleve, sc.releaseIdx = idx, release
		}
	}
	return true
}

// ensureSQLite borrows the current user's SQLite database, creating it if
// need be, the first time a mail record needs it.
func (sc *rebuildMailScope) ensureSQLite() {
	if sc.sqlite != nil || sc.metadata == nil || sc.sqlTried {
		return
	}
	sc.sqlTried = true
	idx, release, err := sc.metadata.Borrow(sc.userID)
	if err != nil {
		sc.logger.Warn("fsm rebuild: failed to open user sqlite index", "user", sc.userID, "error", err)
		sc.fail(fmt.Errorf("opening sqlite index: %w", err))
		return
	}
	sc.sqlite, sc.releaseSQL = idx, release
}

// mailRebuilder indexes one mail into the current scope's SQLite and Bleve
// indexes. A whole-node rebuild (rebuildMail) and a per-user catch-up
// (rebuildUserMail) share it, so both write exactly what the live indexer
// writes.
type mailRebuilder struct {
	ps       *store.PebbleStore
	blobs    *store.BlobStore
	metadata *store.MetadataManager
	search   SearchIndexer
	logger   *slog.Logger
	scope    *rebuildMailScope

	// addrs is each user's addresses, looked up once per user rather than per
	// message. pebbleAddrs is read from Pebble on first use.
	addrs       map[string]map[string]bool
	pebbleAddrs map[string]map[string]bool
}

func newMailRebuilder(ps *store.PebbleStore, blobs *store.BlobStore, metadata *store.MetadataManager, search SearchIndexer, logger *slog.Logger) *mailRebuilder {
	scope := &rebuildMailScope{metadata: metadata, logger: logger}
	if b, ok := search.(mailBorrower); ok && search != nil {
		scope.borrower = b
	}
	return &mailRebuilder{
		ps: ps, blobs: blobs, metadata: metadata, search: search, logger: logger,
		scope: scope, addrs: make(map[string]map[string]bool),
	}
}

// userAddresses returns the addresses of userID.
func (r *mailRebuilder) userAddresses(userID string) map[string]bool {
	if mine, ok := r.addrs[userID]; ok {
		return mine
	}
	if r.pebbleAddrs == nil {
		r.pebbleAddrs = pebbleUserAddresses(r.ps, r.logger)
	}
	// The addresses table is not part of this rebuild, so it may lag the
	// Pebble records the scan already read.
	extra, err := r.metadata.UserAddresses(userID)
	if err != nil {
		r.logger.Warn("fsm rebuild: failed to read user addresses", "user", userID, "error", err)
	}
	mine := r.pebbleAddrs[userID]
	if mine == nil {
		mine = make(map[string]bool)
	}
	for a := range extra {
		mine[a] = true
	}
	r.addrs[userID] = mine
	return mine
}

// indexMail writes one mail to the current user's SQLite and Bleve indexes.
// The caller has made userID the scope's user.
func (r *mailRebuilder) indexMail(userID, guid string, meta *bongov1.MailMeta) {
	scope, logger := r.scope, r.logger
	// Index into per-user SQLite.
	scope.ensureSQLite()
	if scope.sqlite != nil {
		if err := scope.sqlite.IndexMail(guid, meta.Subject, meta.From, meta.ReceivedAt, meta.GetRawMessage().GetSize()); err != nil {
			logger.Warn("fsm rebuild: failed to index mail in sqlite", "user", userID, "guid", guid, "error", err)
		} else if err := fillMailHeaders(scope.sqlite, guid, meta, r.userAddresses(userID), false); err != nil {
			logger.Warn("fsm rebuild: failed to index mail headers", "user", userID, "guid", guid, "error", err)
		}
	}

	// Same content extraction as the live indexer, so a rebuilt index is
	// equivalent to one built incrementally. Without the body a restore
	// silently produced an index that could not answer body searches.
	var body string
	if r.metadata != nil || r.search != nil {
		var (
			preview string
			hasAtt  bool
			ok      bool
		)
		body, preview, hasAtt, ok = mailContent(r.blobs, meta, logger)
		if ok && scope.sqlite != nil {
			if err := scope.sqlite.SetMailPreview(guid, preview, hasAtt); err != nil {
				logger.Warn("fsm rebuild: failed to store mail preview", "user", userID, "guid", guid, "error", err)
			}
		}
	}

	// Index into Bleve.
	if r.search == nil {
		return
	}
	hasAttachment := len(meta.Attachments) > 0
	var err error
	switch {
	case scope.bleve != nil:
		// Batched: one Bleve write per DefaultBatchDocs messages, and
		// the rest when the scan moves to the next user.
		err = scope.bleve.QueueMail(guid, meta.Subject, meta.From, meta.To, body, meta.ReceivedAt, hasAttachment, meta.Tags)
	case scope.borrower == nil:
		err = r.search.IndexMail(userID, guid, meta.Subject, meta.From, meta.To, body, meta.ReceivedAt, hasAttachment, meta.Tags)
	default:
		err = fmt.Errorf("search index unavailable")
	}
	if err != nil {
		logger.Warn("fsm rebuild: failed to index mail in bleve", "user", userID, "guid", guid, "error", err)
	}
}

func rebuildMail(ps *store.PebbleStore, blobs *store.BlobStore, metadata *store.MetadataManager, search SearchIndexer, logger *slog.Logger) (rebuildCounts, error) {
	var counts rebuildCounts
	iter, err := ps.PrefixScan([]byte("/user/"))
	if err != nil {
		return counts, err
	}
	defer iter.Close()

	rb := newMailRebuilder(ps, blobs, metadata, search, logger)
	scope := rb.scope
	defer scope.close()

	started := time.Now()
	lastLog := started
	lastCount := 0
	users := 0
	progress := func() {
		logger.Info("fsm rebuild: progress", "users", users, "mails", counts.mails,
			"contacts", counts.contacts, "events", counts.events,
			"elapsed", time.Since(started).Round(time.Second).String())
		lastLog = time.Now()
		lastCount = counts.mails
	}
	for iter.Next() {
		key := string(iter.Key())
		parts := strings.SplitN(key, "/", 5) // ["", "user", "{id}", "mail", "{guid}"]
		if len(parts) < 5 {
			continue
		}
		userID := parts[2]
		guid := parts[4]
		switch parts[3] {
		case "mail":
		case "contact", "event":
			if search != nil {
				if scope.use(userID) {
					users++
				}
				rebuildContactEvent(scope, search, parts[3], userID, iter, logger, &counts)
			}
			continue
		default:
			continue
		}

		val, err := iter.Value()
		if err != nil {
			logger.Warn("fsm rebuild: error reading mail value", "key", key, "error", err)
			continue
		}

		var meta bongov1.MailMeta
		if err := proto.Unmarshal(val, &meta); err != nil {
			logger.Warn("fsm rebuild: failed to parse MailMeta", "user", userID, "guid", guid, "error", err)
			continue
		}

		if scope.use(userID) {
			users++
		}
		rb.indexMail(userID, guid, &meta)

		counts.mails++
		if counts.mails-lastCount >= rebuildProgressMessages || time.Since(lastLog) >= rebuildProgressEvery {
			progress()
		}
	}

	return counts, nil
}

// rebuildUserMail brings one user's mail in SQLite and Bleve into line with
// Pebble: every message Pebble holds is indexed again, and every indexed
// message Pebble no longer holds is removed. It is the per-user catch-up after
// the indexer queue overflowed (FSM.catchUpUser), so it reuses what
// rebuildMail does per message and touches no other user.
//
// Contacts and events are left alone: only their stores write those documents,
// and the FSM never queues them for indexing. A user whose profile is gone
// (deleted while waiting) is skipped, so nothing is recreated for them; their
// indexes are removed by the deletion itself.
//
// Messages are indexed first and the stale ones removed after, so a search
// during the catch-up is at worst missing the newest messages, never everything.
func rebuildUserMail(ps *store.PebbleStore, blobs *store.BlobStore, metadata *store.MetadataManager, search SearchIndexer, userID string, logger *slog.Logger) (indexed int, err error) {
	if !store.IsValidUserID(userID) {
		return 0, fmt.Errorf("invalid user id")
	}
	// An account deleted after this check can get an empty index directory
	// back from the borrow below; ReconcileOrphanUsers removes it.
	if _, err := ps.Get([]byte("/user/" + userID + "/profile")); errors.Is(err, store.ErrNotFound) {
		return 0, nil
	} else if err != nil {
		return 0, fmt.Errorf("checking profile: %w", err)
	}

	iter, err := ps.PrefixScan([]byte("/user/" + userID + "/mail/"))
	if err != nil {
		return 0, fmt.Errorf("scanning mail: %w", err)
	}
	defer iter.Close()

	rb := newMailRebuilder(ps, blobs, metadata, search, logger)
	scope := rb.scope
	defer scope.close()
	scope.use(userID)
	if scope.failed != nil {
		return 0, scope.failed
	}

	inPebble := make(map[string]bool)
	for iter.Next() {
		guid := strings.TrimPrefix(string(iter.Key()), "/user/"+userID+"/mail/")
		val, err := iter.Value()
		if err != nil {
			return indexed, fmt.Errorf("reading mail %s: %w", guid, err)
		}
		var meta bongov1.MailMeta
		if err := proto.Unmarshal(val, &meta); err != nil {
			logger.Warn("fsm catch-up: failed to parse MailMeta", "user", userID, "guid", guid, "error", err)
			continue
		}
		inPebble[guid] = true
		rb.indexMail(userID, guid, &meta)
		indexed++
	}
	if scope.bleve != nil {
		scope.flush()
	}
	if scope.failed != nil {
		return indexed, scope.failed
	}
	return indexed, removeStaleMail(scope, userID, inPebble, logger)
}

// removeStaleMail deletes from SQLite and Bleve the messages of the current
// scope user that are not in keep. SQLite's DeleteMail also clears the
// participants and tag rows.
func removeStaleMail(scope *rebuildMailScope, userID string, keep map[string]bool, logger *slog.Logger) error {
	var errs []error
	if scope.sqlite != nil {
		errs = append(errs, deleteStale("sqlite", scope.sqlite.MailGUIDs, scope.sqlite.DeleteMail, keep)...)
	}
	if scope.bleve != nil {
		errs = append(errs, deleteStale("bleve", scope.bleve.MailIDs, scope.bleve.Delete, keep)...)
	}
	if len(errs) > 0 {
		logger.Warn("fsm catch-up: removing stale mail failed", "user", userID, "errors", len(errs))
	}
	return errors.Join(errs...)
}

// deleteStale removes every id list returns that is not in keep, collecting
// the errors rather than stopping at the first.
func deleteStale(what string, list func() ([]string, error), del func(string) error, keep map[string]bool) []error {
	ids, err := list()
	var errs []error
	if err != nil {
		errs = append(errs, fmt.Errorf("listing %s mail: %w", what, err))
	}
	for _, id := range ids {
		if keep[id] {
			continue
		}
		if err := del(id); err != nil {
			errs = append(errs, fmt.Errorf("deleting stale mail from %s: %w", what, err))
		}
	}
	return errs
}

// rebuildContactEvent re-indexes one contact or event record into the user's
// Bleve index, with the fields ContactStore and EventStore index.
func rebuildContactEvent(scope *rebuildMailScope, search SearchIndexer, kind, userID string, iter store.Iterator, logger *slog.Logger, counts *rebuildCounts) {
	val, err := iter.Value()
	if err != nil {
		logger.Warn("fsm rebuild: error reading "+kind+" value", "user", userID, "error", err)
		return
	}
	switch kind {
	case "contact":
		var c bongov1.Contact
		if err := proto.Unmarshal(val, &c); err != nil {
			logger.Warn("fsm rebuild: failed to parse Contact", "user", userID, "error", err)
			return
		}
		switch {
		case scope.bleve != nil:
			err = scope.bleve.IndexContact(c.Guid, c.DisplayName, c.Email, c.Phone, c.Company)
		case scope.borrower == nil:
			ci, ok := search.(contactEventIndexer)
			if !ok {
				return
			}
			err = ci.IndexContact(userID, c.Guid, c.DisplayName, c.Email, c.Phone, c.Company)
		default:
			err = fmt.Errorf("search index unavailable")
		}
		if err != nil {
			logger.Warn("fsm rebuild: failed to index contact in bleve", "user", userID, "guid", c.Guid, "error", err)
			return
		}
		counts.contacts++
	case "event":
		var e bongov1.Event
		if err := proto.Unmarshal(val, &e); err != nil {
			logger.Warn("fsm rebuild: failed to parse Event", "user", userID, "error", err)
			return
		}
		switch {
		case scope.bleve != nil:
			err = scope.bleve.IndexEvent(e.Guid, e.Title, e.Description, e.Location, e.StartTime, e.EndTime)
		case scope.borrower == nil:
			ci, ok := search.(contactEventIndexer)
			if !ok {
				return
			}
			err = ci.IndexEvent(userID, e.Guid, e.Title, e.Description, e.Location, e.StartTime, e.EndTime)
		default:
			err = fmt.Errorf("search index unavailable")
		}
		if err != nil {
			logger.Warn("fsm rebuild: failed to index event in bleve", "user", userID, "guid", e.Guid, "error", err)
			return
		}
		counts.events++
	}
}

// pebbleUserAddresses groups the /system/address/ records by owning user. It
// is the source of truth that the derived addresses table mirrors.
func pebbleUserAddresses(ps *store.PebbleStore, logger *slog.Logger) map[string]map[string]bool {
	out := make(map[string]map[string]bool)
	const prefix = "/system/address/"
	iter, err := ps.PrefixScan([]byte(prefix))
	if err != nil {
		logger.Warn("fsm rebuild: scanning addresses failed", "error", err)
		return out
	}
	defer iter.Close()
	for iter.Next() {
		val, err := iter.Value()
		if err != nil {
			continue
		}
		var rec bongov1.AddressRecord
		if err := proto.Unmarshal(val, &rec); err != nil || rec.UserId == "" {
			continue
		}
		if out[rec.UserId] == nil {
			out[rec.UserId] = make(map[string]bool)
		}
		out[rec.UserId][store.NormaliseAddress(strings.TrimPrefix(string(iter.Key()), prefix))] = true
	}
	return out
}

// ReconcileOrphanUsers deletes users rows (and their aliases rows and GAL
// entries) whose /user/{id}/profile is absent from Pebble. Such a row blocks
// CheckAddressFree for an address no account owns. Only a definite not-found
// counts as absent: any other read error skips the row, because deleting on an
// I/O error would drop live accounts. Call it before the Raft node starts, on
// every node: replay or a snapshot restore re-creates any row whose profile
// has simply not been applied yet. Returns the number of users rows removed.
func ReconcileOrphanUsers(ps *store.PebbleStore, metadata *store.MetadataManager, search SearchIndexer, logger *slog.Logger) (int, error) {
	if metadata == nil || metadata.System == nil {
		return 0, nil
	}
	ids, err := metadata.System.ListUserIDs()
	if err != nil {
		return 0, fmt.Errorf("listing users: %w", err)
	}
	db := metadata.System.DB()
	removed := 0
	for _, id := range ids {
		if _, err := ps.Get([]byte("/user/" + id + "/profile")); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			logger.Warn("orphan users reconcile: profile check failed", "user", id, "error", err)
			continue
		}
		if _, err := db.Exec("DELETE FROM users WHERE id = ?", id); err != nil {
			logger.Warn("orphan users reconcile: deleting users row failed", "user", id, "error", err)
			continue
		}
		removed++
		if _, err := db.Exec("DELETE FROM aliases WHERE target_user_id = ?", id); err != nil {
			logger.Warn("orphan users reconcile: deleting aliases failed", "user", id, "error", err)
		}
		if search != nil {
			if err := search.DeleteProfile(id); err != nil {
				logger.Warn("orphan users reconcile: deleting GAL entry failed", "user", id, "error", err)
			}
		}
	}
	return removed, nil
}
