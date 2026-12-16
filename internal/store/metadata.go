package store

import (
	"container/list"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bongo-project/bongo/internal/observability"
)

// Document types for the storeobject table.
const (
	DocTypeMail    = 1
	DocTypeEvent   = 2
	DocTypeContact = 3
	DocTypeFolder  = 4
)

// StoreObject represents a row in a user's storeobject table.
type StoreObject struct {
	GUID           string
	UserID         string
	CollectionGUID string
	Type           int
	Flags          int
	Size           int64
	CreatedAt      time.Time
	ModifiedAt     time.Time
}

// UserIndex is a per-user SQLite database containing that user's metadata.
type UserIndex struct {
	db     *sql.DB
	userID string

	closeOnce sync.Once
	closeErr  error
}

// Settings for the SQLite files the manager opens, constants rather than
// configuration: nothing here is a trade a deployment should tune.
const (
	// sqliteNewFilePageSize is the page size of a database created by this
	// binary. SQLite's default of 4096 makes the schema alone (23 tables and
	// indexes, one page each) 92 KiB; 1024 makes it 27 KiB. A page size is
	// fixed when the file is created: an existing database keeps its own.
	sqliteNewFilePageSize = 1024
	// sqliteJournalSizeLimit is the size the WAL file is truncated to after a
	// checkpoint resets it, so one burst of writes does not leave a large file.
	sqliteJournalSizeLimit = 1 << 20
	// sqliteWALAutocheckpoint is the WAL length in pages at which a commit
	// checkpoints it (SQLite's default is 1000). journal_size_limit does not
	// bound the WAL while the database is open; this does, at about pages
	// times the page size, as long as no reader holds an old snapshot.
	sqliteWALAutocheckpoint = 200
	// sqliteCacheSizeKiB is the page cache of each connection, in KiB. It is
	// close to SQLite's default (2000 KiB), made explicit so that the worst
	// case is a figure in this file: max_open_user_dbs x one connection x
	// this. The cache lives in the driver's allocator, not the Go heap, so a
	// heap profile never shows it (docs/performance.md, "Memory budget").
	sqliteCacheSizeKiB = 2048
)

// initSQLiteFile gives a database that does not exist yet its page size and
// WAL mode. The driver applies DSN pragmas in lexicographic order, so
// journal_mode(WAL), which writes the file header and so fixes the page size,
// would always run before page_size. A short-lived connection sets them in the
// right order; every later open finds the file already configured.
func initSQLiteFile(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("opening sqlite %s: %w", path, err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return fmt.Errorf("opening sqlite %s: %w", path, err)
	}
	// One connection: the pragmas must run on the connection that creates the file.
	db.SetMaxOpenConns(1)
	for _, stmt := range []string{
		fmt.Sprintf("PRAGMA page_size=%d", sqliteNewFilePageSize),
		// FULL returns freed pages to the filesystem at commit, so deleting
		// mail does not leave a file at its high-water mark. It must be set
		// before the first table exists; an existing file keeps its mode
		// until VACUUM rewrites it (docs/storage.md).
		"PRAGMA auto_vacuum=FULL",
		"PRAGMA journal_mode=WAL",
	} {
		if _, err := db.Exec(stmt); err != nil {
			return errors.Join(fmt.Errorf("initialising sqlite %s: %w", path, err), db.Close())
		}
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("initialising sqlite %s: %w", path, err)
	}
	return nil
}

func openSQLiteDB(path string) (*sql.DB, error) {
	// WAL allows concurrent readers but still only one writer at a time, and
	// SQLite's default busy timeout is 0 -- a second writer fails immediately
	// with SQLITE_BUSY rather than waiting. Indexing runs on its own worker
	// (FSM.StartIndexer), so genuine concurrent writers exist, e.g. a
	// user-creation insert into system.db alongside the profile index write
	// for that same user. Waiting briefly is right for contention this short.
	//
	// Both pragmas go in the DSN, which the driver applies to every connection
	// it opens. busy_timeout is per connection and *sql.DB is a pool: setting
	// it once with db.Exec reached only the connection that ran the statement,
	// and the others still failed at once under contention.
	//
	// synchronous(NORMAL): these databases are derived indexes. In WAL mode
	// NORMAL may lose the last commits on power loss but never corrupts the
	// file, and a start after an unclean shutdown rebuilds them from Pebble
	// (cluster.DerivedIndexMarkerName). SQLite's default, FULL, made the single
	// index worker wait for an fsync on every commit.
	if err := initSQLiteFile(path); err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=journal_size_limit(%d)&_pragma=synchronous(NORMAL)&_pragma=wal_autocheckpoint(%d)&_pragma=cache_size(-%d)&_pragma=mmap_size(0)",
		path, sqliteJournalSizeLimit, sqliteWALAutocheckpoint, sqliteCacheSizeKiB)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite %s: %w", path, err)
	}
	// sql.Open connects lazily; ping so a bad path or pragma fails here.
	if err := db.Ping(); err != nil {
		closeErr := db.Close()
		return nil, errors.Join(fmt.Errorf("opening sqlite %s: %w", path, err), closeErr)
	}
	return db, nil
}

func newUserIndex(dbPath, userID string) (*UserIndex, error) {
	db, err := openSQLiteDB(dbPath)
	if err != nil {
		return nil, err
	}

	idx := &UserIndex{db: db, userID: userID}
	if err := idx.createSchema(); err != nil {
		closeErr := db.Close()
		return nil, errors.Join(fmt.Errorf("creating user schema: %w", err), closeErr)
	}
	return idx, nil
}

func (u *UserIndex) createSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS storeobject (
		guid TEXT PRIMARY KEY,
		collection_guid TEXT,
		type INTEGER NOT NULL,
		flags INTEGER DEFAULT 0,
		size INTEGER,
		created_at INTEGER,
		modified_at INTEGER
	);

	CREATE INDEX IF NOT EXISTS idx_storeobject_type
		ON storeobject(type);

	CREATE INDEX IF NOT EXISTS idx_storeobject_type_created
		ON storeobject(type, created_at);

	CREATE TABLE IF NOT EXISTS maildocument (
		guid TEXT PRIMARY KEY REFERENCES storeobject(guid),
		conversation_guid TEXT,
		subject TEXT,
		sender TEXT,
		message_id TEXT,
		parent_message_id TEXT,
		list_id TEXT,
		received_at INTEGER,
		preview TEXT,
		has_attachments INTEGER NOT NULL DEFAULT 0
	);

	CREATE INDEX IF NOT EXISTS idx_maildocument_conversation
		ON maildocument(conversation_guid);

	CREATE INDEX IF NOT EXISTS idx_maildocument_message_id
		ON maildocument(message_id);

	CREATE TABLE IF NOT EXISTS eventdocument (
		guid TEXT PRIMARY KEY REFERENCES storeobject(guid),
		uid TEXT,
		summary TEXT,
		location TEXT,
		start_time INTEGER,
		end_time INTEGER,
		recurrence TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_eventdocument_time
		ON eventdocument(start_time, end_time);

	CREATE TABLE IF NOT EXISTS conversation (
		guid TEXT PRIMARY KEY,
		subject TEXT,
		last_date INTEGER,
		message_count INTEGER,
		unread_count INTEGER
	);

	CREATE INDEX IF NOT EXISTS idx_conversation_last_date
		ON conversation(last_date);

	CREATE TABLE IF NOT EXISTS message_tags (
		mail_guid TEXT NOT NULL,
		tag TEXT NOT NULL,
		PRIMARY KEY (mail_guid, tag)
	);

	CREATE INDEX IF NOT EXISTS idx_message_tags_tag
		ON message_tags(tag);

		-- Participants: one row per (address, message), roles OR-ed (1 from,
		-- 2 to, 4 cc). Written only by SetMailHeaders, never by IndexMail. No
		-- mailbox column: expunge and move leave MailMeta in place, so the
		-- folder is resolved from the mailbox at read time.
		CREATE TABLE IF NOT EXISTS participants (
			address   TEXT NOT NULL,
			mail_guid TEXT NOT NULL,
			roles     INTEGER NOT NULL,
			PRIMARY KEY (address, mail_guid)
		) WITHOUT ROWID;
		CREATE INDEX IF NOT EXISTS idx_participants_guid ON participants(mail_guid);
	`
	if _, err := u.db.Exec(schema); err != nil {
		return err
	}
	// Databases created before the preview columns existed. preview stays
	// NULL-able: NULL means not yet computed, '' means computed and empty.
	if err := ensureColumns(u.db, "maildocument", [][2]string{
		{"preview", "TEXT"},
		{"has_attachments", "INTEGER NOT NULL DEFAULT 0"},
		// Header-derived view columns. to_me stays NULL until derived, which
		// is what the header backfill selects on; list_id is NULL when the
		// message has no valid List-Id.
		{"to_me", "INTEGER"},
		{"sender_addr", "TEXT"},
		{"list_name", "TEXT"},
		// headers_rev is NULL until the columns were derived from a MailMeta
		// known to carry Cc and List-Id; the header backfill revisits NULL
		// rows, reading the blob, so mail appended before those headers were
		// recorded is repaired.
		{"headers_rev", "INTEGER"},
	}); err != nil {
		return err
	}
	// These indexes name columns that an older database only has after
	// ensureColumns, so they cannot live in the schema string above.
	_, err := u.db.Exec(`
		CREATE INDEX IF NOT EXISTS idx_maildocument_to_me
			ON maildocument(to_me, received_at);
		CREATE INDEX IF NOT EXISTS idx_maildocument_sender
			ON maildocument(sender_addr);
		CREATE INDEX IF NOT EXISTS idx_maildocument_list
			ON maildocument(list_id, received_at);
	`)
	if err != nil {
		return fmt.Errorf("creating header indexes: %w", err)
	}
	return nil
}

// ensureColumns adds any missing column to table. Table, column names and
// definitions must be constants: they are interpolated into DDL.
func ensureColumns(db *sql.DB, table string, cols [][2]string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return fmt.Errorf("reading table_info(%s): %w", table, err)
	}
	have := map[string]bool{}
	for rows.Next() {
		var (
			cid       int
			name, typ string
			notnull   int
			dflt      sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return errors.Join(fmt.Errorf("scanning table_info(%s): %w", table, err), rows.Close())
		}
		have[name] = true
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, c := range cols {
		if have[c[0]] {
			continue
		}
		if _, err := db.Exec("ALTER TABLE " + table + " ADD COLUMN " + c[0] + " " + c[1]); err != nil {
			return fmt.Errorf("adding %s.%s: %w", table, c[0], err)
		}
	}
	return nil
}

// MailPreviewRow is the list-view data derived from a message body.
type MailPreviewRow struct {
	Preview        string
	HasAttachments bool
}

// SetMailPreview records the computed preview for an indexed mail. It is a
// separate UPDATE so IndexMail (re-run on every flag or tag change) never
// resets it.
func (u *UserIndex) SetMailPreview(guid, preview string, hasAttachments bool) error {
	att := 0
	if hasAttachments {
		att = 1
	}
	if _, err := u.db.Exec(`UPDATE maildocument SET preview = ?, has_attachments = ? WHERE guid = ?`,
		preview, att, guid); err != nil {
		return fmt.Errorf("setting mail preview: %w", err)
	}
	return nil
}

// MailPreviews returns the stored previews for guids. Rows whose preview has
// not been computed yet (NULL) are omitted.
func (u *UserIndex) MailPreviews(guids []string) (map[string]MailPreviewRow, error) {
	out := make(map[string]MailPreviewRow, len(guids))
	if len(guids) == 0 {
		return out, nil
	}
	// One prepared point lookup per guid: callers pass a page of results, and
	// this keeps the statement constant rather than building an IN list.
	stmt, err := u.db.Prepare(`SELECT preview, has_attachments FROM maildocument WHERE guid = ? AND preview IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("preparing mail preview query: %w", err)
	}
	defer stmt.Close()
	for _, guid := range guids {
		var (
			r   MailPreviewRow
			att int
		)
		switch err := stmt.QueryRow(guid).Scan(&r.Preview, &att); {
		case errors.Is(err, sql.ErrNoRows):
			continue
		case err != nil:
			return nil, fmt.Errorf("reading mail preview: %w", err)
		}
		r.HasAttachments = att != 0
		out[guid] = r
	}
	return out, nil
}

// PendingPreviews returns up to limit guids with no computed preview whose
// guid sorts after afterGUID.
func (u *UserIndex) PendingPreviews(afterGUID string, limit int) ([]string, error) {
	rows, err := u.db.Query(`SELECT guid FROM maildocument WHERE preview IS NULL AND guid > ? ORDER BY guid LIMIT ?`,
		afterGUID, limit)
	if err != nil {
		return nil, fmt.Errorf("querying pending previews: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// IndexMail transactionally inserts a mail into storeobject and maildocument tables.
func (u *UserIndex) IndexMail(guid, subject, sender string, receivedAt, size int64) error {
	tx, err := u.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	_, err = tx.Exec(`
		INSERT INTO storeobject (guid, type, flags, size, created_at, modified_at)
		VALUES (?, ?, 0, ?, ?, ?)
		ON CONFLICT(guid) DO UPDATE SET
			size = excluded.size,
			modified_at = excluded.modified_at
	`, guid, DocTypeMail, size, receivedAt, receivedAt)
	if err != nil {
		return fmt.Errorf("indexing storeobject: %w", err)
	}

	_, err = tx.Exec(`
		INSERT INTO maildocument (guid, subject, sender, received_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(guid) DO UPDATE SET
			subject = excluded.subject,
			sender = excluded.sender,
			received_at = excluded.received_at
	`, guid, subject, sender, receivedAt)
	if err != nil {
		return fmt.Errorf("indexing maildocument: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	observability.CountIndexSQLiteCommit()
	return nil
}

// IndexMailTags replaces all tags for the given mail GUID with the provided set.
// Passing an empty or nil tags slice removes all tags for the message.
func (u *UserIndex) IndexMailTags(mailGUID string, tags []string) error {
	tx, err := u.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM message_tags WHERE mail_guid = ?`, mailGUID); err != nil {
		return fmt.Errorf("deleting old tags: %w", err)
	}

	for _, tag := range tags {
		if _, err := tx.Exec(`INSERT INTO message_tags (mail_guid, tag) VALUES (?, ?)`, mailGUID, tag); err != nil {
			return fmt.Errorf("inserting tag %q: %w", tag, err)
		}
	}

	return tx.Commit()
}

// DeleteMail removes a mail's derived-index rows (storeobject, maildocument,
// message_tags) so the indexes don't retain entries for a deleted message. It is
// the symmetric inverse of IndexMail + IndexMailTags.
func (u *UserIndex) DeleteMail(mailGUID string) error {
	tx, err := u.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	for _, stmt := range []string{
		`DELETE FROM message_tags WHERE mail_guid = ?`,
		`DELETE FROM participants WHERE mail_guid = ?`,
		`DELETE FROM maildocument WHERE guid = ?`,
		`DELETE FROM storeobject WHERE guid = ?`,
	} {
		if _, err := tx.Exec(stmt, mailGUID); err != nil {
			return fmt.Errorf("deleting mail index rows: %w", err)
		}
	}

	return tx.Commit()
}

// MailGUIDs returns the GUIDs of every mail the derived index holds. A
// catch-up compares them with Pebble to find messages deleted while the index
// was not following.
func (u *UserIndex) MailGUIDs() ([]string, error) {
	return u.queryGUIDs(`SELECT guid FROM storeobject WHERE type = ?`, DocTypeMail)
}

// QueryByTag returns all mail GUIDs that have the given tag, ordered by mail_guid.
func (u *UserIndex) QueryByTag(tag string) ([]string, error) {
	rows, err := u.db.Query(`
		SELECT mail_guid FROM message_tags
		WHERE tag = ?
		ORDER BY mail_guid
	`, tag)
	if err != nil {
		return nil, fmt.Errorf("querying by tag: %w", err)
	}
	defer rows.Close()

	var guids []string
	for rows.Next() {
		var guid string
		if err := rows.Scan(&guid); err != nil {
			return nil, fmt.Errorf("scanning mail_guid: %w", err)
		}
		guids = append(guids, guid)
	}
	return guids, rows.Err()
}

// IndexObject upserts a StoreObject into this user's index.
func (u *UserIndex) IndexObject(obj StoreObject) error {
	_, err := u.db.Exec(`
		INSERT INTO storeobject (guid, collection_guid, type, flags, size, created_at, modified_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(guid) DO UPDATE SET
			collection_guid = excluded.collection_guid,
			type = excluded.type,
			flags = excluded.flags,
			size = excluded.size,
			modified_at = excluded.modified_at
	`,
		obj.GUID,
		obj.CollectionGUID,
		obj.Type,
		obj.Flags,
		obj.Size,
		obj.CreatedAt.Unix(),
		obj.ModifiedAt.Unix(),
	)
	if err != nil {
		return fmt.Errorf("indexing object: %w", err)
	}
	return nil
}

// QueryByType returns all store objects with the given document type.
func (u *UserIndex) QueryByType(docType int) ([]StoreObject, error) {
	rows, err := u.db.Query(`
		SELECT guid, collection_guid, type, flags, size, created_at, modified_at
		FROM storeobject
		WHERE type = ?
		ORDER BY created_at DESC
	`, docType)
	if err != nil {
		return nil, fmt.Errorf("querying by type: %w", err)
	}
	defer rows.Close()

	return u.scanStoreObjects(rows)
}

// QueryByDateRange returns objects of a given type within a time range.
func (u *UserIndex) QueryByDateRange(docType int, start, end time.Time) ([]StoreObject, error) {
	rows, err := u.db.Query(`
		SELECT guid, collection_guid, type, flags, size, created_at, modified_at
		FROM storeobject
		WHERE type = ? AND created_at >= ? AND created_at <= ?
		ORDER BY created_at DESC
	`, docType, start.Unix(), end.Unix())
	if err != nil {
		return nil, fmt.Errorf("querying by date range: %w", err)
	}
	defer rows.Close()

	return u.scanStoreObjects(rows)
}

// Close checkpoints the write-ahead log into the main file, truncates it, and
// closes the database. A checkpoint failure is logged with the user id and
// joined into the result, and the database is closed regardless. Close is
// idempotent: later calls return the first result.
func (u *UserIndex) Close() error {
	u.closeOnce.Do(func() {
		var cpErr error
		if _, err := u.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			cpErr = fmt.Errorf("checkpointing wal: %w", err)
			slog.Warn("index: user database wal checkpoint on close failed", "user_id", u.userID, "error", err)
		}
		u.closeErr = errors.Join(cpErr, u.db.Close())
	})
	return u.closeErr
}

func (u *UserIndex) scanStoreObjects(rows *sql.Rows) ([]StoreObject, error) {
	var objects []StoreObject
	for rows.Next() {
		var obj StoreObject
		var collGUID sql.NullString
		var createdAt, modifiedAt int64

		if err := rows.Scan(
			&obj.GUID,
			&collGUID,
			&obj.Type,
			&obj.Flags,
			&obj.Size,
			&createdAt,
			&modifiedAt,
		); err != nil {
			return nil, fmt.Errorf("scanning store object: %w", err)
		}

		obj.UserID = u.userID
		obj.CollectionGUID = collGUID.String
		obj.CreatedAt = time.Unix(createdAt, 0)
		obj.ModifiedAt = time.Unix(modifiedAt, 0)
		objects = append(objects, obj)
	}
	return objects, rows.Err()
}

// SystemIndex is a single system-wide SQLite database for users, domains, and aliases.
type SystemIndex struct {
	db *sql.DB
}

func newSystemIndex(dbPath string) (*SystemIndex, error) {
	db, err := openSQLiteDB(dbPath)
	if err != nil {
		return nil, err
	}

	idx := &SystemIndex{db: db}
	if err := idx.createSchema(); err != nil {
		closeErr := db.Close()
		return nil, errors.Join(fmt.Errorf("creating system schema: %w", err), closeErr)
	}
	return idx, nil
}

func (s *SystemIndex) createSchema() error {
	schema := `
	-- system.db is a DERIVED INDEX — rebuildable from Pebble.
	-- Credentials (password_hash, TOTP secrets) live in Pebble at /user/{id}/profile.
	-- This table is for admin directory queries only (listing users, checking enabled status).
	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		display_name TEXT,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER,
		modified_at INTEGER
	);

	CREATE TABLE IF NOT EXISTS domains (
		name TEXT PRIMARY KEY,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER
	);

	CREATE TABLE IF NOT EXISTS aliases (
		address TEXT PRIMARY KEY,
		target_user_id TEXT NOT NULL REFERENCES users(id),
		enabled INTEGER DEFAULT 1,
		created_at INTEGER
	);

	CREATE INDEX IF NOT EXISTS idx_aliases_target
		ON aliases(target_user_id);

	-- addresses is the global address index (FR-3 / US-RECV-2).
	-- DERIVED INDEX — rebuildable from Pebble (/system/address/{addr}).
	-- Addresses are stored lowercase. kind is one of: primary, alias, identity.
	-- A group address (kind group) is never written here: the FSM does not
	-- maintain this table, and a row with an empty user_id would read as free
	-- to the address checks that compare user_id with the caller.
	-- can_send/verified are stored as 0/1 integers (SQLite boolean convention).
	CREATE TABLE IF NOT EXISTS addresses (
		address    TEXT PRIMARY KEY,
		user_id    TEXT NOT NULL,
		domain     TEXT,
		kind       TEXT,
		can_send   INTEGER,
		verified   INTEGER,
		created_at INTEGER
	);

	CREATE INDEX IF NOT EXISTS idx_addresses_user
		ON addresses(user_id);
	`
	_, err := s.db.Exec(schema)
	return err
}

// DB returns the underlying sql.DB for direct queries.
func (s *SystemIndex) DB() *sql.DB {
	return s.db
}

// ListUserIDs returns the IDs of all users known to the system index.
func (s *SystemIndex) ListUserIDs() ([]string, error) {
	rows, err := s.db.Query(`SELECT id FROM users`)
	if err != nil {
		return nil, fmt.Errorf("listing user ids: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scanning user id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Close closes the system database.
func (s *SystemIndex) Close() error {
	return s.db.Close()
}

// lruEntry tracks an open user database in the LRU cache.
type lruEntry struct {
	userID   string
	index    *UserIndex
	lastUsed time.Time
	// refs counts the callers using index right now. An entry with refs > 0 is
	// never evicted, so a caller cannot find its database closed under it.
	refs int
	// cold marks an entry opened by Borrow (background work) and not used by a
	// foreground call since. The last release closes a cold entry, so a walk
	// over every account leaves nothing behind.
	cold    bool
	removed bool
}

// MetadataManager manages per-user SQLite databases and the system index.
// It maintains an LRU cache of open user database connections, never more than
// maxOpen at once. Every use of a database is pinned by reference count (see
// acquire), so eviction closes only databases nobody is using.
type MetadataManager struct {
	dataDir  string
	usersDir string

	System *SystemIndex

	mu       sync.Mutex
	cond     *sync.Cond // tied to mu; signalled when a pin is released or an entry leaves
	cache    map[string]*list.Element
	lruList  *list.List
	maxOpen  int
	idleTime time.Duration

	// openNow and openPeak count databases actually opened and not yet closed,
	// per manager (the observability gauges are process-wide and shared by
	// parallel tests).
	openNow  int
	openPeak int
	// openedTotal counts every open since the manager was built.
	openedTotal int

	// legacyGone is set once a full MigrateUserFiles pass left no database at
	// the legacy path, so a cache miss no longer stats it.
	legacyGone atomic.Bool
}

// MetadataManagerOption configures a MetadataManager.
type MetadataManagerOption func(*MetadataManager)

// WithMaxOpen sets the maximum number of open user databases. A value below 1
// is ignored: a zero limit would evict on every open and thrash the cache.
func WithMaxOpen(n int) MetadataManagerOption {
	return func(m *MetadataManager) {
		if n > 0 {
			m.maxOpen = n
		}
	}
}

// WithIdleTimeout sets the idle timeout for user database connections.
func WithIdleTimeout(d time.Duration) MetadataManagerOption {
	return func(m *MetadataManager) { m.idleTime = d }
}

// NewMetadataManager creates a MetadataManager at the given data directory.
// It creates {dataDir}/metadata/system.db and {dataDir}/metadata/users/.
func NewMetadataManager(dataDir string, opts ...MetadataManagerOption) (*MetadataManager, error) {
	metaDir := filepath.Join(dataDir, "metadata")
	usersDir := filepath.Join(metaDir, "users")

	if err := os.MkdirAll(usersDir, 0o750); err != nil {
		return nil, fmt.Errorf("creating metadata dirs: %w", err)
	}

	systemDB, err := newSystemIndex(filepath.Join(metaDir, "system.db"))
	if err != nil {
		return nil, fmt.Errorf("opening system index: %w", err)
	}

	mgr := &MetadataManager{
		dataDir:  metaDir,
		usersDir: usersDir,
		System:   systemDB,
		cache:    make(map[string]*list.Element),
		lruList:  list.New(),
		maxOpen:  256,
		idleTime: 5 * time.Minute,
	}
	mgr.cond = sync.NewCond(&mgr.mu)

	for _, opt := range opts {
		opt(mgr)
	}

	return mgr, nil
}

// acquire returns the user's database pinned until release is called. Release
// exactly once, as soon as the call is done.
//
// Never hold one pin while acquiring another from the same manager: with the
// cache full of pinned entries the second acquire waits for a release that the
// first holder is blocked on.
//
// A foreground acquire promotes the entry. A background one (Borrow) does not,
// and an entry it had to open is closed by its last release, so background
// walks cannot flush the hot set.
func (m *MetadataManager) acquire(userID string, background bool) (*UserIndex, func(), error) {
	return m.acquireMode(userID, background, false)
}

// acquireRead is acquire for a read-only call. A user with no database yet (an
// account that has no mail) gets a nil index and a no-op release, and the call
// creates no file: callers treat a nil index as empty.
func (m *MetadataManager) acquireRead(userID string) (*UserIndex, func(), error) {
	return m.acquireMode(userID, false, true)
}

func (m *MetadataManager) acquireMode(userID string, background, readOnly bool) (*UserIndex, func(), error) {
	if !IsValidUserID(userID) {
		return nil, nil, fmt.Errorf("invalid user id")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for {
		if elem, ok := m.cache[userID]; ok {
			entry := elem.Value.(*lruEntry)
			if !background {
				entry.lastUsed = time.Now()
				entry.cold = false
				m.lruList.MoveToFront(elem)
			}
			entry.refs++
			return entry.index, m.releaser(entry), nil
		}
		// Not cached, so nothing holds the user's files open: the one safe
		// moment to move a legacy database. Done before the existence check so
		// a read-only call finds it.
		if _, err := m.migrateUserLocked(userID); err != nil {
			return nil, nil, fmt.Errorf("moving user index %q: %w", userID, err)
		}
		if readOnly {
			if _, err := os.Stat(m.dbPath(userID)); errors.Is(err, os.ErrNotExist) {
				return nil, func() {}, nil
			}
		}
		if m.lruList.Len() < m.maxOpen {
			break
		}
		if !m.evictOldestUnpinnedLocked() {
			// Every entry is in use: wait for a release. Pins are short, so
			// this makes progress whenever maxOpen >= 1.
			m.cond.Wait()
		}
	}

	dbPath := m.dbPath(userID)
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, nil, fmt.Errorf("creating user index bucket for %q: %w", userID, err)
	}
	idx, err := newUserIndex(dbPath, userID)
	if err != nil {
		return nil, nil, fmt.Errorf("opening user index %q: %w", userID, err)
	}
	m.openNow++
	m.openedTotal++
	if m.openNow > m.openPeak {
		m.openPeak = m.openNow
	}

	entry := &lruEntry{userID: userID, index: idx, lastUsed: time.Now(), refs: 1, cold: background}
	if background {
		m.cache[userID] = m.lruList.PushBack(entry)
	} else {
		m.cache[userID] = m.lruList.PushFront(entry)
	}
	observability.UserDBsOpen.Inc()
	return idx, m.releaser(entry), nil
}

func (m *MetadataManager) releaser(entry *lruEntry) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			entry.refs--
			if entry.refs == 0 && entry.cold && !entry.removed {
				// Closed because the walk is over, not because of pressure:
				// not an eviction.
				_ = m.removeLocked(entry)
			}
			m.cond.Broadcast()
		})
	}
}

// Borrow returns the user's database for background work (backfills, rebuilds,
// sweeps) and a release function. It never promotes a cached entry, and a
// database it opens is closed again by the last release unless a foreground
// call used it meanwhile. Borrow per batch and release before sleeping: a pin
// held across a pause makes foreground callers wait when the cap is small.
func (m *MetadataManager) Borrow(userID string) (*UserIndex, func(), error) {
	return m.acquire(userID, true)
}

// BorrowRead is Borrow for background work that only reads and has nothing to
// do for an account with no database: such a user gets a nil index and a no-op
// release, and no file is created. Callers must treat a nil index as empty.
func (m *MetadataManager) BorrowRead(userID string) (*UserIndex, func(), error) {
	return m.acquireMode(userID, true, true)
}

// removeLocked drops entry from the cache and closes its database.
func (m *MetadataManager) removeLocked(entry *lruEntry) error {
	if entry.removed {
		return nil
	}
	entry.removed = true
	if elem, ok := m.cache[entry.userID]; ok && elem.Value.(*lruEntry) == entry {
		m.lruList.Remove(elem)
		delete(m.cache, entry.userID)
	}
	observability.UserDBsOpen.Dec()
	m.openNow--
	return entry.index.Close()
}

// evictOldestUnpinnedLocked evicts the least recently used entry nobody is
// using. It reports false when every entry is pinned.
func (m *MetadataManager) evictOldestUnpinnedLocked() bool {
	for elem := m.lruList.Back(); elem != nil; elem = elem.Prev() {
		entry := elem.Value.(*lruEntry)
		if entry.refs > 0 {
			continue
		}
		// Counted whether or not Close succeeds: the entry is already gone.
		observability.UserDBEvictions.Inc()
		_ = m.removeLocked(entry)
		return true
	}
	return false
}

// PeakOpen returns the most user databases this manager has held open at once.
func (m *MetadataManager) PeakOpen() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.openPeak
}

// OpenedTotal returns how many user databases this manager has opened since it
// was built. A pass that must not touch per-user databases leaves it unchanged.
func (m *MetadataManager) OpenedTotal() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.openedTotal
}

// closeIdleLocked waits until nobody uses userID's database, then closes it.
func (m *MetadataManager) closeIdleLocked(userID string) error {
	for {
		elem, ok := m.cache[userID]
		if !ok {
			return nil
		}
		entry := elem.Value.(*lruEntry)
		if entry.refs == 0 {
			return m.removeLocked(entry)
		}
		m.cond.Wait()
	}
}

// CloseUser closes a specific user's database and removes it from the cache,
// waiting for any caller still using it.
func (m *MetadataManager) CloseUser(userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closeIdleLocked(userID)
}

// DeleteUser closes the user's database and removes its files from disk.
//
// Closing first is load-bearing: the index is held open in the LRU cache and
// SQLite keeps -wal and -shm sidecars beside the main file. Unlinking an open
// database leaves the handle writing to a deleted inode, so a later flush can
// recreate the sidecars and leave a partial database behind. A caller still
// using the database is waited for, and the manager lock is held while the
// files go so nobody reopens the database in between.
//
// Safe to call for a user that was never opened (nothing to close then) and
// for one whose files are already gone: a missing file is not an error, so the
// call is idempotent and can be retried by a GC pass.
func (m *MetadataManager) DeleteUser(userID string) error {
	if !IsValidUserID(userID) {
		return fmt.Errorf("invalid user id")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.closeIdleLocked(userID); err != nil {
		return fmt.Errorf("closing user index %q: %w", userID, err)
	}

	// Both locations: a user not yet moved from the legacy layout, and one
	// that was (or both, after an operator copy).
	for _, dbPath := range []string{m.dbPath(userID), m.legacyDBPath(userID)} {
		for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("removing %q: %w", path, err)
			}
		}
	}
	return nil
}

// dbPath is where a user's database lives: users/{bucket}/{id}.db.
func (m *MetadataManager) dbPath(userID string) string {
	return filepath.Join(m.usersDir, UserBucket(userID), userID+".db")
}

// legacyDBPath is where it lived before the bucketed layout: users/{id}.db.
func (m *MetadataManager) legacyDBPath(userID string) string {
	return filepath.Join(m.usersDir, userID+".db")
}

// migrateUserLocked moves a user's database from the legacy path into its
// bucket and reports whether it did. The caller holds m.mu and has checked
// that the user is not in the cache, so no connection has the files open and
// the WAL and the database can move together.
//
// Order is the crash safety: the -wal goes first, the -shm is dropped (SQLite
// rebuilds the wal-index when no connection is open), and the database goes
// last. A legacy .db therefore always means "resume": a crash after any step
// leaves the database where the next open will find it, with its WAL either
// beside it or already moved ahead of it. The rename of the .db is the commit
// point. When a bucketed database already exists too (an operator copy, or a
// downgrade and upgrade), the bucketed one is used, nothing is deleted and the
// result is layoutConflict.
func (m *MetadataManager) migrateUserLocked(userID string) (layoutMove, error) {
	if m.legacyGone.Load() {
		return layoutNothing, nil
	}
	legacy := m.legacyDBPath(userID)
	if fi, err := os.Lstat(legacy); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return layoutNothing, nil
		}
		return layoutNothing, err
	} else if !fi.Mode().IsRegular() {
		return layoutNothing, nil
	}
	current := m.dbPath(userID)
	if _, err := os.Stat(current); err == nil {
		warnLayoutConflict(layoutKindSQLite)
		return layoutConflict, nil
	}
	if err := os.MkdirAll(filepath.Dir(current), 0o750); err != nil {
		return layoutNothing, err
	}
	if err := os.Rename(legacy+"-wal", current+"-wal"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return layoutNothing, err
	}
	if err := os.Remove(legacy + "-shm"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return layoutNothing, err
	}
	if err := os.Rename(legacy, current); err != nil {
		return layoutNothing, err
	}
	return layoutMoved, nil
}

// MigrateUserFiles moves every per-user database still at the legacy path into
// its bucket. It reads the directory in small batches and takes the manager
// lock for one user at a time, never across a directory, and it leaves a user
// that is open alone (an open user was moved when it was opened, so a legacy
// copy beside it is a conflict, not work). It returns how many it moved and how
// many users it found in both layouts. Conflicts are not work left: another
// pass would find them again, and the bucketed copy is the one used. A pass
// that ends with no error therefore leaves nothing to move and records that
// cache misses need not look at the legacy path any more.
func (m *MetadataManager) MigrateUserFiles(ctx context.Context) (moved, conflicts int, err error) {
	err = forEachLegacyEntry(ctx, m.usersDir, func(e fs.DirEntry) error {
		id, ok := legacySQLiteID(e.Name())
		if !ok || e.IsDir() {
			return nil
		}
		m.mu.Lock()
		_, open := m.cache[id]
		result := layoutConflict
		var merr error
		if open {
			warnLayoutConflict(layoutKindSQLite)
		} else {
			result, merr = m.migrateUserLocked(id)
		}
		m.mu.Unlock()
		switch {
		case merr != nil:
			return fmt.Errorf("moving user index: %w", merr)
		case result == layoutMoved:
			moved++
		case result == layoutConflict:
			conflicts++
		}
		return nil
	})
	if err == nil {
		m.legacyGone.Store(true)
	}
	return moved, conflicts, err
}

// IndexObject opens the user's database and indexes the object.
func (m *MetadataManager) IndexObject(userID string, obj StoreObject) error {
	idx, release, err := m.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()
	obj.UserID = userID
	return idx.IndexObject(obj)
}

// IndexMail opens the user's database and indexes a mail message.
func (m *MetadataManager) IndexMail(userID, guid, subject, sender string, receivedAt, size int64) error {
	idx, release, err := m.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()
	return idx.IndexMail(guid, subject, sender, receivedAt, size)
}

// SetMailPreview opens the user's database and records a mail's preview.
func (m *MetadataManager) SetMailPreview(userID, guid, preview string, hasAttachments bool) error {
	idx, release, err := m.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()
	return idx.SetMailPreview(guid, preview, hasAttachments)
}

// MailPreviews opens the user's database and reads previews for guids.
func (m *MetadataManager) MailPreviews(userID string, guids []string) (map[string]MailPreviewRow, error) {
	idx, release, err := m.acquireRead(userID)
	if err != nil {
		return nil, err
	}
	defer release()
	if idx == nil {
		return map[string]MailPreviewRow{}, nil
	}
	return idx.MailPreviews(guids)
}

// PendingPreviews opens the user's database and lists mail awaiting a preview.
func (m *MetadataManager) PendingPreviews(userID, afterGUID string, limit int) ([]string, error) {
	idx, release, err := m.acquireRead(userID)
	if err != nil {
		return nil, err
	}
	defer release()
	if idx == nil {
		return nil, nil
	}
	return idx.PendingPreviews(afterGUID, limit)
}

// IndexMailTags opens the user's database and replaces all tags for a mail message.
func (m *MetadataManager) IndexMailTags(userID, mailGUID string, tags []string) error {
	idx, release, err := m.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()
	return idx.IndexMailTags(mailGUID, tags)
}

// DeleteMail opens the user's database and removes a mail's derived-index rows.
func (m *MetadataManager) DeleteMail(userID, mailGUID string) error {
	idx, release, err := m.acquire(userID, false)
	if err != nil {
		return err
	}
	defer release()
	return idx.DeleteMail(mailGUID)
}

// QueryByTag opens the user's database and returns all mail GUIDs with the given tag.
func (m *MetadataManager) QueryByTag(userID, tag string) ([]string, error) {
	idx, release, err := m.acquireRead(userID)
	if err != nil {
		return nil, err
	}
	defer release()
	if idx == nil {
		return nil, nil
	}
	return idx.QueryByTag(tag)
}

// QueryByType opens the user's database and queries by document type.
func (m *MetadataManager) QueryByType(userID string, docType int) ([]StoreObject, error) {
	idx, release, err := m.acquireRead(userID)
	if err != nil {
		return nil, err
	}
	defer release()
	if idx == nil {
		return nil, nil
	}
	return idx.QueryByType(docType)
}

// QueryByDateRange opens the user's database and queries by date range.
func (m *MetadataManager) QueryByDateRange(userID string, docType int, start, end time.Time) ([]StoreObject, error) {
	idx, release, err := m.acquireRead(userID)
	if err != nil {
		return nil, err
	}
	defer release()
	if idx == nil {
		return nil, nil
	}
	return idx.QueryByDateRange(docType, start, end)
}

// OpenCount returns the number of currently open user databases.
func (m *MetadataManager) OpenCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lruList.Len()
}

// Close closes all open user databases and the system database. It does not
// wait for pinned entries: shutdown stops every worker before it runs, and a
// leaked pin must not hang it.
func (m *MetadataManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var errs []error

	for m.lruList.Len() > 0 {
		entry := m.lruList.Back().Value.(*lruEntry)
		if err := m.removeLocked(entry); err != nil {
			errs = append(errs, fmt.Errorf("closing user %q: %w", entry.userID, err))
		}
	}
	m.cond.Broadcast()

	if err := m.System.Close(); err != nil {
		errs = append(errs, fmt.Errorf("closing system index: %w", err))
	}

	if len(errs) > 0 {
		return fmt.Errorf("metadata manager close errors: %v", errs)
	}
	return nil
}
