package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bongo-project/bongo/internal/fsx"
)

// ErrInvalidHash is returned when a blob hash fails validation.
var ErrInvalidHash = errors.New("invalid blob hash")

// IsValidHash reports whether h is a valid SHA-256 blob hash:
// exactly 64 lowercase hexadecimal characters (0-9, a-f).
// Uppercase letters, path separators, and percent-encoded sequences are rejected.
// IsValidUserID reports whether a user ID is safe to embed in a filesystem
// path. User IDs are server-generated UUIDs; this allows only [A-Za-z0-9_-] so
// a crafted or mis-resolved ID (e.g. a raw email falling through a resolver)
// can never contain a path separator or traversal sequence and escape the
// per-user data directory.
func IsValidUserID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

func IsValidHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := range len(h) {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// BlobStore is a content-addressable blob store backed by the filesystem.
// Blobs are identified by their SHA-256 hash and stored in a flat, shared pool.
//
// mu serialises the two operations that race over a blob's mtime: the touch on
// a dedup hit (touchIfExists) and the GC's conditional delete
// (DeleteIfNotModifiedSince). It is held only across a stat plus a Chtimes or
// Remove, never across a write.
type BlobStore struct {
	blobDir string
	tmpDir  string
	mu      sync.Mutex

	// beforeRemove, when set, runs after the mtime check and before the
	// removal in DeleteIfNotModifiedSince. Tests use it to assert the lock is
	// held; it is nil in production.
	beforeRemove func()

	// chtimes replaces os.Chtimes in touchIfExists when set. Tests use it to
	// observe the lock and to force a permission error; nil in production.
	chtimes func(name string, atime, mtime time.Time) error

	// warnedTouchPerm limits the permission-denied warning to one per store.
	warnedTouchPerm atomic.Bool

	// walkBatch is how many directory entries Walk reads at once. Memory held
	// by a walk is bounded by a few batches whatever the number of blobs.
	walkBatch int
	// migratePace is the pause between top-level directories in
	// MigrateLayout, so the move does not compete with the foreground for
	// the disk. Tests set it to zero.
	migratePace time.Duration

	// held and peakHeld count the directory entries a Walk holds in memory
	// at once; tests read peakHeld to pin the bound.
	held     atomic.Int64
	peakHeld atomic.Int64

	// Incremental totals behind Stats. They are seeded by a full walk and
	// kept by Put, PutReader, Delete and DeleteIfNotModifiedSince, so they
	// drift between walks (a rename that replaces an existing file is not
	// seen). They feed display and gauges only, never a decision.
	count  atomic.Int64
	bytes  atomic.Int64
	seeded atomic.Bool

	// compress selects the format of newly written blobs (see
	// blobcompress.go). Reads never depend on it.
	compress atomic.Bool

	// unsynced turns off the per-blob flush (SetDurable) for an offline bulk
	// load of a disposable fixture.
	unsynced atomic.Bool
}

const (
	// layoutMarker is written into the blob directory once a full pass found
	// no blob at the legacy path. It only lets later starts skip the walk;
	// reads fall back to the legacy path regardless.
	layoutMarker = "layout-v2"

	defaultWalkBatch   = 1024
	defaultMigratePace = 10 * time.Millisecond
)

// NewBlobStore creates a blob store rooted at {dataDir}/blobs/.
func NewBlobStore(dataDir string) (*BlobStore, error) {
	blobDir := filepath.Join(dataDir, "blobs")
	tmpDir := filepath.Join(blobDir, "tmp")

	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return nil, fmt.Errorf("creating blob directories: %w", err)
	}

	bs := &BlobStore{blobDir: blobDir, tmpDir: tmpDir, walkBatch: defaultWalkBatch, migratePace: defaultMigratePace}
	// A store with nothing in it (a new install) knows its totals without a
	// walk. Any other store is seeded by the first walk.
	if top, err := os.ReadDir(blobDir); err == nil {
		empty := true
		for _, e := range top {
			if e.Name() != "tmp" && e.Name() != layoutMarker {
				empty = false
				break
			}
		}
		if empty {
			bs.seeded.Store(true)
		}
	}
	return bs, nil
}

// touchIfExists refreshes the mtime of an existing blob and reports whether it
// was there. A dedup hit calls this so the blob's age grace restarts: the new
// reference (a MailMeta, an outbound queue entry) is not committed yet, so until
// it is, the mtime is the only thing standing between the blob and the GC. A
// missing blob returns (false, nil) and the caller writes a fresh copy.
func (bs *BlobStore) touchIfExists(hash string) (bool, error) {
	if !IsValidHash(hash) {
		return false, fmt.Errorf("blob %q: %w", hash, ErrInvalidHash)
	}
	now := time.Now()
	bs.mu.Lock()
	defer bs.mu.Unlock()
	chtimes := os.Chtimes
	if bs.chtimes != nil {
		chtimes = bs.chtimes
	}
	var path string
	err := bs.try(hash, func(p string) error {
		path = p
		return chtimes(p, now, now)
	})
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		// Chtimes with explicit times needs file ownership, or write access
		// to the file. A blob owned by another uid (restored from backup as
		// root, say) or kept on a read-only directory cannot be touched, and
		// the writer's rename would fail there too. Treat a readable blob as
		// present, as the plain stat used to, so delivery still succeeds. The
		// GC window this refresh closes reopens only in that misconfiguration,
		// hence the warning (once per store, hash only).
		if errors.Is(err, os.ErrPermission) {
			if _, statErr := os.Stat(path); statErr != nil {
				return false, nil
			}
			if bs.warnedTouchPerm.CompareAndSwap(false, true) {
				slog.Warn("cannot refresh blob mtime; dedup hit is unprotected from the GC grace window",
					"hash", hash, "error", err)
			}
			return true, nil
		}
		return false, fmt.Errorf("refreshing blob mtime: %w", err)
	}
	return true, nil
}

// DeleteIfNotModifiedSince removes a blob unless its mtime is after cutoff,
// reporting whether it deleted. It is the GC's delete: the check and the
// removal happen under the same lock as the dedup-hit touch and the layout
// mover, so either the touch lands first and the delete spares the blob, or
// the delete lands first and the writer's next Put finds no file and rewrites
// it. A hash can exist at both the current and the legacy path while the mover
// or a writer races; each copy is checked and removed on its own, and the
// result is true only when a copy was removed and none was spared. A missing
// blob returns (false, nil).
func (bs *BlobStore) DeleteIfNotModifiedSince(hash string, cutoff time.Time) (bool, error) {
	if !IsValidHash(hash) {
		return false, fmt.Errorf("blob %q: %w", hash, ErrInvalidHash)
	}
	bs.mu.Lock()
	defer bs.mu.Unlock()
	removed, spared := false, false
	for _, path := range [2]string{bs.blobPath(hash), bs.legacyBlobPath(hash)} {
		fi, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return removed && !spared, fmt.Errorf("stat blob: %w", err)
		}
		if fi.ModTime().After(cutoff) {
			spared = true
			continue
		}
		if bs.beforeRemove != nil {
			bs.beforeRemove()
		}
		if err := os.Remove(path); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return removed && !spared, fmt.Errorf("deleting blob: %w", err)
		}
		bs.noteRemoved(fi.Size())
		removed = true
	}
	return removed && !spared, nil
}

// Put writes data and returns its SHA-256 hash. If a blob with the same hash
// already exists, the write is skipped (dedup) and the blob's mtime is
// refreshed so the GC grace covers it until the caller commits a reference.
func (bs *BlobStore) Put(data []byte) (string, error) {
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])

	if hit, err := bs.touchIfExists(hash); err != nil {
		return "", err
	} else if hit {
		return hash, nil
	}

	content := data
	if bs.compress.Load() {
		if c := compressBytes(data, sum); c != nil {
			content = c
		}
	}
	if err := bs.writeAtomically(hash, func(f *os.File) error {
		_, err := f.Write(content)
		return err
	}); err != nil {
		return "", err
	}

	return hash, nil
}

// PutReader streams data from r and returns its SHA-256 hash and the RAW size
// (callers record it as the message size), whatever the stored format.
// If a blob with the same hash already exists, the write is skipped and the
// blob's mtime is refreshed (see Put).
func (bs *BlobStore) PutReader(r io.Reader) (string, int64, error) {
	// Write to temp file while computing hash.
	tmp, err := os.CreateTemp(bs.tmpDir, "blob-*")
	if err != nil {
		return "", 0, fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()

	h := sha256.New()
	w := io.MultiWriter(tmp, h)

	size, err := io.Copy(w, r)
	if err != nil {
		closeErr := tmp.Close()
		removeErr := cleanupTempFile(tmpPath)
		return "", 0, errors.Join(fmt.Errorf("writing blob: %w", err), closeErr, removeErr)
	}

	// A raw temp that will be renamed into place must be flushed first. One
	// that is about to be compressed is discarded, so it is not.
	if !bs.willCompress(size) {
		if err := bs.syncFile(tmp); err != nil {
			closeErr := tmp.Close()
			return "", 0, errors.Join(fmt.Errorf("syncing blob: %w", err), closeErr, cleanupTempFile(tmpPath))
		}
	}
	if err := tmp.Close(); err != nil {
		removeErr := cleanupTempFile(tmpPath)
		return "", 0, errors.Join(fmt.Errorf("closing temp file: %w", err), removeErr)
	}

	hash := hex.EncodeToString(h.Sum(nil))

	hit, err := bs.touchIfExists(hash)
	if err != nil {
		return "", 0, errors.Join(err, cleanupTempFile(tmpPath))
	}
	if hit {
		if err := cleanupTempFile(tmpPath); err != nil {
			return "", 0, fmt.Errorf("cleaning duplicate blob temp file: %w", err)
		}
		return hash, size, nil
	}

	stored := size
	if bs.willCompress(size) {
		var sum [sha256.Size]byte
		copy(sum[:], h.Sum(nil))
		cPath, cSize, cErr := bs.compressTemp(tmpPath, sum, size)
		if cErr != nil {
			return "", 0, errors.Join(cErr, cleanupTempFile(tmpPath))
		}
		if cPath == "" && !bs.unsynced.Load() {
			// Compression did not pay: the raw temp is the file that gets
			// renamed, and it was not flushed above.
			if err := syncPath(tmpPath); err != nil {
				return "", 0, errors.Join(fmt.Errorf("syncing blob: %w", err), cleanupTempFile(tmpPath))
			}
		}
		if cPath != "" {
			if err := cleanupTempFile(tmpPath); err != nil {
				return "", 0, errors.Join(fmt.Errorf("removing raw temp file: %w", err), cleanupTempFile(cPath))
			}
			tmpPath, stored = cPath, cSize
		}
	}

	destPath := bs.blobPath(hash)
	made, err := bs.mkPrefixDir(destPath)
	if err != nil {
		removeErr := cleanupTempFile(tmpPath)
		return "", 0, errors.Join(err, removeErr)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		removeErr := cleanupTempFile(tmpPath)
		return "", 0, errors.Join(fmt.Errorf("renaming blob: %w", err), removeErr)
	}
	bs.noteAdded(stored)
	if err := bs.syncPlaced(destPath, made); err != nil {
		return "", 0, err
	}

	return hash, size, nil
}

// Get opens a blob by hash and returns a reader of its raw bytes, however it is
// stored. The caller must close it.
// Returns ErrInvalidHash if hash is not a valid 64-char lowercase hex string.
func (bs *BlobStore) Get(hash string) (io.ReadCloser, error) {
	if !IsValidHash(hash) {
		return nil, fmt.Errorf("blob %q: %w", hash, ErrInvalidHash)
	}
	f, compressed, rawSize, err := bs.openBlob(hash)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("blob %s: %w", hash, ErrNotFound)
		}
		return nil, fmt.Errorf("opening blob: %w", err)
	}
	if !compressed {
		return f, nil
	}
	r, err := newBlobReader(f, rawSize)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return r, nil
}

// Exists reports whether a blob with the given hash exists on disk.
// Returns false for any hash that fails IsValidHash.
func (bs *BlobStore) Exists(hash string) bool {
	if !IsValidHash(hash) {
		return false
	}
	_, err := bs.statBlob(hash)
	return err == nil
}

// ModTime returns the last-modified time of a blob file. Used by the blob GC to
// avoid reclaiming a blob younger than a grace period (an in-flight write, or a
// message still mid-pipeline whose metadata is not yet persisted).
func (bs *BlobStore) ModTime(hash string) (time.Time, error) {
	if !IsValidHash(hash) {
		return time.Time{}, fmt.Errorf("blob %q: %w", hash, ErrInvalidHash)
	}
	fi, err := bs.statBlob(hash)
	if err != nil {
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}

// Stat returns the last-modified time and the ON-DISK size of a blob with one
// stat call (for a compressed blob, less than its raw size).
// The blob GC uses it over ModTime plus Size, which would stat every blob
// twice on a store that can hold millions.
func (bs *BlobStore) Stat(hash string) (modTime time.Time, size int64, err error) {
	if !IsValidHash(hash) {
		return time.Time{}, 0, fmt.Errorf("blob %q: %w", hash, ErrInvalidHash)
	}
	fi, err := bs.statBlob(hash)
	if err != nil {
		return time.Time{}, 0, err
	}
	return fi.ModTime(), fi.Size(), nil
}

// Size returns the RAW size of a blob in bytes: what Get returns, however the
// blob is stored. Bounce sizing and the backup's copy check compare it with raw
// copies. For the bytes on disk use Stat.
func (bs *BlobStore) Size(hash string) (int64, error) {
	if !IsValidHash(hash) {
		return 0, fmt.Errorf("blob %q: %w", hash, ErrInvalidHash)
	}
	fi, err := bs.statBlob(hash)
	if err != nil {
		return 0, err
	}
	if fi.Size() < blobHeaderLen {
		return fi.Size(), nil
	}
	f, compressed, rawSize, err := bs.openBlob(hash)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if compressed {
		return rawSize, nil
	}
	return fi.Size(), nil
}

// Delete removes a blob file from both the current and the legacy path.
// Returns ErrInvalidHash if hash is not a valid 64-char lowercase hex string.
func (bs *BlobStore) Delete(hash string) error {
	if !IsValidHash(hash) {
		return fmt.Errorf("blob %q: %w", hash, ErrInvalidHash)
	}
	bs.mu.Lock()
	defer bs.mu.Unlock()
	for _, path := range [2]string{bs.blobPath(hash), bs.legacyBlobPath(hash)} {
		fi, statErr := os.Stat(path)
		if err := os.Remove(path); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("deleting blob: %w", err)
		}
		if statErr == nil {
			bs.noteRemoved(fi.Size())
		}
	}
	return nil
}

// Verify re-hashes the blob content (decompressed, for a compressed blob) and
// checks it matches the filename.
func (bs *BlobStore) Verify(hash string) (bool, error) {
	// Validate before building a filesystem path, consistent with Get/Exists/
	// Delete, so a crafted hash can never traverse out of the blob directory.
	if !IsValidHash(hash) {
		return false, fmt.Errorf("invalid blob hash")
	}
	rc, err := bs.Get(hash)
	if err != nil {
		return false, fmt.Errorf("opening blob for verify: %w", err)
	}
	defer rc.Close()

	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return false, fmt.Errorf("reading blob for verify: %w", err)
	}

	actual := hex.EncodeToString(h.Sum(nil))
	return actual == hash, nil
}

func (bs *BlobStore) writeAtomically(hash string, writeFn func(*os.File) error) error {
	tmp, err := os.CreateTemp(bs.tmpDir, "blob-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()

	if err := writeFn(tmp); err != nil {
		closeErr := tmp.Close()
		removeErr := cleanupTempFile(tmpPath)
		return errors.Join(fmt.Errorf("writing blob: %w", err), closeErr, removeErr)
	}

	if err := bs.syncFile(tmp); err != nil {
		closeErr := tmp.Close()
		return errors.Join(fmt.Errorf("syncing blob: %w", err), closeErr, cleanupTempFile(tmpPath))
	}
	if err := tmp.Close(); err != nil {
		removeErr := cleanupTempFile(tmpPath)
		return errors.Join(fmt.Errorf("closing temp file: %w", err), removeErr)
	}

	// Re-check existence after write (another goroutine may have written it).
	hit, err := bs.touchIfExists(hash)
	if err != nil {
		return errors.Join(err, cleanupTempFile(tmpPath))
	}
	if hit {
		if err := cleanupTempFile(tmpPath); err != nil {
			return fmt.Errorf("cleaning duplicate blob temp file: %w", err)
		}
		return nil
	}

	destPath := bs.blobPath(hash)
	made, err := bs.mkPrefixDir(destPath)
	if err != nil {
		return errors.Join(err, cleanupTempFile(tmpPath))
	}

	var size int64
	if fi, err := os.Stat(tmpPath); err == nil {
		size = fi.Size()
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		// If rename fails because another goroutine created it, that's fine.
		if hit, touchErr := bs.touchIfExists(hash); touchErr == nil && hit {
			if err := cleanupTempFile(tmpPath); err != nil {
				return fmt.Errorf("cleaning duplicate blob temp file: %w", err)
			}
			return nil
		}
		removeErr := cleanupTempFile(tmpPath)
		return errors.Join(fmt.Errorf("renaming blob: %w", err), removeErr)
	}
	bs.noteAdded(size)
	return bs.syncPlaced(destPath, made)
}

// willCompress reports whether a blob of this raw size is a candidate for
// compression on write.
func (bs *BlobStore) willCompress(size int64) bool {
	return bs.compress.Load() && size >= minCompressSize && size <= maxCompressSize
}

// mkPrefixDir creates the prefix directories for destPath and returns the
// directories that did not exist before, outermost first, so syncPlaced can
// make their entries durable too.
func (bs *BlobStore) mkPrefixDir(destPath string) ([]string, error) {
	dir := filepath.Dir(destPath)
	var made []string
	for d := dir; d != bs.blobDir && len(d) > len(bs.blobDir); d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil {
			break
		}
		made = append([]string{d}, made...)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("creating prefix dir: %w", err)
	}
	return made, nil
}

// syncPlaced flushes the directory entry of a blob just renamed to destPath,
// and the entries of any prefix directory created for it, so the blob is not
// reported stored before its name is durable. A dedup hit on a blob written
// before this was added is not re-synced. When it fails the blob stays in
// place and counted: it is content-addressed, so a retried write finds it,
// and an unreferenced one is reclaimed by the orphan GC.
func (bs *BlobStore) syncPlaced(destPath string, made []string) error {
	if err := bs.syncDir(filepath.Dir(destPath)); err != nil {
		return fmt.Errorf("syncing blob directory: %w", err)
	}
	for _, d := range made {
		if err := bs.syncDir(filepath.Dir(d)); err != nil {
			return fmt.Errorf("syncing blob directory: %w", err)
		}
	}
	return nil
}

func cleanupTempFile(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// SetDurable chooses whether each blob write flushes its file and directory
// (the default). Only the offline bulk loader turns it off; the server never
// does.
func (bs *BlobStore) SetDurable(on bool) { bs.unsynced.Store(!on) }

func (bs *BlobStore) syncFile(f *os.File) error {
	if bs.unsynced.Load() {
		return nil
	}
	return fsx.SyncFile(f)
}

func (bs *BlobStore) syncDir(dir string) error {
	if bs.unsynced.Load() {
		return nil
	}
	return fsx.SyncDir(dir)
}

// syncPath flushes the file at path.
func syncPath(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- a temp file this store created
	if err != nil {
		return err
	}
	if err := fsx.SyncFile(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
