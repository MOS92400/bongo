package auth

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"sync"
	"time"
)

// DAV clients send HTTP Basic credentials with every request, and an IMAP
// client opens several connections that each log in, so without a cache each
// one costs a bcrypt comparison. verifiedCache remembers, for a short time,
// that an exact credential matched an exact stored hash; it skips only that
// comparison. Everything else on the protocol path (login lookup, profile
// read, standing, feature switch, app password record read, directory
// liveness, enforcement of app passwords) still runs on every login. One cache
// serves DAV, IMAP, POP3 and SMTP submission. See "Verified-credential cache"
// in docs/design/auth.md.
const (
	// verifiedCacheTTL is measured from the bcrypt comparison that succeeded;
	// a hit does not extend it.
	verifiedCacheTTL = 5 * time.Minute
	// verifiedCacheMax bounds the entries held per process. An entry is about
	// 150 bytes, so the bound is roughly 10 MiB: room for a reconnect wave
	// over many thousands of accounts. Eviction is O(1), see add.
	verifiedCacheMax = 65536
	// bcryptMaxPassword is the length beyond which bcrypt ignores bytes. A
	// longer secret is never cached: one valid credential with varying
	// ignored suffixes would otherwise fill the cache.
	bcryptMaxPassword = 72
)

// Credential kinds in the cache key.
const (
	credAccount     = "account"
	credAppPassword = "app"
)

// verifiedEntry is one cached comparison.
type verifiedEntry struct {
	key [sha256.Size]byte
	// bindingDigest is SHA-256 of the binding the credential verified under:
	// the stored hash and, for an account password, the protocol epoch. A hit
	// needs the current binding to match it, so a password change, an app
	// password rewrite, or a flip of require_app_passwords invalidates the
	// entry.
	bindingDigest [sha256.Size]byte
	expires       time.Time
}

// verifiedCache is node-local memory only: nothing in it reaches Pebble,
// Raft, a backup or a log. Keys are HMAC-SHA256 under a per-process random
// key, so neither the password nor anything reversible is held.
//
// order holds the entries oldest first. The TTL is fixed, so that is also
// expiry order, and add can drop expired and surplus entries from the front
// without scanning.
type verifiedCache struct {
	mu      sync.Mutex
	hmacKey [32]byte
	entries map[[sha256.Size]byte]*list.Element
	order   *list.List
	now     func() time.Time
	ttl     time.Duration
	max     int
}

func newVerifiedCache() *verifiedCache {
	c := &verifiedCache{
		entries: make(map[[sha256.Size]byte]*list.Element),
		order:   list.New(),
		now:     time.Now,
		ttl:     verifiedCacheTTL,
		max:     verifiedCacheMax,
	}
	// crypto/rand.Read never returns an error (Go 1.24+): it aborts the
	// process if the system source fails.
	_, _ = rand.Read(c.hmacKey[:])
	return c
}

// key binds the entry to one user, one credential (the account password, or
// one app password by its lookup id) and the presented secret. Every field is
// length-prefixed so no two different tuples share an encoding.
func (c *verifiedCache) key(userID, kind, credID, secret string) [sha256.Size]byte {
	m := hmac.New(sha256.New, c.hmacKey[:])
	for _, f := range []string{userID, kind, credID, secret} {
		writeField(m, f)
	}
	var k [sha256.Size]byte
	m.Sum(k[:0])
	return k
}

func writeField(h hash.Hash, s string) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(s)))
	h.Write(n[:])
	h.Write([]byte(s))
}

// hit reports whether k verified under exactly binding within the TTL. A
// stale or mismatched entry is dropped.
func (c *verifiedCache) hit(k [sha256.Size]byte, binding []byte) bool {
	digest := sha256.Sum256(binding)
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[k]
	if !ok {
		return false
	}
	e := el.Value.(*verifiedEntry)
	if !c.now().Before(e.expires) || subtle.ConstantTimeCompare(e.bindingDigest[:], digest[:]) != 1 {
		c.remove(el)
		return false
	}
	return true
}

func (c *verifiedCache) remove(el *list.Element) {
	delete(c.entries, el.Value.(*verifiedEntry).key)
	c.order.Remove(el)
}

// add records a successful comparison of k under binding. Only call it after
// bcrypt accepted the credential: failures are never cached.
//
// Every insert first drops the expired entries at the front of the list, so no
// entry outlives its TTL by more than the time to the next insert, and the
// work per insert is bounded by what expired since the last one. If the cache
// is still full, the oldest entry goes.
func (c *verifiedCache) add(k [sha256.Size]byte, binding []byte) {
	now := c.now()
	e := &verifiedEntry{key: k, bindingDigest: sha256.Sum256(binding), expires: now.Add(c.ttl)}
	c.mu.Lock()
	defer c.mu.Unlock()
	for front := c.order.Front(); front != nil && !now.Before(front.Value.(*verifiedEntry).expires); front = c.order.Front() {
		c.remove(front)
	}
	if old, exists := c.entries[k]; exists {
		c.remove(old)
	}
	for c.order.Len() >= c.max && c.order.Len() > 0 {
		c.remove(c.order.Front())
	}
	c.entries[k] = c.order.PushBack(e)
}

func (c *verifiedCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// compareVerified is the gated bcrypt comparison with the cache in front: a
// hit skips the comparison and takes no slot, a successful comparison is
// recorded, a failure is not. binding is what an entry stays valid under (see
// verifiedEntry). A nil cache, or a secret longer than bcrypt reads, always
// compares. The error is ErrBusy when no comparison slot was free in time.
func compareVerified(c *verifiedCache, userID, kind, credID string, storedHash, binding []byte, secret string) error {
	if c == nil || len(secret) > bcryptMaxPassword {
		return compareGated(storedHash, []byte(secret))
	}
	k := c.key(userID, kind, credID, secret)
	if c.hit(k, binding) {
		return nil
	}
	if err := compareGated(storedHash, []byte(secret)); err != nil {
		return err
	}
	c.add(k, binding)
	return nil
}
