package auth

import (
	"errors"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/bongo-project/bongo/internal/observability"
)

// ErrBusy means the node has no free password-check slot: every slot stayed
// taken for the whole wait. It is not a verdict on the credential. Callers map
// it to their protocol's temporary error, and must not count it as a failed
// login in any limiter or log it as one. It is returned the same way for an
// unknown user, the dummy-hash paths and a real user, so it reveals nothing
// about the account.
var ErrBusy = errors.New("authentication busy, try again")

// DefaultAuthWait is how long a password check waits for a slot. It is well
// under the usual client timeout of 30 seconds or more.
const DefaultAuthWait = 3 * time.Second

// gate is a counting semaphore with a bounded wait.
type gate struct {
	slots chan struct{}
	wait  time.Duration
}

func newGate(slots int, wait time.Duration) *gate {
	return &gate{slots: make(chan struct{}, slots), wait: wait}
}

// acquire takes a slot, waiting at most g.wait. It reports whether it got one.
func (g *gate) acquire() bool {
	select {
	case g.slots <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(g.wait)
	defer t.Stop()
	select {
	case g.slots <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

func (g *gate) release() { <-g.slots }

// bcryptGate bounds concurrent bcrypt comparisons on this node. bcrypt is pure
// CPU, so the default is one slot per processor.
var bcryptGate atomic.Pointer[gate]

func init() { SetAuthLimit(0, 0) }

// SetAuthLimit sets the number of concurrent password checks and how long one
// waits for a slot. Zero for either selects the default (GOMAXPROCS slots,
// DefaultAuthWait). Call it before serving; checks already running finish on
// the gate they started with.
func SetAuthLimit(slots int, wait time.Duration) {
	if slots <= 0 {
		slots = runtime.GOMAXPROCS(0)
	}
	if wait <= 0 {
		wait = DefaultAuthWait
	}
	bcryptGate.Store(newGate(slots, wait))
}

// compareGated is compareHash behind the node-wide gate. Every bcrypt
// comparison on a login path goes through it, the dummy-hash ones included, so
// a saturated node answers busy for any login and the answer carries no
// information about the account.
func compareGated(hash, password []byte) error {
	g := bcryptGate.Load()
	if !g.acquire() {
		observability.AuthBusy.Inc()
		return ErrBusy
	}
	defer g.release()
	return compareHash(hash, password)
}

// busyOr maps a comparison error to what a caller returns: ErrBusy stays
// ErrBusy, anything else is a wrong credential.
func busyOr(err error) error {
	if errors.Is(err, ErrBusy) {
		return ErrBusy
	}
	return ErrBadCredentials
}
