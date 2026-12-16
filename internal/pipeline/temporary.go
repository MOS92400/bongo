package pipeline

import (
	"errors"
	"time"
)

// ErrTemporary marks a stage failure that a later attempt may cure and that
// left nothing behind a retry could repeat. The runner re-queues such an
// envelope with backoff instead of moving it to error/. Anything not marked is
// permanent, which is the behaviour before retries existed.
//
// Only mark an error temporary when no write of this run can have committed
// without being recorded in env.DeliveredDestinations. A failure whose write
// may have committed (a Raft timeout, a lost leadership) stays permanent.
// Scanner stages never mark an error: their outage paths return verdicts that
// follow the configured failure policy (docs/design/mail.md).
var ErrTemporary = errors.New("temporary failure")

type temporaryError struct{ err error }

func (e *temporaryError) Error() string        { return e.err.Error() }
func (e *temporaryError) Unwrap() error        { return e.err }
func (e *temporaryError) Is(target error) bool { return target == ErrTemporary }

// Temporary wraps err so that errors.Is(err, ErrTemporary) holds. The text and
// the wrapped chain are unchanged. A nil err stays nil.
func Temporary(err error) error {
	if err == nil {
		return nil
	}
	return &temporaryError{err: err}
}

// RetryPolicy bounds the retry of temporary failures.
type RetryPolicy struct {
	// MaxAttempts is the number of failed attempts after which the envelope
	// goes to error/.
	MaxAttempts int
	// MaxAge is how long after received_at an envelope may keep retrying. It
	// is ignored for an envelope with no received_at.
	MaxAge time.Duration
	// InitialBackoff is the wait after the first failure; it doubles for each
	// further one up to MaxBackoff.
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

// DefaultRetryPolicy is used when the runner is given no policy.
var DefaultRetryPolicy = RetryPolicy{
	MaxAttempts:    10,
	MaxAge:         24 * time.Hour,
	InitialBackoff: 30 * time.Second,
	MaxBackoff:     30 * time.Minute,
}

// backoff returns the wait after the given number of failed attempts (>= 1).
func (p RetryPolicy) backoff(attempts int) time.Duration {
	d := p.InitialBackoff
	for i := 1; i < attempts && d < p.MaxBackoff; i++ {
		d *= 2
	}
	return min(d, p.MaxBackoff)
}

// knownStages is the fixed label set for the failure and retry metrics.
var knownStages = map[string]bool{
	"antispam": true, "antivirus": true, "rules": true,
	"attachment_policy": true, "deliver": true,
}

// stageLabel maps a stage name to a bounded metric label.
func stageLabel(name string) string {
	if knownStages[name] {
		return name
	}
	return "other"
}
