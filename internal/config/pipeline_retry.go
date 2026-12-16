package config

import (
	"fmt"
	"time"
)

// PipelineRetryConfig bounds the retry of a pipeline stage that fails
// temporarily (docs/design/mail.md, "Temporary failures"). The block is
// optional and a key left empty or zero takes its default. Every key needs a
// restart.
//
// An older binary stops at startup on an unknown "retry" block inside
// "pipeline": upgrade every node before setting it. An older binary also
// ignores the retry state it finds in a spooled envelope and processes the
// envelope at once.
type PipelineRetryConfig struct {
	// MaxAttempts is the number of failed attempts after which the envelope
	// moves to the error spool. Default 10.
	MaxAttempts int `hcl:"max_attempts,optional" mapstructure:"max_attempts"`
	// MaxAge is how long after receipt an envelope may keep retrying (a Go
	// duration or whole days). Default 24h. It must not be shorter than
	// initial_backoff.
	MaxAge string `hcl:"max_age,optional" mapstructure:"max_age"`
	// InitialBackoff is the wait after the first failure; it doubles after
	// each further one up to max_backoff. Default 30s.
	InitialBackoff string `hcl:"initial_backoff,optional" mapstructure:"initial_backoff"`
	// MaxBackoff caps the doubling wait. Default 30m; at least initial_backoff.
	MaxBackoff string `hcl:"max_backoff,optional" mapstructure:"max_backoff"`
}

const (
	defaultRetryMaxAttempts    = 10
	defaultRetryMaxAge         = 24 * time.Hour
	defaultRetryInitialBackoff = 30 * time.Second
	defaultRetryMaxBackoff     = 30 * time.Minute
)

// retryDuration parses one duration key; an empty or bad value gives def.
func retryDuration(v string, def time.Duration) time.Duration {
	if v == "" {
		return def
	}
	d, err := parseRetention(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

// Attempts returns the attempt bound. Nil-safe.
func (c *PipelineRetryConfig) Attempts() int {
	if c == nil || c.MaxAttempts <= 0 {
		return defaultRetryMaxAttempts
	}
	return c.MaxAttempts
}

// Age returns the age bound. Nil-safe.
func (c *PipelineRetryConfig) Age() time.Duration {
	if c == nil {
		return defaultRetryMaxAge
	}
	return retryDuration(c.MaxAge, defaultRetryMaxAge)
}

// Initial returns the first backoff. Nil-safe.
func (c *PipelineRetryConfig) Initial() time.Duration {
	if c == nil {
		return defaultRetryInitialBackoff
	}
	return retryDuration(c.InitialBackoff, defaultRetryInitialBackoff)
}

// Max returns the backoff cap. Nil-safe.
func (c *PipelineRetryConfig) Max() time.Duration {
	if c == nil {
		return defaultRetryMaxBackoff
	}
	return retryDuration(c.MaxBackoff, defaultRetryMaxBackoff)
}

func (c *PipelineRetryConfig) validate() error {
	if c == nil {
		return nil
	}
	if c.MaxAttempts < 0 {
		return fmt.Errorf("pipeline.retry.max_attempts must be >= 1 (or unset), got %d", c.MaxAttempts)
	}
	for _, k := range []struct{ key, v string }{
		{"max_age", c.MaxAge}, {"initial_backoff", c.InitialBackoff}, {"max_backoff", c.MaxBackoff},
	} {
		if k.v == "" {
			continue
		}
		if d, err := parseRetention(k.v); err != nil || d <= 0 {
			return fmt.Errorf("pipeline.retry.%s: invalid value %q (use a positive duration like \"30s\" or whole days like \"1d\")", k.key, k.v)
		}
	}
	if c.Age() < c.Initial() {
		return fmt.Errorf("pipeline.retry.max_age (%s) must be at least pipeline.retry.initial_backoff (%s)", c.Age(), c.Initial())
	}
	if c.Max() < c.Initial() {
		return fmt.Errorf("pipeline.retry.max_backoff (%s) must be at least pipeline.retry.initial_backoff (%s)", c.Max(), c.Initial())
	}
	return nil
}
