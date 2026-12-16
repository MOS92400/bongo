package config

import (
	"strings"
	"testing"
	"time"
)

func TestPipelineRetryDefaults(t *testing.T) {
	var c *PipelineRetryConfig
	if c.Attempts() != 10 || c.Age() != 24*time.Hour || c.Initial() != 30*time.Second || c.Max() != 30*time.Minute {
		t.Errorf("nil defaults = %d %v %v %v", c.Attempts(), c.Age(), c.Initial(), c.Max())
	}
	if err := c.validate(); err != nil {
		t.Errorf("nil block: %v", err)
	}
	c = &PipelineRetryConfig{MaxAge: "2d", InitialBackoff: "1m", MaxBackoff: "10m", MaxAttempts: 4}
	if c.Attempts() != 4 || c.Age() != 48*time.Hour || c.Initial() != time.Minute || c.Max() != 10*time.Minute {
		t.Errorf("set values = %d %v %v %v", c.Attempts(), c.Age(), c.Initial(), c.Max())
	}
}

func TestPipelineRetryValidate(t *testing.T) {
	tests := []struct {
		name string
		cfg  PipelineRetryConfig
		want string
	}{
		{"empty is fine", PipelineRetryConfig{}, ""},
		{"negative attempts", PipelineRetryConfig{MaxAttempts: -1}, "max_attempts"},
		{"bad age", PipelineRetryConfig{MaxAge: "soon"}, "max_age"},
		{"zero age", PipelineRetryConfig{MaxAge: "0s"}, "max_age"},
		{"negative backoff", PipelineRetryConfig{InitialBackoff: "-1s"}, "initial_backoff"},
		{"age below initial backoff", PipelineRetryConfig{MaxAge: "10s", InitialBackoff: "1m"}, "max_age"},
		{"cap below initial backoff", PipelineRetryConfig{InitialBackoff: "10m", MaxBackoff: "1m"}, "max_backoff"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}
