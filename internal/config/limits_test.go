package config

import (
	"os"
	"runtime"
	"testing"
	"time"
)

func TestLimitsDefaults(t *testing.T) {
	for _, c := range []*Config{nil, {}, {Limits: &LimitsConfig{}}} {
		if got := c.AuthSlots(); got != runtime.GOMAXPROCS(0) {
			t.Errorf("AuthSlots = %d", got)
		}
		if got := c.TLSHandshakeSlots(); got != 2*runtime.GOMAXPROCS(0) {
			t.Errorf("TLSHandshakeSlots = %d", got)
		}
		if c.AuthWait() != DefaultLimitWait || c.TLSHandshakeWait() != DefaultLimitWait {
			t.Errorf("waits = %v, %v", c.AuthWait(), c.TLSHandshakeWait())
		}
	}
}

func TestLimitsSet(t *testing.T) {
	c := &Config{Limits: &LimitsConfig{AuthConcurrency: 3, AuthWait: "500ms", TLSHandshakeConcurrency: 7, TLSHandshakeWait: "1s"}}
	if c.AuthSlots() != 3 || c.TLSHandshakeSlots() != 7 || c.AuthWait() != 500*time.Millisecond || c.TLSHandshakeWait() != time.Second {
		t.Fatalf("got %d %d %v %v", c.AuthSlots(), c.TLSHandshakeSlots(), c.AuthWait(), c.TLSHandshakeWait())
	}
}

func TestValidateLimits(t *testing.T) {
	tests := []struct {
		name    string
		l       *LimitsConfig
		wantErr bool
	}{
		{"absent", nil, false},
		{"empty", &LimitsConfig{}, false},
		{"good", &LimitsConfig{AuthConcurrency: 8, AuthWait: "2s", TLSHandshakeConcurrency: 16, TLSHandshakeWait: "5s"}, false},
		{"negative auth", &LimitsConfig{AuthConcurrency: -1}, true},
		{"huge auth", &LimitsConfig{AuthConcurrency: maxLimitSlots + 1}, true},
		{"negative tls", &LimitsConfig{TLSHandshakeConcurrency: -1}, true},
		{"bad wait", &LimitsConfig{AuthWait: "soon"}, true},
		{"zero wait", &LimitsConfig{TLSHandshakeWait: "0s"}, true},
		{"long wait", &LimitsConfig{AuthWait: "5m"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Limits: tt.l}
			if err := c.validateLimits(); (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestLimitsBlockLoadsAndValidates(t *testing.T) {
	const base = `
server {
  role = "dev"
}
cluster {
  raft {}
  gossip {}
  tls {}
}
storage {
  pebble {}
}
smtp {
  tls {}
  limits {}
  relay {}
  dkim {}
}
imap {}
pop3 {}
web {
  tls {}
}
caldav {}
antispam {
  builtin {
    enabled = true
  }
  rspamd {
    enabled = false
  }
}
antivirus {
  clamav {}
}
pipeline {}
telemetry {
  prometheus {}
  log {}
}
limits {
  auth_concurrency = 4
  auth_wait = "2s"
  tls_handshake_concurrency = 9
}
`
	path := t.TempDir() + "/config.hcl"
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if cfg.AuthSlots() != 4 || cfg.AuthWait() != 2*time.Second || cfg.TLSHandshakeSlots() != 9 || cfg.TLSHandshakeWait() != DefaultLimitWait {
		t.Fatalf("got %d %v %d %v", cfg.AuthSlots(), cfg.AuthWait(), cfg.TLSHandshakeSlots(), cfg.TLSHandshakeWait())
	}
}
