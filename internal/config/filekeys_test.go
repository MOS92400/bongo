package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2/hclsimple"
)

func TestParseFileKeys(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []string
		not  []string
	}{
		{
			name: "attribute",
			src:  "antispam {\n  builtin {\n    threshold = 0.4\n  }\n}\n",
			want: []string{"antispam.builtin.threshold"},
			not:  []string{"antispam.builtin.high_threshold", "antispam.builtin.enabled"},
		},
		{
			name: "nested block with several attributes",
			src:  "antivirus {\n  clamav {\n    enabled = true\n    socket = \"/run/clamd.sock\"\n  }\n}\n",
			want: []string{"antivirus.clamav.enabled", "antivirus.clamav.socket"},
			not:  []string{"antivirus.clamav.on_failure"},
		},
		{
			name: "zone labels mark the zone list",
			src:  "antispam {\n  dnsbl {\n    zone \"zen.example\" {\n      weight = 0.3\n    }\n  }\n}\n",
			want: []string{"antispam.dnsbl.zone", "antispam.dnsbl.zone.weight"},
			not:  []string{"antispam.dnsbl.enabled"},
		},
		{
			name: "empty block marks nothing",
			src:  "antispam {\n  rspamd {}\n}\n",
			not:  []string{"antispam.rspamd", "antispam.rspamd.enabled", "antispam.rspamd.url"},
		},
		{
			name: "absent block marks nothing",
			src:  "server {\n  role = \"server\"\n}\n",
			want: []string{"server.role"},
			not:  []string{"antispam.builtin.threshold", "smtp.greylisting.enabled"},
		},
		{
			name: "stage labels mark the stage list",
			src:  "pipeline {\n  stage \"antispam\" {\n    enabled = true\n  }\n}\n",
			want: []string{"pipeline.stage"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fk, err := ParseFileKeys("test.hcl", []byte(tc.src))
			if err != nil {
				t.Fatalf("ParseFileKeys: %v", err)
			}
			for _, k := range tc.want {
				if !fk.Has(k) {
					t.Errorf("key %q not recorded; got %v", k, fk)
				}
			}
			for _, k := range tc.not {
				if fk.Has(k) {
					t.Errorf("key %q recorded but the file does not set it", k)
				}
			}
		})
	}
}

func TestParseFileKeysErrorHidesSource(t *testing.T) {
	_, err := ParseFileKeys("bad.hcl", []byte("web {\n  session_secret = \"SENTINEL-SECRET\n}\n"))
	if err == nil {
		t.Fatal("expected a parse error")
	}
	if got := err.Error(); containsAny(got, "SENTINEL-SECRET") {
		t.Errorf("error echoes source text: %q", got)
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// FileKeys must not be a Config field: Diff reflects over every field, and an
// untagged or unexported one would be reported as an unclassified key (or
// panic). A config loaded with keys diffs as equal to its own clone.
func TestFileKeysDoNotAffectDiff(t *testing.T) {
	typ := reflect.TypeOf(Config{})
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Type == reflect.TypeOf(FileKeys{}) {
			t.Fatalf("Config field %s holds FileKeys", f.Name)
		}
		if f.Tag.Get("hcl") == "" {
			t.Errorf("Config field %s has no hcl tag; Diff would misreport it", f.Name)
		}
	}

	path := filepath.Join("..", "..", "deploy", "bongo.prod.hcl")
	cfg, _, fk, err := LoadFileWithKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"antispam.builtin.threshold", "antispam.rspamd.enabled", "pipeline.stage"} {
		if !fk.Has(k) {
			t.Errorf("prod file sets %s but it was not recorded", k)
		}
	}
	for _, k := range []string{"antispam.spamassassin.enabled", "smtp.greylisting.enabled", "antispam.dnsbl.zone"} {
		if fk.Has(k) {
			t.Errorf("prod file does not set %s", k)
		}
	}
	hot, restart, noop := Diff(cfg, Clone(cfg))
	if len(hot)+len(restart)+len(noop) != 0 {
		t.Errorf("Diff of a config and its clone: hot=%v restart=%v noop=%v", hot, restart, noop)
	}
	// LoadFile still works and agrees.
	cfg2, _, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.Antispam.Builtin.Threshold != 0.5 || !cfg2.Antispam.Builtin.Enabled {
		t.Errorf("LoadFile threshold %v enabled %v", cfg2.Antispam.Builtin.Threshold, cfg2.Antispam.Builtin.Enabled)
	}
}

func TestRspamdConfigValidate(t *testing.T) {
	tests := []struct {
		name string
		r    RspamdConfig
		ok   bool
	}{
		{"defaults", RspamdConfig{}, true},
		{"timeout", RspamdConfig{Timeout: "10s"}, true},
		{"timeout too small", RspamdConfig{Timeout: "1ms"}, false},
		{"timeout too large", RspamdConfig{Timeout: "1h"}, false},
		{"timeout garbage", RspamdConfig{Timeout: "soon"}, false},
		{"password", RspamdConfig{Password: "s3cret"}, true},
		{"password with newline", RspamdConfig{Password: "a\nX-Injected: 1"}, false},
		{"learn url", RspamdConfig{LearnURL: "http://rspamd:11334"}, true},
		{"learn url scheme", RspamdConfig{LearnURL: "ftp://rspamd"}, false},
		{"learn url no host", RspamdConfig{LearnURL: "http://"}, false},
		{"learn url user info", RspamdConfig{LearnURL: "http://u:p@rspamd:11334"}, false},
		{"learn password", RspamdConfig{LearnPassword: "s3cret"}, true},
		{"learn password with newline", RspamdConfig{LearnPassword: "a\nX-Injected: 1"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.r.validate()
			if (err == nil) != tc.ok {
				t.Fatalf("validate() = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && tc.r.Password != "" && containsAny(err.Error(), tc.r.Password) {
				t.Errorf("error echoes the password: %v", err)
			}
			if err != nil && tc.r.LearnPassword != "" && containsAny(err.Error(), tc.r.LearnPassword) {
				t.Errorf("error echoes the learn password: %v", err)
			}
		})
	}
}

func TestRspamdLearnDefaults(t *testing.T) {
	var r RspamdConfig
	if r.LearnEnabled {
		t.Error("learning must be off by default")
	}
	if got := r.RspamdLearnURL(); got != "http://localhost:11334" {
		t.Errorf("default learn url = %q", got)
	}
	r.LearnURL = "http://rspamd:11334/"
	if got := r.RspamdLearnURL(); got != "http://rspamd:11334" {
		t.Errorf("learn url = %q, want the trailing slash trimmed", got)
	}
}

func TestGreylistTimingProblem(t *testing.T) {
	const m, h = time.Minute, time.Hour
	tests := []struct {
		d, w, l time.Duration
		want    string
	}{
		{5 * m, 4 * h, 864 * h, ""},
		{0, 4 * h, 864 * h, "delay"},
		{2 * h, 4 * h, 864 * h, "delay"},
		{5 * m, 5 * m, 864 * h, "retry_window"},
		{5 * m, 4 * h, 1 * h, "pass_lifetime"},
	}
	for _, tc := range tests {
		if got := GreylistTimingProblem(tc.d, tc.w, tc.l); got != tc.want {
			t.Errorf("GreylistTimingProblem(%v,%v,%v) = %q, want %q", tc.d, tc.w, tc.l, got, tc.want)
		}
	}
}

func TestLoadFileBoundsTheRead(t *testing.T) {
	base, err := os.ReadFile(filepath.Join("..", "..", "deploy", "bongo.prod.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	const marker = "# marker-not-in-error\n"
	head := string(base) + "\n" + marker
	tests := []struct {
		name string
		size int
		ok   bool
	}{
		{"well under", len(head) + 10, true},
		{"exactly the limit", MaxConfigFileBytes, true},
		{"one byte over", MaxConfigFileBytes + 1, false},
		{"far over", 3 * MaxConfigFileBytes, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// A valid file padded to size with one comment line.
			pad := tc.size - len(head) - 2
			src := head + "#" + strings.Repeat("x", pad) + "\n"
			if len(src) != tc.size {
				t.Fatalf("built %d bytes, want %d", len(src), tc.size)
			}
			path := filepath.Join(t.TempDir(), "bongo.hcl")
			if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, err := LoadFile(path)
			_, _, _, errKeys := LoadFileWithKeys(path)
			if tc.ok {
				if err != nil || errKeys != nil {
					t.Fatalf("LoadFile = %v, LoadFileWithKeys = %v; want accepted", err, errKeys)
				}
				return
			}
			for _, e := range []error{err, errKeys} {
				if e == nil {
					t.Fatal("an oversized file was accepted")
				}
				if !strings.Contains(e.Error(), "larger than") {
					t.Errorf("error %q does not say the file is too large", e)
				}
				if strings.Contains(e.Error(), "marker-not-in-error") || strings.Contains(e.Error(), "xxxx") {
					t.Errorf("error echoes the file contents: %q", e)
				}
			}
		})
	}
}

// A .json file decodes as JSON, but the keys are parsed as native HCL, which
// cannot read it. The load must fail rather than hand back the decoded config
// with no file keys, which would let every stored setting override the file.
func TestLoadFileWithKeysRefusesJSON(t *testing.T) {
	const secret = "json-secret-value-zz7"
	src := `{
  "server": {"role": "server", "name": "mail-01"},
  "cluster": {"raft": {}, "gossip": {}, "tls": {}},
  "storage": {"data_dir": "/var/lib/bongo", "pebble": {}},
  "smtp": {"tls": {}, "limits": {}, "relay": {}, "dkim": {}},
  "imap": {},
  "pop3": {},
  "web": {"session_secret": "` + secret + `", "tls": {}},
  "caldav": {},
  "antispam": {"builtin": {"threshold": 0.4}, "rspamd": {}},
  "antivirus": {"clamav": {}},
  "pipeline": {},
  "telemetry": {"prometheus": {}, "log": {}}
}
`
	path := filepath.Join(t.TempDir(), "bongo.json")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	// Precondition: the file itself decodes, so any failure is the key parse.
	if err := hclsimple.Decode(path, []byte(src), nil, Defaults()); err != nil {
		t.Fatalf("precondition: the JSON config does not decode: %v", err)
	}
	cfg, _, fk, err := LoadFileWithKeys(path)
	if err == nil {
		t.Fatalf("LoadFileWithKeys accepted a JSON file (keys %v)", fk)
	}
	if !strings.Contains(err.Error(), "parsing config file keys") {
		t.Errorf("error = %q, want a key parse failure", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error echoes the file contents: %q", err)
	}
	if cfg != nil || fk != nil {
		t.Errorf("got config %v and keys %v alongside the error, want nil", cfg != nil, fk)
	}
}
