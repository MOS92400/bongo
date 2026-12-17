package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/bongo-project/bongo/internal/config"
)

const secretSentinel = "SENTINEL-s3cr3t-value-9f2"

func clearConfigEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"BONGO_CONFIG", "BONGO_ROLE", "BONGO_BIND", "BONGO_JOIN", "BONGO_LOG-LEVEL"} {
		t.Setenv(k, "")
	}
}

// exampleWith returns the shipped example config (which serve accepts) with
// each old string replaced once by its new one.
func exampleWith(t *testing.T, repl ...string) string {
	t.Helper()
	b, err := os.ReadFile("../../deploy/bongo.example.hcl")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for i := 0; i < len(repl); i += 2 {
		if !strings.Contains(s, repl[i]) {
			t.Fatalf("example config lacks %q", repl[i])
		}
		s = strings.Replace(s, repl[i], repl[i+1], 1)
	}
	return s
}

func writeCheckConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bongo.hcl")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigCheck(t *testing.T) {
	deprecated := []config.Deprecation{{Key: "web.session_secret", Since: "1.2.0", Replacement: "web.new_secret"}}
	tests := []struct {
		name    string
		body    string
		inject  bool
		wantErr string
		wantOut []string
	}{
		{
			name:    "valid",
			body:    exampleWith(t),
			wantOut: []string{"config file:", "config valid"},
		},
		{
			name:    "invalid",
			body:    exampleWith(t, `role = "server"`, `role = "bogus"`, "web {\n", "web {\n"+`  session_secret = "`+secretSentinel+`"`+"\n"),
			wantErr: `server.role: unknown role "bogus"`,
		},
		{
			name:    "deprecated key",
			body:    exampleWith(t, "web {\n", "web {\n"+`  session_secret = "`+secretSentinel+`"`+"\n", "rspamd {\n    enabled = false\n", "rspamd {\n    enabled = false\n"+`    password = "`+secretSentinel+`"`+"\n"),
			inject:  true,
			wantOut: []string{"deprecated: web.session_secret (since 1.2.0): use web.new_secret", "config valid"},
		},
		{
			name:    "syntax error next to secret",
			body:    exampleWith(t, "web {\n", "web {\n"+`  session_secret = "`+secretSentinel+`"`+"\n  = =\n"),
			wantErr: "loading config",
		},
		{
			name:    "type mismatch on secret",
			body:    exampleWith(t, "web {\n", "web {\n"+`  session_secret = ["`+secretSentinel+`"]`+"\n"),
			wantErr: "loading config",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearConfigEnv(t)
			if tt.inject {
				old := deprecatedLookup
				deprecatedLookup = func(fk config.FileKeys) []config.Deprecation {
					return config.DeprecatedInTable(fk, deprecated)
				}
				t.Cleanup(func() { deprecatedLookup = old })
			}
			path := writeCheckConfig(t, tt.body)
			var out bytes.Buffer
			v := viper.New()
			v.Set("config", path)
			err := runConfigCheck(&out, v)
			text := out.String()
			if err != nil {
				text += err.Error()
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("want error containing %q, got %v", tt.wantErr, err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			for _, w := range tt.wantOut {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output missing %q:\n%s", w, out.String())
				}
			}
			if strings.Contains(text, secretSentinel) {
				t.Errorf("secret value leaked:\n%s", text)
			}
		})
	}
}

func TestConfigCheckCommandExitStatus(t *testing.T) {
	clearConfigEnv(t)
	good := writeCheckConfig(t, exampleWith(t))
	bad := writeCheckConfig(t, exampleWith(t, `role = "server"`, `role = "bogus"`))
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		configCheckFile = ""
	})
	for path, wantErr := range map[string]bool{good: false, bad: true} {
		var out bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&out)
		rootCmd.SetArgs([]string{"config", "check", "--config", path})
		err := rootCmd.Execute()
		if (err != nil) != wantErr {
			t.Errorf("%s: err = %v, want error %v", path, err, wantErr)
		}
		// The file is named whether or not it is valid.
		if !strings.Contains(out.String(), "config file: "+path) {
			t.Errorf("%s: output does not name the file:\n%s", path, out.String())
		}
	}
}

func TestLogDeprecatedKeysWarnsPerKey(t *testing.T) {
	table := []config.Deprecation{
		{Key: "web.session_secret", Since: "1.2.0", Replacement: "web.new_secret"},
		{Key: "antispam.rspamd.password", Since: "1.2.0", Reason: "moved"},
		{Key: "server.name", Since: "1.2.0", Replacement: "x"},
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	fk := config.FileKeys{"web.session_secret": true, "antispam.rspamd.password": true}
	logDeprecatedFrom(logger, config.DeprecatedInTable(fk, table))
	out := buf.String()
	if n := strings.Count(out, "level=WARN"); n != 2 {
		t.Fatalf("want 2 WARN lines, got %d:\n%s", n, out)
	}
	for _, w := range []string{"key=antispam.rspamd.password", "key=web.session_secret", "use web.new_secret"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
	buf.Reset()
	logDeprecatedKeys(logger, fk)
	if buf.Len() != 0 {
		t.Errorf("shipped table is empty, but logged: %s", buf.String())
	}
}
