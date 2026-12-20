package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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

// A config file inside the data directory that holds a fetch key is refused by
// serve; check must refuse it with the same error, never say "config valid".
func TestConfigCheckRefusesWhatServeRefuses(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("BONGO_FETCH_CREDENTIALS_KEY", "")
	data := t.TempDir()
	body := exampleWith(t, `data_dir = "/var/lib/bongo/data"`, `data_dir = "`+data+`"`) +
		"\nfetch { credentials_key = \"" + fetchTestKey + "\" }\n"
	path := filepath.Join(data, "bongo.hcl")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	v := viper.New()
	v.Set("config", path)
	_, _, _, _, serveErr := loadServeConfigKeys(v)
	if serveErr == nil || !strings.Contains(serveErr.Error(), "fetch:") {
		t.Fatalf("serve should refuse a fetch key in a file inside the data dir, got %v", serveErr)
	}

	var out bytes.Buffer
	v = viper.New()
	v.Set("config", path)
	err := runConfigCheck(&out, v)
	if err == nil {
		t.Fatalf("check accepted a config serve refuses:\n%s", out.String())
	}
	if err.Error() != serveErr.Error() {
		t.Errorf("check error %q, serve error %q", err, serveErr)
	}
	if strings.Contains(out.String(), "config valid") {
		t.Errorf("check printed config valid:\n%s", out.String())
	}
	if strings.Contains(out.String()+err.Error(), fetchTestKey) {
		t.Error("output contains the key")
	}
}

// Check and the startup WARN read the shipped deprecation table, not a copy.
func TestDeprecatedLookupIsShippedTable(t *testing.T) {
	if reflect.ValueOf(deprecatedLookup).Pointer() != reflect.ValueOf(config.DeprecatedIn).Pointer() {
		t.Fatal("deprecatedLookup is not config.DeprecatedIn")
	}
}

// Serve logs one WARN per deprecated key the file sets, before it builds the
// agent. NewAgent fails here (storage.data_dir is a regular file), so serve
// returns after the startup logging without opening anything.
func TestServeWarnsPerDeprecatedKey(t *testing.T) {
	clearConfigEnv(t)
	dir := t.TempDir()
	notDir := filepath.Join(dir, "data")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(dir, "bongo.jsonl")
	path := writeCheckConfig(t, exampleWith(t,
		`data_dir = "/var/lib/bongo/data"`, `data_dir = "`+notDir+`"`,
		`# file = "/var/log/bongo/bongo.jsonl"`, `file = "`+logFile+`"`,
	))
	table := []config.Deprecation{
		{Key: "storage.data_dir", Since: "1.2.0", Replacement: "storage.path"},
		{Key: "telemetry.log.format", Since: "1.2.0", Reason: "always json"},
		{Key: "server.agents", Since: "1.2.0", Reason: "not set by the file"},
	}
	old := deprecatedLookup
	deprecatedLookup = func(fk config.FileKeys) []config.Deprecation { return config.DeprecatedInTable(fk, table) }
	t.Cleanup(func() {
		deprecatedLookup = old
		serveConfig = ""
		serveCmd.SilenceUsage = false
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})

	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"serve", "--config", path})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("serve started with storage.data_dir pointing at a file")
	}
	logs, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	var warned []string
	for _, line := range strings.Split(strings.TrimSpace(string(logs)), "\n") {
		var rec struct {
			Level, Msg, Key, Removal string
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not JSON: %v", err)
		}
		if rec.Msg == "deprecated config key" {
			if rec.Level != "WARN" || rec.Removal != "no earlier than 2.0" {
				t.Errorf("deprecation record: level %q, removal %q", rec.Level, rec.Removal)
			}
			warned = append(warned, rec.Key)
		}
	}
	if want := []string{"storage.data_dir", "telemetry.log.format"}; !slices.Equal(warned, want) {
		t.Fatalf("serve warned for %v, want %v", warned, want)
	}
}

// A bad pipeline block is refused by serve, so check must refuse it with the
// same error and never say "config valid".
func TestConfigCheckRefusesBadPipeline(t *testing.T) {
	clearConfigEnv(t)
	path := writeCheckConfig(t, exampleWith(t, "workers              = 5", "workers              = 0"))
	v := viper.New()
	v.Set("config", path)
	_, _, _, _, serveErr := loadServeConfigKeys(v)
	if serveErr == nil || !strings.Contains(serveErr.Error(), "pipeline.workers") {
		t.Fatalf("serve should refuse pipeline.workers = 0, got %v", serveErr)
	}

	var out bytes.Buffer
	v2 := viper.New()
	v2.Set("config", path)
	err := runConfigCheck(&out, v2)
	if err == nil || err.Error() != serveErr.Error() {
		t.Fatalf("check error = %v, want %v", err, serveErr)
	}
	if !strings.Contains(out.String(), "config file: "+path) {
		t.Errorf("output does not name the file:\n%s", out.String())
	}
	if strings.Contains(out.String(), "config valid") {
		t.Errorf("check said valid:\n%s", out.String())
	}

	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		configCheckFile = ""
	})
	var cout bytes.Buffer
	rootCmd.SetOut(&cout)
	rootCmd.SetErr(&cout)
	rootCmd.SetArgs([]string{"config", "check", "--config", path})
	if err := rootCmd.Execute(); err == nil {
		t.Error("config check command returned nil, want a non-nil error (exit 1)")
	}
}
