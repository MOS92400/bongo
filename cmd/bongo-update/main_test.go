package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func withVersion(t *testing.T, v string) {
	t.Helper()
	old := buildVersion
	buildVersion = v
	t.Cleanup(func() { buildVersion = old })
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name    string
		version string
		args    []string
		env     map[string]string
		wantErr string
		want    settings
	}{
		{
			name: "defaults from the release build", version: "v0.17.0",
			want: settings{listen: ":8080", metricsListen: "127.0.0.1:9090", cfg: config{Latest: "0.17.0", ReleaseNotesURL: "https://update.bongo-project.org/releases/0.17.0"}},
		},
		{name: "dev build refuses", version: "dev", wantErr: "latest is not set"},
		{name: "describe build refuses", version: "v0.17.0-3-gabcdef", wantErr: "latest is not set"},
		{name: "pre-release build refuses", version: "v0.17.0-rc.1", wantErr: "latest is not set"},
		{
			name: "pre-release build with explicit latest", version: "v0.17.0-rc.1",
			args: []string{"--latest", "0.16.2"},
			want: settings{listen: ":8080", metricsListen: "127.0.0.1:9090", cfg: config{Latest: "0.16.2", ReleaseNotesURL: "https://update.bongo-project.org/releases/0.16.2"}},
		},
		{name: "double v latest names latest", version: "dev", args: []string{"--latest", "vv0.17.0"}, wantErr: "latest is not a semantic version"},
		{
			name: "env used when no flag", version: "dev",
			env: map[string]string{
				"BONGO_UPDATE_LATEST": "v1.2.3", "BONGO_UPDATE_LISTEN": "127.0.0.1:9", "BONGO_UPDATE_SECURITY": "true",
				"BONGO_UPDATE_RELEASE_NOTES_URL": "https://n.example/x", "BONGO_UPDATE_METRICS_LISTEN": "10.0.0.5:9100",
			},
			want: settings{listen: "127.0.0.1:9", metricsListen: "10.0.0.5:9100", cfg: config{Latest: "1.2.3", ReleaseNotesURL: "https://n.example/x", Security: true}},
		},
		{
			name: "flag beats env", version: "dev",
			args: []string{"--latest", "2.0.0", "--security=false", "--listen", ":1", "--metrics-listen", "127.0.0.1:3"},
			env:  map[string]string{"BONGO_UPDATE_LATEST": "1.0.0", "BONGO_UPDATE_SECURITY": "true", "BONGO_UPDATE_LISTEN": ":2", "BONGO_UPDATE_METRICS_LISTEN": "127.0.0.1:4"},
			want: settings{listen: ":1", metricsListen: "127.0.0.1:3", cfg: config{Latest: "2.0.0", ReleaseNotesURL: "https://update.bongo-project.org/releases/2.0.0"}},
		},
		{name: "metrics on the listen address refused", version: "v1.0.0", args: []string{"--listen", "127.0.0.1:8080", "--metrics-listen", "127.0.0.1:8080"}, wantErr: "metrics-listen must differ"},
		{name: "metrics on the default listen port refused", version: "v1.0.0", args: []string{"--metrics-listen", "127.0.0.1:8080"}, wantErr: "metrics-listen must differ"},
		{name: "metrics env on the listen address refused", version: "v1.0.0", env: map[string]string{"BONGO_UPDATE_LISTEN": ":9090"}, wantErr: "metrics-listen must differ"},
		{
			name: "metrics on another port", version: "v1.0.0", args: []string{"--listen", "127.0.0.1:8080", "--metrics-listen", "127.0.0.1:8081"},
			want: settings{listen: "127.0.0.1:8080", metricsListen: "127.0.0.1:8081", cfg: config{Latest: "1.0.0", ReleaseNotesURL: "https://update.bongo-project.org/releases/1.0.0"}},
		},
		{name: "security 1 refused", version: "v1.0.0", args: []string{"--security", "1"}, wantErr: "security"},
		{name: "security env garbage refused", version: "v1.0.0", env: map[string]string{"BONGO_UPDATE_SECURITY": "yes"}, wantErr: "security"},
		{
			name: "security since from env, leading v stripped", version: "v0.19.2",
			env:  map[string]string{"BONGO_UPDATE_SECURITY_SINCE": "v0.19.1"},
			want: settings{listen: ":8080", metricsListen: "127.0.0.1:9090", cfg: config{Latest: "0.19.2", ReleaseNotesURL: "https://update.bongo-project.org/releases/0.19.2", SecuritySince: "0.19.1"}},
		},
		{
			name: "security since flag beats env", version: "v0.19.2",
			args: []string{"--security-since", "0.19.2"}, env: map[string]string{"BONGO_UPDATE_SECURITY_SINCE": "0.19.1"},
			want: settings{listen: ":8080", metricsListen: "127.0.0.1:9090", cfg: config{Latest: "0.19.2", ReleaseNotesURL: "https://update.bongo-project.org/releases/0.19.2", SecuritySince: "0.19.2"}},
		},
		{name: "security since not a version", version: "v0.19.2", args: []string{"--security-since", "0.19"}, wantErr: "security-since is not a semantic version"},
		{name: "security since newer than latest", version: "v0.19.2", args: []string{"--security-since", "0.19.3"}, wantErr: "security-since is newer than latest"},
		{name: "bad latest", version: "v1.0.0", args: []string{"--latest", "1.0"}, wantErr: "semantic version"},
		{name: "http notes url", version: "v1.0.0", args: []string{"--release-notes-url", "http://x.example/"}, wantErr: "https"},
		{name: "unknown flag", version: "v1.0.0", args: []string{"--bogus"}, wantErr: "bogus"},
		{name: "dsn is not a flag", version: "v1.0.0", args: []string{"--dsn", "postgres://x"}, wantErr: "dsn"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			withVersion(t, tc.version)
			var stderr bytes.Buffer
			got, err := resolve(tc.args, env(tc.env), &stderr)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error()+stderr.String(), tc.wantErr) {
					t.Fatalf("err %v (stderr %q), want %q", err, stderr.String(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestSameListener(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{":8080", ":8080", true},
		{"127.0.0.1:9090", "127.0.0.1:9090", true},
		{":9090", "127.0.0.1:9090", true},
		{"0.0.0.0:9090", "127.0.0.1:9090", true},
		{"10.0.0.5:9090", "[::]:9090", true},
		{"127.0.0.1:8080", "127.0.0.1:9090", false},
		{"127.0.0.1:9090", "10.0.0.5:9090", false},
		{":0", ":0", false},
		{"127.0.0.1:0", "127.0.0.1:0", false},
		{"not an address", "not an address", true},
		{"not an address", ":9090", false},
	}
	for _, tc := range tests {
		t.Run(tc.a+" "+tc.b, func(t *testing.T) {
			if got := sameListener(tc.a, tc.b); got != tc.want {
				t.Errorf("got %t, want %t", got, tc.want)
			}
			if got := sameListener(tc.b, tc.a); got != tc.want {
				t.Errorf("reversed: got %t, want %t", got, tc.want)
			}
		})
	}
}

func TestNoDSNFlag(t *testing.T) {
	var stderr bytes.Buffer
	_, err := resolve([]string{"-h"}, env(nil), &stderr)
	if err == nil {
		t.Fatal("expected help error")
	}
	if strings.Contains(strings.ToLower(stderr.String()), "dsn") {
		t.Errorf("usage mentions a DSN flag: %s", stderr.String())
	}
}

func TestRunRefusesWithoutDSN(t *testing.T) {
	withVersion(t, "v1.0.0")
	var stderr bytes.Buffer
	err := run(context.Background(), nil, env(nil), &stderr)
	if err == nil || !strings.Contains(err.Error(), "BONGO_UPDATE_DSN") {
		t.Errorf("err %v", err)
	}
}

func TestRunNeverEchoesDSN(t *testing.T) {
	withVersion(t, "v1.0.0")
	oldE, oldT := schemaRetryEvery, schemaRetryTotal
	schemaRetryEvery, schemaRetryTotal = 10*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { schemaRetryEvery, schemaRetryTotal = oldE, oldT })

	dsns := []string{
		"postgres://sentineluser:sentinelpass@sentinel-host.invalid:1/sentineldb",
		"postgres://sentineluser:sentinelpass@sentinel-host.invalid:notaport/sentineldb",
		"host=sentinel-host.invalid user=sentineluser password=sentinelpass dbname=sentineldb sslmode=bogus",
	}
	for _, dsn := range dsns {
		var stderr bytes.Buffer
		err := run(context.Background(), nil, env(map[string]string{"BONGO_UPDATE_DSN": dsn}), &stderr)
		if err == nil {
			t.Fatalf("run succeeded for %q", dsn)
		}
		if strings.Contains(strings.ToLower(err.Error()+stderr.String()), "sentinel") {
			t.Errorf("DSN leaked: err %q stderr %q", err, stderr.String())
		}
	}
}

// freeAddr returns a loopback address with a port that was free a moment ago.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// TestRunServesMetricsOnItsOwnListener runs the service against the test
// database: /metrics answers on the metrics listener and 404 on the public
// one, and both stop on cancel.
func TestRunServesMetricsOnItsOwnListener(t *testing.T) {
	dsn := os.Getenv("BONGO_UPDATE_TEST_DSN")
	if dsn == "" {
		t.Skip("BONGO_UPDATE_TEST_DSN is not set")
	}
	withVersion(t, "v1.0.0")
	public, private := freeAddr(t), freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var stderr lockedBuffer
	go func() {
		done <- run(ctx, []string{"--listen", public, "--metrics-listen", private},
			env(map[string]string{"BONGO_UPDATE_DSN": dsn}), &stderr)
	}()
	get := func(addr string) int {
		resp, err := http.Get("http://" + addr + "/metrics")
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	deadline := time.Now().Add(10 * time.Second)
	for get(private) != http.StatusOK {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("metrics listener never answered; log %s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code := get(public); code != http.StatusNotFound {
		t.Errorf("public listener /metrics = %d, want 404", code)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run did not stop")
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
