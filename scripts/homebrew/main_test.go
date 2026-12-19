package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	hDarwinArm = "1111111111111111111111111111111111111111111111111111111111111111"
	hDarwinInt = "2222222222222222222222222222222222222222222222222222222222222222"
	hLinuxArm  = "3333333333333333333333333333333333333333333333333333333333333333"
	hLinuxInt  = "4444444444444444444444444444444444444444444444444444444444444444"
	hOther     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// sums mimics `sha256sum ./*.zip` in release.yml, including the ./ prefix.
func sums(v string, skip string, extra ...string) string {
	rows := [][2]string{
		{"bongo-import_" + v + "_darwin_amd64.zip", hDarwinInt},
		{"bongo-import_" + v + "_darwin_arm64.zip", hDarwinArm},
		{"bongo-import_" + v + "_linux_amd64.zip", hLinuxInt},
		{"bongo-import_" + v + "_linux_arm64.zip", hLinuxArm},
		{"bongo-import_" + v + "_windows_amd64.zip", hOther},
		{"bongo_" + v + "_linux_amd64.zip", hOther},
	}
	var b strings.Builder
	for _, r := range rows {
		if r[0] == skip {
			continue
		}
		b.WriteString(r[1] + "  ./" + r[0] + "\n")
	}
	for _, e := range extra {
		b.WriteString(e + "\n")
	}
	return b.String()
}

func TestGeneratePositive(t *testing.T) {
	for _, ver := range []string{"v0.21.0", "0.21.0"} {
		t.Run(ver, func(t *testing.T) {
			out, err := generate(ver, strings.NewReader(sums("v0.21.0", "")))
			if err != nil {
				t.Fatal(err)
			}
			f := string(out)
			for _, want := range []string{
				"class BongoImport < Formula",
				`homepage "https://bongo-project.org"`,
				`license "AGPL-3.0-only"`,
				`version "0.21.0"`,
				`bin.install "bongo-import"`,
				`bongo-import --help`,
			} {
				if !strings.Contains(f, want) {
					t.Errorf("missing %q in:\n%s", want, f)
				}
			}
			if strings.Contains(f, "vv0.21.0") || strings.Contains(f, `version "v`) {
				t.Error("doubled or leading v in version")
			}
			// Each url and sha must sit together in the right nested block.
			blocks := []struct{ os, arch, hash string }{
				{"macos", "arm", hDarwinArm}, {"macos", "intel", hDarwinInt},
				{"linux", "arm", hLinuxArm}, {"linux", "intel", hLinuxInt},
			}
			for _, b := range blocks {
				goos, goarch := b.os, "amd64"
				if goos == "macos" {
					goos = "darwin"
				}
				if b.arch == "arm" {
					goarch = "arm64"
				}
				want := "on_" + b.os + " do\n" +
					"    on_" + b.arch + " do\n" +
					`      url "https://github.com/bongo-project/bongo/releases/download/v0.21.0/bongo-import_v0.21.0_` + goos + "_" + goarch + ".zip\"\n" +
					`      sha256 "` + b.hash + "\"\n"
				if !strings.Contains(f, want) {
					t.Errorf("block %s/%s wrong; want fragment:\n%s\ngot:\n%s", b.os, b.arch, want, f)
				}
			}
		})
	}
}

func TestGenerateAcceptsSumsVariants(t *testing.T) {
	// Bare filename and binary marker forms, no ./ prefix.
	in := hDarwinArm + "  bongo-import_v1.2.3_darwin_arm64.zip\n" +
		hDarwinInt + " *bongo-import_v1.2.3_darwin_amd64.zip\n" +
		hLinuxArm + "  ./bongo-import_v1.2.3_linux_arm64.zip\n" +
		hLinuxInt + "  ./bongo-import_v1.2.3_linux_amd64.zip\n" +
		hLinuxInt + "  ./bongo-import_v1.2.3_linux_amd64.zip\n" // identical duplicate is fine
	if _, err := generate("1.2.3", strings.NewReader(in)); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateErrors(t *testing.T) {
	tests := []struct {
		name, version, sums, wantErr string
	}{
		{"missing darwin arm64", "v0.21.0", sums("v0.21.0", "bongo-import_v0.21.0_darwin_arm64.zip"), "bongo-import_v0.21.0_darwin_arm64.zip"},
		{"missing darwin amd64", "v0.21.0", sums("v0.21.0", "bongo-import_v0.21.0_darwin_amd64.zip"), "bongo-import_v0.21.0_darwin_amd64.zip"},
		{"missing linux arm64", "v0.21.0", sums("v0.21.0", "bongo-import_v0.21.0_linux_arm64.zip"), "bongo-import_v0.21.0_linux_arm64.zip"},
		{"missing linux amd64", "v0.21.0", sums("v0.21.0", "bongo-import_v0.21.0_linux_amd64.zip"), "bongo-import_v0.21.0_linux_amd64.zip"},
		{"other version only", "v0.22.0", sums("v0.21.0", ""), "bongo-import_v0.22.0_"},
		{"bad version", "v0.21", sums("v0.21.0", ""), "version"},
		{"version injection", "0.21.0\"; system 'x'", sums("v0.21.0", ""), "version"},
		{"short hash", "v0.21.0", strings.Replace(sums("v0.21.0", ""), hLinuxInt, "abc123", 1), "bongo-import_v0.21.0_linux_amd64.zip"},
		{"uppercase hash", "v0.21.0", strings.Replace(sums("v0.21.0", ""), hLinuxInt, strings.Repeat("A", 64), 1), "bongo-import_v0.21.0_linux_amd64.zip"},
		{"conflicting duplicate", "v0.21.0", sums("v0.21.0", "", hOther+"  ./bongo-import_v0.21.0_linux_amd64.zip"), "bongo-import_v0.21.0_linux_amd64.zip"},
		{"empty", "v0.21.0", "", "bongo-import_"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := generate(tt.version, strings.NewReader(tt.sums))
			if err == nil {
				t.Fatalf("expected error, got output:\n%s", out)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not mention %q", err, tt.wantErr)
			}
		})
	}
}

func TestRubySyntax(t *testing.T) {
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Skip("ruby not on PATH")
	}
	out, err := generate("v0.21.0", strings.NewReader(sums("v0.21.0", "")))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "bongo-import.rb")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.Command(ruby, "-c", p).CombinedOutput(); err != nil {
		t.Fatalf("ruby -c: %v\n%s", err, b)
	}
}

// TestFormulaTestMatchesHelp runs bongo-import --help and checks that the
// string the formula's test block asserts is in it. cobra prints Long, not
// Short, so a string taken from Short fails `brew test` on every release.
func TestFormulaTestMatchesHelp(t *testing.T) {
	if testing.Short() {
		t.Skip("builds bongo-import; skipped in short mode")
	}
	out, err := generate("v0.21.0", strings.NewReader(sums("v0.21.0", "")))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`assert_match "([^"]+)", shell_output\("#\{bin\}/bongo-import --help"\)`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("formula has no assert_match on bongo-import --help:\n%s", out)
	}
	help, err := exec.Command("go", "run", "../../cmd/bongo-import", "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("bongo-import --help exits non-zero (brew's shell_output needs 0): %v\n%s", err, help)
	}
	if !strings.Contains(string(help), string(m[1])) {
		t.Fatalf("formula asserts %q, which bongo-import --help does not print:\n%s", m[1], help)
	}
}
