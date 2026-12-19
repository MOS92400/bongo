package depfloor

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The tests in this file run the real scripts/package-release.sh against a
// stub repository: the same module path and the real internal/version, but
// commands with no dependencies, so building every default platform takes
// seconds rather than minutes. A stub templ on PATH stands in for the real one.

// versionMain is a stub cmd/bongo whose version command prints what the
// linker baked into internal/version, as the real one does.
const versionMain = `package main

import (
	"fmt"
	"os"

	"github.com/bongo-project/bongo/internal/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version.String())
	}
}
`

// devMain is a stub cmd/bongo that always reports "dev", as every binary
// would if -ldflags -X named the wrong package.
const devMain = `package main

import "fmt"

func main() {
	fmt.Println("bongo dev (commit: unknown, built: unknown)")
}
`

const cleanReadme = "# Bongo\n\nReport problems to the project.\n"

type stubRepo struct {
	root string
	bin  string // directory holding the stub templ, put first on PATH
}

// newStubRepo lays out a stub repository in a temporary directory with the
// given cmd/bongo source and deploy/release-README.md.
func newStubRepo(t *testing.T, bongoMain, readme string) stubRepo {
	t.Helper()
	realRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(realRoot, "scripts", "package-release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	versionSrc, err := os.ReadFile(filepath.Join(realRoot, "internal", "version", "version.go"))
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	files := map[string]string{
		"go.mod":                      "module github.com/bongo-project/bongo\n\ngo 1.24\n",
		"scripts/package-release.sh":  string(script),
		"internal/version/version.go": string(versionSrc),
		"cmd/bongo/main.go":           bongoMain,
		"cmd/bongo-import/main.go":    "package main\n\nfunc main() {}\n",
		"deploy/bongo.example.hcl":    "# example\n",
		"deploy/bongo.service":        "[Unit]\n",
		"deploy/release-README.md":    readme,
		"docs/install.md":             "# Install\n",
		"docs/importing.md":           "# Importing\n",
		"LICENSE":                     "licence\n",
		"THIRD_PARTY_NOTICES.md":      "notices\n",
		"stubtools/templ/main.go":     "package main\n\nfunc main() {}\n",
	}
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "templ"), "./stubtools/templ")
	build.Dir = root
	build.Env = stubEnv(bin, nil)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build stub templ: %v\n%s", err, out)
	}
	return stubRepo{root: root, bin: bin}
}

// stubEnv is the environment with every packaging override removed, the stub
// tools first on PATH and extra appended.
func stubEnv(bin string, extra []string) []string {
	strip := []string{"PLATFORMS=", "IMPORT_PLATFORMS=", "DIST_DIR=", "ALLOW_PLACEHOLDER_README=", "GOOS=", "GOARCH=", "GOFLAGS=", "PATH="}
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return slices.ContainsFunc(strip, func(p string) bool { return strings.HasPrefix(kv, p) })
	})
	env = append(env, "GOWORK=off", "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return append(env, extra...)
}

// run runs the stub repository's package-release.sh for vTEST.
func (r stubRepo) run(t *testing.T, extra ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(r.root, "scripts", "package-release.sh"), "vTEST")
	cmd.Dir = r.root
	cmd.Env = stubEnv(r.bin, extra)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (r stubRepo) dist(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(r.root, "dist"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

// TestPackageReleaseDefaultPlatforms runs the script with no overrides, as the
// release job does: Linux-only server zips and bongo-import zips for Linux,
// macOS and Windows on amd64 and arm64 (docs/importing.md lists all six; the
// Homebrew formula needs the four Unix ones).
func TestPackageReleaseDefaultPlatforms(t *testing.T) {
	skipUnlessPackagingTools(t)
	repo := newStubRepo(t, versionMain, cleanReadme)
	if out, err := repo.run(t); err != nil {
		t.Fatalf("package-release.sh: %v\n%s", err, out)
	}
	want := []string{
		"bongo-import_vTEST_darwin_amd64.zip",
		"bongo-import_vTEST_darwin_arm64.zip",
		"bongo-import_vTEST_linux_amd64.zip",
		"bongo-import_vTEST_linux_arm64.zip",
		"bongo-import_vTEST_windows_amd64.zip",
		"bongo-import_vTEST_windows_arm64.zip",
		"bongo_vTEST_linux_amd64.zip",
		"bongo_vTEST_linux_arm64.zip",
	}
	if got := repo.dist(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("dist contents = %v, want %v", got, want)
	}
}

// TestPackageReleasePlaceholderREADME checks that no server zip is built from
// a release README that still holds placeholders, unless
// ALLOW_PLACEHOLDER_README=1 is set.
func TestPackageReleasePlaceholderREADME(t *testing.T) {
	skipUnlessPackagingTools(t)
	tests := []struct {
		name    string
		readme  string
		allow   string
		wantZip bool
	}{
		{"contact placeholder", "Contact FEEDBACK_CONTACT_GOES_HERE\n", "", false},
		{"terms placeholder", "Terms: REPLACE BEFORE SHARING\n", "", false},
		{"explicit allow is not 1", "Contact FEEDBACK_CONTACT_GOES_HERE\n", "yes", false},
		{"allowed", "Contact FEEDBACK_CONTACT_GOES_HERE\n", "1", true},
		{"clean", cleanReadme, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newStubRepo(t, versionMain, tt.readme)
			out, err := repo.run(t, "PLATFORMS=linux/amd64", "IMPORT_PLATFORMS=", "ALLOW_PLACEHOLDER_README="+tt.allow)
			got := repo.dist(t)
			if tt.wantZip {
				if err != nil {
					t.Fatalf("package-release.sh: %v\n%s", err, out)
				}
				if want := []string{"bongo_vTEST_linux_amd64.zip"}; !reflect.DeepEqual(got, want) {
					t.Fatalf("dist contents = %v, want %v", got, want)
				}
				return
			}
			if err == nil {
				t.Fatalf("package-release.sh succeeded with a placeholder README\n%s", out)
			}
			if !strings.Contains(out, "still contains placeholders") {
				t.Errorf("output does not name the placeholders:\n%s", out)
			}
			if slices.ContainsFunc(got, func(n string) bool { return strings.HasSuffix(n, ".zip") }) {
				t.Errorf("dist contents = %v, want no zip", got)
			}
		})
	}
}

// TestPackageReleaseVersionCheck checks that the script refuses to package
// binaries that do not report the requested version, and accepts ones that do.
func TestPackageReleaseVersionCheck(t *testing.T) {
	skipUnlessPackagingTools(t)
	tests := []struct {
		name    string
		main    string
		wantErr bool
	}{
		{"reports the tag", versionMain, false},
		{"reports dev", devMain, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newStubRepo(t, tt.main, cleanReadme)
			out, err := repo.run(t, "PLATFORMS=", "IMPORT_PLATFORMS=linux/amd64")
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("package-release.sh: %v\n%s", err, out)
				}
				return
			}
			if err == nil {
				t.Fatalf("package-release.sh accepted a binary that reports dev\n%s", out)
			}
			if !strings.Contains(out, "reports 'bongo dev") {
				t.Errorf("output does not show the reported version:\n%s", out)
			}
			if got := repo.dist(t); len(got) != 0 {
				t.Errorf("dist contents = %v, want none", got)
			}
		})
	}
}
