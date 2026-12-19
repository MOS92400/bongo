package depfloor

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"testing"
)

// TestPackageReleaseImportZips runs the packaging script for two import
// targets only (no server zips, so no templ) into a temp dist directory and
// checks the zip names and contents.
func TestPackageReleaseImportZips(t *testing.T) {
	skipUnlessPackagingTools(t)

	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dist := t.TempDir()
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "package-release.sh"), "vTEST")
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"PLATFORMS=",
		"IMPORT_PLATFORMS=windows/amd64 darwin/arm64",
		"DIST_DIR="+dist,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("package-release.sh: %v\n%s", err, out)
	}

	wantDocs, err := os.ReadFile(filepath.Join(root, "docs", "importing.md"))
	if err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dist)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	wantNames := []string{"bongo-import_vTEST_darwin_arm64.zip", "bongo-import_vTEST_windows_amd64.zip"}
	if !reflect.DeepEqual(names, wantNames) {
		t.Fatalf("dist contents = %v, want %v", names, wantNames)
	}

	tests := []struct {
		name   string
		binary string
	}{
		{"bongo-import_vTEST_windows_amd64", "bongo-import.exe"},
		{"bongo-import_vTEST_darwin_arm64", "bongo-import"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			zr, err := zip.OpenReader(filepath.Join(dist, tt.name+".zip"))
			if err != nil {
				t.Fatal(err)
			}
			defer zr.Close()
			got := map[string][]byte{}
			for _, f := range zr.File {
				if f.FileInfo().IsDir() {
					continue
				}
				rc, err := f.Open()
				if err != nil {
					t.Fatal(err)
				}
				b, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil {
					t.Fatal(err)
				}
				got[f.Name] = b
			}
			var have []string
			for n := range got {
				have = append(have, n)
			}
			sort.Strings(have)
			want := []string{
				tt.name + "/LICENSE",
				tt.name + "/README.md",
				tt.name + "/THIRD_PARTY_NOTICES.md",
				tt.name + "/" + tt.binary,
			}
			sort.Strings(want)
			if !reflect.DeepEqual(have, want) {
				t.Fatalf("entries = %v, want %v", have, want)
			}
			if !bytes.Equal(got[tt.name+"/README.md"], wantDocs) {
				t.Error("README.md differs from docs/importing.md")
			}
			if len(got[tt.name+"/"+tt.binary]) == 0 {
				t.Error("binary is empty")
			}
		})
	}
}

// skipUnlessPackagingTools skips tests that run package-release.sh where the
// script cannot run.
func skipUnlessPackagingTools(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("builds binaries")
	}
	if runtime.GOOS == "windows" {
		t.Skip("script needs bash")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	_, zipErr := exec.LookPath("zip")
	_, pyErr := exec.LookPath("python3")
	if zipErr != nil && pyErr != nil {
		t.Skip("neither zip nor python3 installed")
	}
}
