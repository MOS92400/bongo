package depfloor

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The upgrade test (test/integration/upgrade_test.go) is behind the
// integration build tag and selected by regexes in the Makefile and ci.yml.
// These tests read those files and the Go source, so a renamed test, a typo in
// a -run or -skip pattern, or a doc that names another release fails a plain
// `go test ./...`.

const (
	upgradeTestFile = "test/integration/upgrade_test.go"
	upgradeTestName = "TestUpgradeFromV017"
	markerTestName  = "TestUpgradeMarkerListIsComplete"
)

// integrationTestNames returns every top-level Test function in
// test/integration, whatever its build tags.
func integrationTestNames(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "test", "integration", "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no integration test files: %v", err)
	}
	var names []string
	fset := token.NewFileSet()
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, d := range af.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && strings.HasPrefix(fd.Name.Name, "Test") {
				names = append(names, fd.Name.Name)
			}
		}
	}
	return names
}

// upgradeFromTag returns the upgradeFromTag constant of the upgrade test.
func upgradeFromTag(t *testing.T) string {
	t.Helper()
	af, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", upgradeTestFile), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", upgradeTestFile, err)
	}
	for _, d := range af.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if n.Name != "upgradeFromTag" || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Fatalf("upgradeFromTag is not a string literal")
				}
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
		}
	}
	t.Fatalf("%s has no upgradeFromTag constant", upgradeTestFile)
	return ""
}

var goTestFlag = regexp.MustCompile(`\s-(run|skip) '([^']*)'`)

type integrationRun struct {
	line      int
	flag, pat string
}

// integrationRuns returns the -run or -skip pattern of every `go test` line
// over ./test/integration/ in a file. A line with neither is returned with an
// empty flag.
func integrationRuns(t *testing.T, rel string) []integrationRun {
	t.Helper()
	var out []integrationRun
	for i, l := range strings.Split(readRepoFile(t, rel), "\n") {
		if !strings.Contains(l, "go test") || !strings.Contains(l, "./test/integration/") {
			continue
		}
		if rel == "Makefile" {
			l = strings.ReplaceAll(l, "$$", "$")
		}
		ms := goTestFlag.FindAllStringSubmatch(l, -1)
		if len(ms) > 1 {
			t.Errorf("%s:%d: more than one -run/-skip", rel, i+1)
		}
		r := integrationRun{line: i + 1}
		if len(ms) > 0 {
			r.flag, r.pat = ms[0][1], ms[0][2]
		}
		out = append(out, r)
	}
	return out
}

// TestUpgradeTestSelection checks that the general integration run skips only
// the upgrade test and the upgrade run selects it, in both the Makefile and
// CI, so a rename or a typo cannot leave it running nowhere.
func TestUpgradeTestSelection(t *testing.T) {
	names := integrationTestNames(t)
	for _, want := range []string{upgradeTestName, markerTestName} {
		if !slices.Contains(names, want) {
			t.Fatalf("test/integration has no %s", want)
		}
	}
	want := map[string][]string{
		"skip": {upgradeTestName},
		"run":  {upgradeTestName, markerTestName},
	}
	for _, w := range want {
		slices.Sort(w)
	}
	patterns := map[string]map[string]string{} // flag -> file -> pattern
	for _, rel := range []string{"Makefile", ".github/workflows/ci.yml"} {
		runs := integrationRuns(t, rel)
		if len(runs) != 2 {
			t.Errorf("%s: %d go test lines over ./test/integration/, want 2 (the suite and the upgrade test)", rel, len(runs))
		}
		for _, r := range runs {
			if want[r.flag] == nil {
				t.Errorf("%s:%d: go test over ./test/integration/ without -run or -skip runs the upgrade test twice", rel, r.line)
				continue
			}
			re, err := regexp.Compile(r.pat)
			if err != nil {
				t.Errorf("%s:%d: -%s %q: %v", rel, r.line, r.flag, r.pat, err)
				continue
			}
			var matched []string
			for _, n := range names {
				if re.MatchString(n) {
					matched = append(matched, n)
				}
			}
			slices.Sort(matched)
			if !slices.Equal(matched, want[r.flag]) {
				t.Errorf("%s:%d: -%s %q matches %v, want %v", rel, r.line, r.flag, r.pat, matched, want[r.flag])
			}
			if patterns[r.flag] == nil {
				patterns[r.flag] = map[string]string{}
			}
			patterns[r.flag][rel] = r.pat
		}
	}
	for flag, byFile := range patterns {
		if len(byFile) != 2 || byFile["Makefile"] != byFile[".github/workflows/ci.yml"] {
			t.Errorf("-%s differs between the Makefile and ci.yml: %v", flag, byFile)
		}
	}
}

// TestUpgradeJobFetchesTags checks that the CI job running the upgrade test
// checks out the tags it builds the old release from.
func TestUpgradeJobFetchesTags(t *testing.T) {
	lines := strings.Split(readRepoFile(t, ".github/workflows/ci.yml"), "\n")
	jobHeader := regexp.MustCompile(`^  [A-Za-z0-9_-]+:\s*$`)
	for i, l := range lines {
		if !strings.Contains(l, "./test/integration/") || !strings.Contains(l, "-run '") {
			continue
		}
		start := i
		for start > 0 && !jobHeader.MatchString(lines[start]) {
			start--
		}
		job := strings.Join(lines[start:i], "\n")
		for _, need := range []string{"fetch-depth: 0", "fetch-tags: true"} {
			if !strings.Contains(job, need) {
				t.Errorf("ci.yml job %s runs the upgrade test without %q", strings.TrimSpace(lines[start]), need)
			}
		}
		return
	}
	t.Fatal("ci.yml has no job that runs the upgrade test")
}

// TestCompatibilityDocUpgradeFloor checks that the oldest upgrade source in
// docs/compatibility.md is the release the upgrade test starts from.
func TestCompatibilityDocUpgradeFloor(t *testing.T) {
	tag := upgradeFromTag(t)
	m := regexp.MustCompile(`^v(\d+)\.(\d+)\.\d+$`).FindStringSubmatch(tag)
	if m == nil {
		t.Fatalf("upgradeFromTag %q is not vX.Y.Z", tag)
	}
	minor := "v" + m[1] + "." + m[2]

	doc := readRepoFile(t, "docs/compatibility.md")
	_, section, ok := strings.Cut(doc, "\n## Upgrade path\n")
	if !ok {
		t.Fatal(`docs/compatibility.md has no "## Upgrade path" section`)
	}
	section, _, _ = strings.Cut(section, "\n## ")

	checks := []struct {
		name string
		re   *regexp.Regexp
		want []string
	}{
		{"oldest source", regexp.MustCompile(`(?m)^- (v\d+\.\d+\.\d+)\s+and\s+later\s+upgrade\s+straight\s+to`), []string{tag}},
		{"tested release", regexp.MustCompile(`The\s+upgrade\s+from\s+(v\d+\.\d+\.\d+)\s+is\s+tested`), []string{tag}},
		{"older installs", regexp.MustCompile(`older\s+than\s+(v\d+\.\d+\.\d+)\s+upgrades\s+to\s+(v\d+\.\d+)\.x\s+first`), []string{tag, minor}},
	}
	for _, c := range checks {
		got := c.re.FindStringSubmatch(section)
		if got == nil {
			t.Errorf("%s: the Upgrade path section does not match %s", c.name, c.re)
			continue
		}
		if !slices.Equal(got[1:], c.want) {
			t.Errorf("%s: the doc says %v, the upgrade test starts from %s (want %v)", c.name, got[1:], tag, c.want)
		}
	}

	// The test the doc names must be the one for this release.
	name := "TestUpgradeFromV" + m[1] + m[2]
	if !strings.Contains(section, "`"+name+"`") {
		t.Errorf("the Upgrade path section does not name %s", name)
	}
	if !slices.Contains(integrationTestNames(t), name) {
		t.Errorf("upgradeFromTag is %s but test/integration has no %s", tag, name)
	}
}
