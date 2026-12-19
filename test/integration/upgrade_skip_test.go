package integration

// This file has no build tag, so a plain `go test ./...` checks that the
// upgrade test cannot skip under CI. TestUpgradeFromV017 (upgrade_test.go,
// integration tag) uses skipOrFailUnderCI.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"testing"
)

// skipOrFailUnderCI skips the test, or fails it when the CI environment
// variable is set: in CI a missing tag or toolchain must turn the job red, not
// leave it green with no upgrade tested.
func skipOrFailUnderCI(tb testing.TB, format string, args ...any) {
	tb.Helper()
	if os.Getenv("CI") != "" {
		tb.Fatalf(format, args...)
		return
	}
	tb.Skipf(format, args...)
}

// recordingTB records Fatalf and Skipf instead of stopping the test.
type recordingTB struct {
	testing.TB
	fatal, skip bool
}

func (r *recordingTB) Helper()               {}
func (r *recordingTB) Fatalf(string, ...any) { r.fatal = true }
func (r *recordingTB) Skipf(string, ...any)  { r.skip = true }

func TestSkipOrFailUnderCI(t *testing.T) {
	tests := []struct {
		name      string
		ci        string
		wantFatal bool
	}{
		{name: "CI set", ci: "true", wantFatal: true},
		{name: "CI unset", ci: "", wantFatal: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CI", tc.ci)
			r := &recordingTB{TB: t}
			skipOrFailUnderCI(r, "tag %s is not available", "v0.17.0")
			if r.fatal != tc.wantFatal || r.skip == tc.wantFatal {
				t.Errorf("CI=%q: fatal=%v skip=%v, want fatal=%v skip=%v", tc.ci, r.fatal, r.skip, tc.wantFatal, !tc.wantFatal)
			}
		})
	}
}

// TestBuildOldBinarySkipsOnlyThroughHelper fails if buildOldBinary skips
// directly, which would bypass the CI check above.
func TestBuildOldBinarySkipsOnlyThroughHelper(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "upgrade_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "buildOldBinary" {
			fn = fd
		}
	}
	if fn == nil {
		t.Fatal("upgrade_test.go has no buildOldBinary")
	}
	helperCalls := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			if fun.Name == "skipOrFailUnderCI" {
				helperCalls++
			}
		case *ast.SelectorExpr:
			switch fun.Sel.Name {
			case "Skip", "Skipf", "SkipNow":
				t.Errorf("buildOldBinary calls %s directly; use skipOrFailUnderCI so CI fails instead", fun.Sel.Name)
			}
		}
		return true
	})
	if helperCalls == 0 {
		t.Error("buildOldBinary never calls skipOrFailUnderCI")
	}
}
