package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestFindBrowser(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		found   bool
		want    string
		wantErr bool
	}{
		{name: "installed", path: "/usr/bin/chromium", found: true, want: "/usr/bin/chromium"},
		{name: "missing", found: false, wantErr: true},
		{name: "found but empty", path: "", found: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := findBrowser(func() (string, bool) { return tt.path, tt.found })
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// TestLauncherAlwaysGetsABinary guards against a launcher.New() without .Bin:
// rod then downloads its own Chromium when none is installed.
func TestLauncherAlwaysGetsABinary(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Bin" {
					return true
				}
				call, ok := sel.X.(*ast.CallExpr)
				if !ok {
					return true
				}
				if fn, ok := call.Fun.(*ast.SelectorExpr); ok && fn.Sel.Name == "New" {
					if id, ok := fn.X.(*ast.Ident); ok && id.Name == "launcher" {
						calls++
					}
				}
				return true
			})
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				fn, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || fn.Sel.Name != "New" {
					return true
				}
				if id, ok := fn.X.(*ast.Ident); ok && id.Name == "launcher" {
					calls--
				}
				return true
			})
		}
	}
	if calls != 0 {
		t.Fatalf("%d launcher.New() call(s) without an immediate .Bin(...); pass an installed browser so rod never downloads one", -calls)
	}
}
