package config

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// withDeprecatedKeys swaps the shipped deprecation table for the test. The
// shipped table is empty, so without this every path that reads it would be
// checked against nothing.
func withDeprecatedKeys(t *testing.T, table []Deprecation) {
	t.Helper()
	old := deprecatedKeys
	deprecatedKeys = table
	t.Cleanup(func() { deprecatedKeys = old })
}

// renderedStatus renders the reference and returns the Status cell of every
// key, by path.
func renderedStatus(t *testing.T) map[string]string {
	t.Helper()
	infos := buildLeafInfos(t)
	if t.Failed() {
		t.Fatal("the reference cannot be built")
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(renderReference(infos)), "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		cols := strings.Split(line, " | ")
		if len(cols) < 6 {
			t.Fatalf("reference row has %d columns: %s", len(cols), line)
		}
		out[strings.Trim(cols[0], "| `")] = cols[4]
	}
	if len(out) == 0 {
		t.Fatal("the rendered reference has no key rows")
	}
	return out
}

// Every key of the incomplete agent role is marked experimental, whatever
// experimentalKeys happens to list.
func TestExperimentalKeysMarked(t *testing.T) {
	status := renderedStatus(t)
	n := 0
	for path, s := range status {
		if path != "server.agents" && !strings.HasPrefix(path, "agent_server.") {
			continue
		}
		n++
		if !strings.HasPrefix(s, "experimental") {
			t.Errorf("%s is %q in the reference, want experimental", path, s)
		}
	}
	if n < 2 {
		t.Fatalf("found %d agent-role keys; the test checks nothing", n)
	}
}

// The reference, DeprecatedIn (and so `bongo config check` and the startup
// WARN) read the same table: a key deprecated in it shows up in both.
func TestDeprecationTableFeedsReferenceAndLookup(t *testing.T) {
	withDeprecatedKeys(t, []Deprecation{{Key: "server.name", Since: "1.2.0", Replacement: "server.hostname"}})
	got := DeprecatedIn(FileKeys{"server.name": true, "server.role": true})
	if len(got) != 1 || got[0].Key != "server.name" {
		t.Fatalf("DeprecatedIn = %v, want server.name from the shipped table", got)
	}
	status := renderedStatus(t)
	want := "stable; deprecated since 1.2.0, use server.hostname; removed no earlier than 2.0"
	if s := status["server.name"]; s != want {
		t.Errorf("server.name status = %q, want %q", s, want)
	}
	if s := status["server.role"]; s != "stable" {
		t.Errorf("server.role status = %q, want stable", s)
	}
}

// A deprecated labelled block, named by its block path, marks every leaf
// under it in the reference and is reported for a file that uses the block.
func TestDeprecatedBlockCoversLeaves(t *testing.T) {
	const block = "antispam.dnsbl.zone"
	withDeprecatedKeys(t, []Deprecation{{Key: block, Since: "1.3.0", Reason: "zones moved"}})

	status := renderedStatus(t)
	want := "stable; deprecated since 1.3.0, zones moved; removed no earlier than 2.0"
	n := 0
	for path, s := range status {
		under := strings.HasPrefix(path, block+".")
		if under {
			n++
		}
		switch {
		case under && s != want:
			t.Errorf("%s status = %q, want %q", path, s, want)
		case !under && strings.Contains(s, "deprecated"):
			t.Errorf("%s is outside %s but marked %q", path, block, s)
		}
	}
	if n < 2 {
		t.Fatalf("found %d leaves under %s; the test checks nothing", n, block)
	}

	src := []byte("antispam {\n  dnsbl {\n    zone \"zen.example\" {\n      weight = 0.5\n    }\n  }\n}\n")
	fk, err := ParseFileKeys("bongo.hcl", src)
	if err != nil {
		t.Fatal(err)
	}
	if got := DeprecatedIn(fk); len(got) != 1 || got[0].Key != block {
		t.Fatalf("DeprecatedIn(file with a zone block) = %v, want %s", got, block)
	}
}

// docDefaultValue finds a default a comment states as a value: a quoted
// string, or a token that starts with a digit (a number, address, host:port
// or size such as "32 KB").
var docDefaultValue = regexp.MustCompile(`(?i)\bdefaults?(?: to| is| of)? ("[^"]*"|\d[^\s,;()]*(?: [KMGT]i?B)?)`)

// A comment that states a string or number default must state the one
// Defaults() sets. TestDocCommentDefaultsMatchDefaults covers integers; this
// covers strings (addresses, sizes, names) and floats. A key whose default is
// empty is derived at run time and its comment may say what it derives.
func TestDocCommentValueDefaultsMatchDefaults(t *testing.T) {
	docs := parseFieldDocs(t)
	def := Defaults()
	checked := map[string]bool{}
	for _, path := range configLeaves(t) {
		owner, f, val, absent, repeated := resolveLeaf(path, def)
		if absent || repeated {
			continue
		}
		var have string
		switch val.Kind() {
		case reflect.String:
			have = val.String()
		case reflect.Float64:
			if val.Float() != 0 {
				have = strconv.FormatFloat(val.Float(), 'g', -1, 64)
			}
		}
		if have == "" {
			continue
		}
		for _, m := range docDefaultValue.FindAllStringSubmatch(docs[owner.Name()][f.Name], -1) {
			stated := m[1]
			if unq, err := strconv.Unquote(stated); err == nil {
				stated = unq
			} else {
				stated = strings.ReplaceAll(strings.TrimSuffix(stated, "."), " ", "")
			}
			checked[path] = true
			if stated != have {
				t.Errorf("%s: the comment says the default is %s but Defaults() sets %q", path, m[1], have)
			}
		}
	}
	for _, k := range []string{"server.role", "server.control_addr", "storage.attachment_dedup_min_size", "antispam.builtin.threshold"} {
		if !checked[k] {
			t.Errorf("%s states its default in its comment but was not checked", k)
		}
	}
}
