package config

import (
	"reflect"
	"testing"
)

func TestDeprecatedInTable(t *testing.T) {
	table := []Deprecation{
		{Key: "web.zeta", Since: "1.2.0", Replacement: "web.alpha"},
		{Key: "antispam.old", Since: "1.1.0", Reason: "no longer read"},
		{Key: "zone", Since: "1.3.0", Replacement: "zones"},
	}
	tests := []struct {
		name string
		fk   FileKeys
		want []string
	}{
		{"nil keys", nil, nil},
		{"key not set", FileKeys{"web.other": true}, nil},
		{"false entry", FileKeys{"web.zeta": false}, nil},
		{"one set", FileKeys{"web.zeta": true}, []string{"web.zeta"}},
		{"labelled block marks its path", FileKeys{"zone": true}, []string{"zone"}},
		{"sorted", FileKeys{"web.zeta": true, "antispam.old": true, "zone": true}, []string{"antispam.old", "web.zeta", "zone"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, d := range DeprecatedInTable(tt.fk, table) {
				got = append(got, d.Key)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDeprecationAdvice(t *testing.T) {
	if got := (Deprecation{Replacement: "a.b"}).Advice(); got != "use a.b" {
		t.Errorf("replacement advice = %q", got)
	}
	if got := (Deprecation{Reason: "gone"}).Advice(); got != "gone" {
		t.Errorf("reason advice = %q", got)
	}
}

func TestDeprecatedInShippedTable(t *testing.T) {
	// The shipped table is empty today; this keeps DeprecatedIn wired to it.
	if got := DeprecatedIn(FileKeys{"server.role": true}); len(got) != len(DeprecatedInTable(FileKeys{"server.role": true}, deprecatedKeys)) {
		t.Fatalf("DeprecatedIn disagrees with the table: %v", got)
	}
}
