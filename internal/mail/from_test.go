package mail

import (
	"slices"
	"strings"
	"testing"
)

func TestFromDomains(t *testing.T) {
	tests := []struct {
		name, header string
		want         []string
	}{
		{"plain", "From: a@Example.com.", []string{"example.com"}},
		{"latin-1 name", "From: J\xf6rg <a@example.com>", []string{"example.com"}},
		{"same domain twice", "From: a@example.com, b@example.com", []string{"example.com"}},
		{"group", "From: Team: a@a.example, b@b.example;", []string{"a.example", "b.example"}},
		{"line without a colon", "From: a@a.example\r\nb@b.example", []string{"a.example", "b.example"}},
		{"bare carriage return", "From: a@a.example\rFrom: b@b.example", []string{"a.example", "b.example"}},
		{"from in the body", "To: x@x.example\r\n\r\nFrom: a@example.com", nil},
		{"nothing after the at sign", "From: a@a.example, b@(c)", nil},
		{"other field", "From-Me: a@example.com", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := FromDomains([]byte(tt.header + "\r\nSubject: s\r\n\r\nbody"))
			if ok != (tt.want != nil) || !slices.Equal(got, tt.want) {
				t.Errorf("got %q, %v, want %q", got, ok, tt.want)
			}
		})
	}
}

func TestStrictFromAddressCountsEverySpelling(t *testing.T) {
	if _, err := StrictFromAddress([]byte("From : a@a.example\r\nFrom: b@b.example\r\n\r\n")); err == nil {
		t.Error("two From fields were accepted")
	}
}

func TestCleanMsgID(t *testing.T) {
	for id, want := range map[string]string{
		"<a@x>":                              "<a@x>",
		" <JIRA.1:2[3]@x> ":                  "<JIRA.1:2[3]@x>",
		"<no-at-sign>":                       "<no-at-sign>",
		"a@x":                                "",
		"<a@x>\r\nBcc: b@y>":                 "",
		"<a b@x>":                            "",
		"<a@x><b@x>":                         "",
		"<>":                                 "",
		"<\u00e9@x>":                         "",
		"<" + strings.Repeat("a", 998) + ">": "",
	} {
		if got := CleanMsgID(id); got != want {
			t.Errorf("CleanMsgID(%.30q) = %q, want %q", id, got, want)
		}
	}
}

func TestCleanReferences(t *testing.T) {
	if got := CleanReferences("<a@x><b@x>\r\nBcc: v@y <c@x>"); got != "<a@x> <b@x> <c@x>" {
		t.Errorf("got %q", got)
	}
	got := CleanReferences("<root@x> " + strings.Repeat("<middle-of-the-thread@x> ", 500) + "<parent@x>")
	if ids := strings.Fields(got); len(ids) != maxReferences || ids[0] != "<root@x>" || ids[len(ids)-1] != "<parent@x>" {
		t.Errorf("kept %d ids, first %q, last %q", len(ids), ids[0], ids[len(ids)-1])
	}
	for _, line := range strings.Split(got, "\r\n") {
		if len(line) > 998 {
			t.Errorf("line of %d bytes", len(line))
		}
	}
}
