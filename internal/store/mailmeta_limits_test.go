package store

import (
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

func TestSanitizeMailMetaBoundsEveryHeader(t *testing.T) {
	big := strings.Repeat("\u00e9", 1<<20)
	var many []string
	for range 100_000 {
		many = append(many, "somebody@example.com")
	}
	meta := &bongov1.MailMeta{
		Subject: big, From: big, To: many, Cc: append([]string{big}, many...),
		MessageId: big, InReplyTo: big, References: strings.Repeat("<a@example.com> ", 1<<16),
		DkimDomain:  big,
		Attachments: []*bongov1.BlobRef{{Hash: "h", Filename: big + ".pdf", ContentType: big}, nil},
	}
	SanitizeMailMeta(meta)
	if n := proto.Size(meta); n > 200<<10 {
		t.Errorf("MailMeta is %d bytes after the limits", n)
	}
	for _, v := range []string{meta.Subject, meta.DkimDomain, meta.Attachments[0].Filename, meta.Attachments[0].ContentType} {
		if v == "" || !utf8.ValidString(v) {
			t.Errorf("value was dropped or cut inside a character: %.20q", v)
		}
	}
	if !strings.HasSuffix(meta.Attachments[0].Filename, ".pdf") {
		t.Error("attachment name lost its extension")
	}
	if len(meta.To) < 1000 {
		t.Errorf("To keeps %d addresses, want at least 1000", len(meta.To))
	}
}

func TestSanitizeMailMetaRemovesControlCharacters(t *testing.T) {
	const evil = "<a@x>\r\nBcc: victim@example.com\x00"
	meta := &bongov1.MailMeta{
		Subject: "a\tb" + evil, From: evil, To: []string{evil}, Cc: []string{evil},
		MessageId: evil, InReplyTo: evil, References: evil, ReplyTo: evil, ListId: evil, ListPost: evil,
	}
	SanitizeMailMeta(meta)
	for _, v := range []string{meta.Subject, meta.From, meta.To[0], meta.Cc[0], meta.MessageId, meta.InReplyTo, meta.References, meta.ReplyTo, meta.ListId, meta.ListPost} {
		if strings.ContainsAny(v, "\r\n\t\x00") {
			t.Errorf("control character kept in %q", v)
		}
	}
	if !strings.HasPrefix(meta.Subject, "a b") {
		t.Errorf("Subject = %q, want the tab as a space", meta.Subject)
	}
}

func TestSanitizeMailMetaLeavesOrdinaryMailAlone(t *testing.T) {
	meta := &bongov1.MailMeta{
		Subject: "Gr\u00fc\u00dfe", From: "J <j@example.com>", To: []string{"a@example.com", "b@example.com"},
		MessageId: "<1@x>", InReplyTo: "<0@x>", References: "<r@x> <0@x>",
		Attachments: []*bongov1.BlobRef{{Hash: "h", Filename: "a.pdf", ContentType: "application/pdf"}},
	}
	want := proto.Clone(meta)
	SanitizeMailMeta(meta)
	if !proto.Equal(meta, want) {
		t.Errorf("changed to %v", meta)
	}
}

func TestMetaReferencesKeepsFirstAndLatest(t *testing.T) {
	got := metaReferences("<root@x> " + strings.Repeat("<middle@x> ", 2000) + "<parent@x>")
	if len(got) > maxMetaReferences || !strings.HasPrefix(got, "<root@x> ") || !strings.HasSuffix(got, " <parent@x>") {
		t.Errorf("got %d bytes: %.20q ... %q", len(got), got, got[len(got)-12:])
	}
}

func TestMetaAddressOverTheLimit(t *testing.T) {
	long := strings.Repeat("n", maxMetaAddress)
	if got := metaAddress(long + " <a@example.com>"); got != "a@example.com" {
		t.Errorf("long name: got %.40q, want the bare address", got)
	}
}
