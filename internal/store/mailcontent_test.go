package store

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bongo-project/bongo/internal/mimesafe"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

func plainMessage(body string) []byte {
	return []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: Hello\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n")
}

func TestMailIndexContent(t *testing.T) {
	bs, err := NewBlobStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hash, err := bs.Put(plainMessage("pumpernickel and rye"))
	if err != nil {
		t.Fatal(err)
	}
	junkHash, err := bs.Put([]byte{0x00, 0xff, 0xfe})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		bs      *BlobStore
		meta    *bongov1.MailMeta
		want    error
		wantTxt string
	}{
		{"readable", bs, &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: hash}}, nil, "pumpernickel"},
		{"no raw hash", bs, &bongov1.MailMeta{}, ErrMailNoRawMessage, ""},
		{"blob missing", bs, &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: strings.Repeat("a", 64)}}, ErrMailBlobUnreadable, ""},
		{"nil blob store", nil, &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: hash}}, ErrMailBlobUnreadable, ""},
		{"binary junk", bs, &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: junkHash}}, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := MailIndexContent(tt.bs, tt.meta)
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if tt.want == nil && err != nil && !errors.Is(err, ErrMailUnparseable) {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(c.Body, tt.wantTxt) {
				t.Errorf("body = %q, want it to contain %q", c.Body, tt.wantTxt)
			}
		})
	}

	t.Run("body is capped", func(t *testing.T) {
		big, err := bs.Put(plainMessage(strings.Repeat("word ", MaxIndexedBodyBytes/4)))
		if err != nil {
			t.Fatal(err)
		}
		c, err := MailIndexContent(bs, &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: big}})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Body) > MaxIndexedBodyBytes {
			t.Errorf("body = %d bytes, want at most %d", len(c.Body), MaxIndexedBodyBytes)
		}
	})

	// The cap is the 256 KiB the 1.0 plan records; changing it is a decision,
	// not a tidy-up.
	t.Run("cap is 256 KiB", func(t *testing.T) {
		if MaxIndexedBodyBytes != 256*1024 {
			t.Errorf("MaxIndexedBodyBytes = %d, want %d", MaxIndexedBodyBytes, 256*1024)
		}
	})

	// Quoted text in a reply is indexed, so a conversation is found by words
	// that only survive in a quote (the original deleted, or never received).
	t.Run("quoted reply text is indexed", func(t *testing.T) {
		reply, err := bs.Put(plainMessage("Sounds good.\r\n\r\nOn Monday Alice wrote:\r\n> the quarterly zanzibar figures\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := MailIndexContent(bs, &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: reply}})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(c.Body, "zanzibar") {
			t.Errorf("body = %q, want the quoted text", c.Body)
		}
	})
}

// mixedAttachmentMessage is a multipart/mixed message whose body holds
// "quokka", a text/plain attachment holds "zeppelin" and a base64 binary
// attachment holds "marmoset".
func mixedAttachmentMessage() []byte {
	bin := base64.StdEncoding.EncodeToString(append([]byte{0x00, 0x01, 0x02}, []byte(" marmoset ")...))
	return []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: Hello\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n" +
		"--XX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nquokka in the body\r\n" +
		"--XX\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\n\r\nzeppelin in a text attachment\r\n" +
		"--XX\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"blob.bin\"\r\n\r\n" + bin + "\r\n" +
		"--XX--\r\n")
}

// indexContentOf stores raw in a fresh blob store and returns its index content.
func indexContentOf(t *testing.T, raw []byte) MailContent {
	t.Helper()
	bs, err := NewBlobStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hash, err := bs.Put(raw)
	if err != nil {
		t.Fatal(err)
	}
	c, err := MailIndexContent(bs, &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: hash}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMailIndexContentAttachmentsNotIndexed(t *testing.T) {
	c := indexContentOf(t, mixedAttachmentMessage())
	if !c.HasAttachments {
		t.Error("HasAttachments = false, want true")
	}

	sm, err := NewSearchManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sm.Close()
	const user = "u1"
	if err := sm.IndexMail(user, "g1", "Hello", "a@example.test", nil, c.Body, 1700000000, c.HasAttachments, nil); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		word string
		want int
	}{
		{"quokka", 1},
		{"zeppelin", 0},
		{"marmoset", 0},
	}
	for _, tt := range tests {
		t.Run(tt.word, func(t *testing.T) {
			if got := strings.Contains(c.Body, tt.word); got != (tt.want == 1) {
				t.Errorf("Body contains %q = %v", tt.word, got)
			}
			res, err := sm.Search(user, tt.word, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(res) != tt.want {
				t.Errorf("Search(%q) = %d results, want %d", tt.word, len(res), tt.want)
			}
		})
	}
}

func TestMailIndexContentCutsOnRuneBoundary(t *testing.T) {
	// The cap falls one byte into the first three-byte rune.
	raw := plainMessage(strings.Repeat("a", MaxIndexedBodyBytes-1) + strings.Repeat("\u20ac", 8))
	env, _, err := mimesafe.ReadEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Text) <= MaxIndexedBodyBytes || utf8.RuneStart(env.Text[MaxIndexedBodyBytes]) {
		t.Fatalf("precondition: the cap must fall inside a rune (len %d)", len(env.Text))
	}
	c := indexContentOf(t, raw)
	if !utf8.ValidString(c.Body) {
		t.Error("indexed body is not valid UTF-8")
	}
	if n := len(c.Body); n > MaxIndexedBodyBytes || n < MaxIndexedBodyBytes-utf8.UTFMax {
		t.Errorf("len(Body) = %d, want within %d bytes below %d", n, utf8.UTFMax, MaxIndexedBodyBytes)
	}
}

// BenchmarkMailIndexContent measures the blob read and MIME parse a tag change
// now pays per message, over text sizes spanning the storage plan's mix. A
// bulk tag change of N messages costs N times the figure.
func BenchmarkMailIndexContent(b *testing.B) {
	bs, err := NewBlobStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	for _, size := range []int{2 << 10, 20 << 10, 100 << 10, 1 << 20} {
		text := strings.Repeat("lorem ipsum dolor sit amet consectetur ", size/39+1)[:size]
		hash, err := bs.Put(plainMessage(text))
		if err != nil {
			b.Fatal(err)
		}
		meta := &bongov1.MailMeta{RawMessage: &bongov1.BlobRef{Hash: hash}}
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			b.SetBytes(int64(size))
			for b.Loop() {
				if _, err := MailIndexContent(bs, meta); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
