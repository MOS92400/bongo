package mimesafe

import (
	"strings"
	"testing"
)

// These pin what enmime v2 does differently from v1 where Bongo relies on it, so
// that a later upgrade cannot change it unnoticed.

// A nested text/plain or text/html part is text even with a boundary parameter;
// v1 read it as a multipart. Check still counts inside it, which is safe.
func TestNestedTextPartWithBoundaryIsNotDescended(t *testing.T) {
	inner := "--YY\r\nContent-Type: application/x-thing; name=a.exe\r\n\r\nMZ\r\n--YY--"
	for _, ct := range []string{"text/plain", "text/html"} {
		t.Run(ct, func(t *testing.T) {
			raw := mixed(textPart(ct+"; boundary=YY", "", []byte(inner)))
			env, degraded, err := ReadEnvelope(raw)
			if err != nil || degraded {
				t.Fatalf("degraded = %v, err = %v", degraded, err)
			}
			p := env.Root.FirstChild
			if p.FirstChild != nil || string(p.Content) != inner || len(env.Attachments)+len(env.OtherParts) != 0 {
				t.Errorf("part was descended into: %q", p.Content)
			}
			// The S/MIME shape check refuses a signature part by its Boundary.
			if p.Boundary != "YY" {
				t.Errorf("Boundary = %q", p.Boundary)
			}
			depth, parts, err := Check(raw)
			if err != nil || depth < 2 || parts < 2 {
				t.Errorf("Check = %d, %d, %v", depth, parts, err)
			}
		})
	}
}

// v1 dropped a parameter whose name appeared anywhere earlier in the header, and
// failed the whole message on a name repeated in another case. v2 matches exact
// names, ignoring case, and keeps the first.
func TestMediaTypeParametersMatchByExactName(t *testing.T) {
	tests := []struct{ name, header, want string }{
		{"name after filename", "Content-Type: application/pdf; filename=a.txt; name=b.exe", "b.exe"},
		{"name before filename", "Content-Type: application/pdf; name=b.exe; filename=a.txt", "b.exe"},
		{"name after xname", "Content-Type: application/pdf; xname=a.txt; name=b.exe", "b.exe"},
		{"name before xname", "Content-Type: application/pdf; name=b.exe; xname=a.txt", "b.exe"},
		{"repeated in upper case", "Content-Type: application/pdf; name=a.txt; NAME=b.exe", "a.txt"},
		{"repeated, upper case first", "Content-Type: application/pdf; NAME=b.exe; name=a.txt", "b.exe"},
		{"disposition filename after xfilename", "Content-Type: application/pdf\r\nContent-Disposition: attachment; xfilename=a.txt; filename=b.exe", "b.exe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, _, err := ReadEnvelope(mixed([]byte(tt.header + "\r\n\r\nx")))
			if err != nil {
				t.Fatal(err)
			}
			if got := env.Root.FirstChild.FileName; got != tt.want {
				t.Errorf("FileName = %q, want %q", got, tt.want)
			}
		})
	}

	// The same matching decides charset.
	body := long("12 \xa4. ")
	env, reparsed, err := parseFull(message("text/plain; xcharset=utf-8; charset=iso-8859-15", "8bit", []byte(body)))
	if err != nil || reparsed || !strings.Contains(env.Text, "€") {
		t.Errorf("charset after xcharset: reparsed %v, err %v", reparsed, err)
	}
}

// enmime has its own part limit, 10000 by default. It stays far above MaxParts,
// so a message over ours degrades instead of failing with an error.
func TestOwnPartLimitComesBeforeEnmimes(t *testing.T) {
	part := textPart("text/plain", "", []byte("x"))
	parts := make([][]byte, 10001)
	for i := range parts {
		parts[i] = part
	}
	env, degraded, err := ReadEnvelope(mixed(parts...))
	if err != nil || !degraded || env.GetHeader("Subject") != "mixed" {
		t.Fatalf("degraded = %v, err = %v", degraded, err)
	}
}
