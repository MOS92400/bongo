package ldapd

import (
	"errors"
	"strings"
	"testing"
)

func and(c ...[]byte) []byte { return enc(tagFilterAnd, c...) }
func or(c ...[]byte) []byte  { return enc(tagFilterOr, c...) }
func not(c []byte) []byte    { return enc(tagFilterNot, c) }
func present(a string) []byte {
	return enc(tagFilterPresent, []byte(a))
}

func sub(attr string, parts ...[]byte) []byte {
	return enc(tagFilterSubstrings, encOctet(attr), enc(tagSequence, parts...))
}
func initial(s string) []byte { return encTaggedOctet(0x80, s) }
func anyPart(s string) []byte { return encTaggedOctet(0x81, s) }
func final(s string) []byte   { return encTaggedOctet(0x82, s) }

func mustFilter(t *testing.T, b []byte) *Filter {
	t.Helper()
	f, rest, err := parseFilter(b)
	if err != nil || len(rest) != 0 {
		t.Fatalf("parseFilter: %v (rest %d)", err, len(rest))
	}
	return f
}

func TestFilterEval(t *testing.T) {
	alice := newEntry(Entry{Address: "alice@example.org", DisplayName: "Alice Marie Smith"})
	bare := newEntry(Entry{Address: "info@example.org"})
	tests := []struct {
		name   string
		filter []byte
		e      entry
		want   tri
	}{
		{"equality case folded", eqFilter("CN", "ALICE marie SMITH"), alice, triTrue},
		{"equality miss", eqFilter("cn", "alice"), alice, triFalse},
		{"equality on mail", eqFilter("mail", "Alice@Example.ORG"), alice, triTrue},
		{"objectClass inetOrgPerson", eqFilter("objectClass", "inetorgperson"), alice, triTrue},
		{"oid attribute", eqFilter("2.5.4.3", "alice marie smith"), alice, triTrue},
		{"attribute option dropped", eqFilter("cn;lang-en", "alice marie smith"), alice, triTrue},
		{"approx is equality", enc(tagFilterApprox, encOctet("sn"), encOctet("smith")), alice, triTrue},
		{"unknown attribute undefined", eqFilter("telephoneNumber", "1"), alice, triUndefined},
		{"present known", present("givenName"), alice, triTrue},
		{"present absent value", present("givenName"), bare, triFalse},
		{"present unknown undefined", present("foo"), alice, triUndefined},
		{"substring initial", sub("cn", initial("ali")), alice, triTrue},
		{"substring any", sub("cn", anyPart("marie")), alice, triTrue},
		{"substring final", sub("mail", final("example.org")), alice, triTrue},
		{"substring all parts", sub("cn", initial("al"), anyPart("ie"), anyPart("mi"), final("th")), alice, triTrue},
		{"substring parts overlap", sub("cn", initial("alice"), final("ce")), alice, triFalse},
		{"substring order", sub("cn", anyPart("smith"), anyPart("alice")), alice, triFalse},
		{"substring unknown attr", sub("foo", initial("a")), alice, triUndefined},
		{"ge undefined", enc(tagFilterGE, encOctet("cn"), encOctet("a")), alice, triUndefined},
		{"le undefined", enc(tagFilterLE, encOctet("cn"), encOctet("a")), alice, triUndefined},
		{"extensible undefined", enc(tagFilterExtensible, encTaggedOctet(0x81, "cn")), alice, triUndefined},
		{"and true", and(eqFilter("sn", "smith"), present("mail")), alice, triTrue},
		{"and false beats undefined", and(eqFilter("foo", "x"), eqFilter("sn", "jones")), alice, triFalse},
		{"and undefined", and(eqFilter("foo", "x"), eqFilter("sn", "smith")), alice, triUndefined},
		{"or true beats undefined", or(eqFilter("foo", "x"), eqFilter("sn", "smith")), alice, triTrue},
		{"or undefined", or(eqFilter("foo", "x"), eqFilter("sn", "jones")), alice, triUndefined},
		{"or false", or(eqFilter("sn", "jones")), alice, triFalse},
		{"not true", not(eqFilter("sn", "smith")), alice, triFalse},
		{"not false", not(eqFilter("sn", "jones")), alice, triTrue},
		{"not undefined stays undefined", not(eqFilter("foo", "x")), alice, triUndefined},
		{"empty and is true", and(), alice, triTrue},
		{"empty or is false", or(), alice, triFalse},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := mustFilter(t, tc.filter).eval(&tc.e); got != tc.want {
				t.Fatalf("eval = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestEntryAttributes(t *testing.T) {
	tests := []struct {
		name, display, address string
		cn, sn, given          string
	}{
		{"two words", "Alice Smith", "alice@example.org", "Alice Smith", "Smith", "Alice"},
		{"three words", "Alice Marie Smith", "a@example.org", "Alice Marie Smith", "Smith", "Alice Marie"},
		{"one word", "Support", "support@example.org", "Support", "Support", ""},
		{"no name", "", "info@example.org", "info@example.org", "info", ""},
		{"control characters stripped", "Al\r\nice Smith", "al@example.org", "Alice Smith", "Smith", "Alice"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEntry(Entry{Address: tc.address, DisplayName: tc.display})
			if e.raw[aCN][0] != tc.cn || e.raw[aSN][0] != tc.sn {
				t.Fatalf("cn %q sn %q", e.raw[aCN], e.raw[aSN])
			}
			if tc.given == "" && len(e.raw[aGivenName]) != 0 || tc.given != "" && e.raw[aGivenName][0] != tc.given {
				t.Fatalf("givenName %q", e.raw[aGivenName])
			}
		})
	}
}

func TestFilterCaps(t *testing.T) {
	deepNot := func(n int) []byte {
		f := eqFilter("cn", "a")
		for range n {
			f = not(f)
		}
		return f
	}
	var wide [][]byte
	for range 70 {
		wide = append(wide, eqFilter("cn", "a"))
	}
	var manyAny [][]byte
	for range 9 {
		manyAny = append(manyAny, anyPart("a"))
	}
	tests := []struct {
		name   string
		filter []byte
		want   error
	}{
		{"depth 10 accepted", deepNot(9), nil},
		{"depth 11 refused", deepNot(10), ErrTooComplex},
		{"64 nodes accepted", or(wide[:63]...), nil},
		{"65 nodes refused", or(wide[:64]...), ErrTooComplex},
		{"70 nodes refused", or(wide...), ErrTooComplex},
		{"substring part 256 accepted", sub("cn", initial(strings.Repeat("a", 256))), nil},
		{"substring part 257 refused", sub("cn", initial(strings.Repeat("a", 257))), ErrTooComplex},
		{"assertion value 257 refused", eqFilter("cn", strings.Repeat("a", 257)), ErrTooComplex},
		{"8 any parts accepted", sub("cn", manyAny[:8]...), nil},
		{"9 any parts refused", sub("cn", manyAny...), ErrTooComplex},
		{"initial after any", sub("cn", anyPart("a"), initial("b")), ErrMalformed},
		{"two finals", sub("cn", final("a"), final("b")), ErrMalformed},
		{"any after final", sub("cn", final("a"), anyPart("b")), ErrMalformed},
		{"empty substring list", sub("cn"), ErrMalformed},
		{"not with two children", enc(tagFilterNot, eqFilter("cn", "a"), eqFilter("cn", "b")), ErrMalformed},
		{"unknown tag", enc(0xb7, encOctet("a")), ErrMalformed},
		{"truncated", []byte{0xa3, 0x05, 0x04}, ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseFilter(tc.filter)
			if !errors.Is(err, tc.want) && (err != nil || tc.want != nil) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestEvalGrowthIsLinear(t *testing.T) {
	f := mustFilter(t, or(eqFilter("cn", "zzz"), sub("mail", initial("q"), anyPart("w"), final("e")), not(present("sn")), and(eqFilter("sn", "x"), eqFilter("givenName", "y"))))
	build := func(n int) []entry {
		out := make([]entry, n)
		for i := range out {
			out[i] = newEntry(Entry{Address: "user@example.org", DisplayName: "Some Person"})
		}
		return out
	}
	run := func(es []entry) func() {
		return func() {
			for range 50 {
				for i := range es {
					f.eval(&es[i])
				}
			}
		}
	}
	// Quadratic growth would be about 64x. A 4x step with a bound of 8 left
	// too little room: a loaded CI runner measured 8.3x for linear code.
	small, large := build(250), build(2000)
	ds, dl := best(7, run(small)), best(7, run(large))
	if ratio := float64(dl) / float64(ds); ratio > 24 {
		t.Fatalf("8x entries cost %.1fx", ratio)
	}
}
