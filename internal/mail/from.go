package mail

import (
	"bytes"
	netmail "net/mail"
	"strings"
)

// maxFromDomains bounds the domains FromDomains returns. Each costs DNS
// lookups, and real mail names one.
const maxFromDomains = 4

// FromFields returns the unfolded value of every From field in the header
// block of rawMsg, by its own scan rather than a parser's. The MIME parser and
// net/mail disagree on some spellings ("From :" is a From field to the first
// and to many mail clients, an unknown field to the second), so a check that
// asks only one of them can judge a different address than the one displayed.
// A line without a colon is taken as part of the field before it.
func FromFields(rawMsg []byte) []string {
	var fields []string
	inFrom := false
	for line := range bytes.Lines(rawMsg) {
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if len(line) == 0 {
			break
		}
		colon := bytes.IndexByte(line, ':')
		if line[0] == ' ' || line[0] == '\t' || colon < 0 {
			if inFrom {
				fields[len(fields)-1] += " " + string(bytes.TrimSpace(line))
			}
			continue
		}
		inFrom = strings.EqualFold(string(bytes.TrimRight(line[:colon], " \t")), "From")
		if inFrom {
			fields = append(fields, string(bytes.TrimSpace(line[colon+1:])))
		}
	}
	return fields
}

// FromDomains returns every distinct domain the From fields of rawMsg name.
// ok is false when a sender cannot be told from them: no From field, a field
// without a readable address, or more than maxFromDomains domains.
//
// A field that does not parse as an address list still names domains: each one
// that follows an '@' is returned, so a trailing comma or a second address in
// a comment cannot hide the domain a reader sees.
func FromDomains(rawMsg []byte) (domains []string, ok bool) {
	fields := FromFields(rawMsg)
	if len(fields) == 0 {
		return nil, false
	}
	seen := make(map[string]bool)
	for _, field := range fields {
		found := fieldDomains(field)
		if len(found) == 0 {
			return nil, false
		}
		for _, d := range found {
			if d == "" {
				return nil, false
			}
			if !seen[d] {
				seen[d] = true
				domains = append(domains, d)
			}
		}
		if len(domains) > maxFromDomains {
			return nil, false
		}
	}
	return domains, true
}

// fieldDomains lists the domains of one From value. An entry is empty where an
// '@' is not followed by a domain.
func fieldDomains(field string) []string {
	var out []string
	if list, err := netmail.ParseAddressList(field); err == nil {
		for _, a := range list {
			out = append(out, normalizeDomain(a.Address[strings.LastIndexByte(a.Address, '@')+1:]))
		}
		return out
	}
	for i := strings.IndexByte(field, '@'); i >= 0; i = strings.IndexByte(field, '@') {
		field = strings.TrimLeft(field[i+1:], " \t")
		end := strings.IndexFunc(field, func(r rune) bool { return !isDomainRune(r) })
		if end < 0 {
			end = len(field)
		}
		out = append(out, normalizeDomain(field[:end]))
		field = field[end:]
		if len(out) > maxFromDomains {
			break
		}
	}
	return out
}

func isDomainRune(r rune) bool {
	return r >= 0x80 || r == '.' || r == '-' || r == '_' ||
		'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9'
}
