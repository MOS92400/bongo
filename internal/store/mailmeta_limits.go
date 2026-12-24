package store

import (
	"path"
	"strings"
	"unicode/utf8"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// Limits on the header values a MailMeta carries. A message is stored once as a
// blob, but its MailMeta is written through the Raft log for every recipient
// and every copy, so an unbounded header would be multiplied by both. The blob
// keeps the full headers.
const (
	maxMetaSubject = 2000
	maxMetaAddress = 2048
	// maxMetaAddressList bounds the To and the Cc list each.
	maxMetaAddressList = 64 << 10
	maxMetaReferences  = 8 << 10
	// maxMetaName bounds a DKIM domain, an attachment name and its type.
	maxMetaName = 255
)

// SanitizeMailMeta makes the header values of a MailMeta safe to store: valid
// UTF-8, because proto.Marshal fails on anything else, without control
// characters, because an encoded word in a received header can decode to a line
// break, and within the limits above.
func SanitizeMailMeta(meta *bongov1.MailMeta) {
	meta.Subject = cutUTF8(metaText(meta.Subject), maxMetaSubject)
	meta.From = metaAddress(meta.From)
	meta.To = metaAddresses(meta.To)
	meta.Cc = metaAddresses(meta.Cc)
	meta.MessageId = StoredHeader(metaText(meta.MessageId))
	meta.InReplyTo = StoredHeader(metaText(meta.InReplyTo))
	meta.References = metaReferences(metaText(meta.References))
	meta.ReplyTo = metaText(meta.ReplyTo)
	meta.ListId = metaText(meta.ListId)
	meta.ListPost = metaText(meta.ListPost)
	meta.DkimDomain = cutUTF8(metaText(meta.DkimDomain), maxMetaName)
	for _, a := range meta.Attachments {
		if a == nil {
			continue
		}
		a.ContentType = cutUTF8(metaText(a.ContentType), maxMetaName)
		a.Filename = metaFilename(metaText(a.Filename))
	}
}

// metaText returns v as valid UTF-8 with tabs as spaces and every other control
// character removed.
func metaText(v string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case r < 0x20 || r == 0x7F:
			return -1
		}
		return r
	}, sanitizeUTF8(v))
}

// cutUTF8 shortens v to at most limit bytes without splitting a character.
func cutUTF8(v string, limit int) string {
	if len(v) <= limit {
		return v
	}
	for limit > 0 && !utf8.RuneStart(v[limit]) {
		limit--
	}
	return v[:limit]
}

// metaAddress returns one address entry. An entry over the limit is reduced to
// its bare address, and dropped when that is not possible: cut short, it could
// name somebody else.
func metaAddress(v string) string {
	v = metaText(v)
	if len(v) <= maxMetaAddress {
		return v
	}
	if a := BareAddress(v); len(a) <= maxMetaAddress {
		return a
	}
	return ""
}

func metaAddresses(list []string) []string {
	size := 0
	for i, v := range list {
		list[i] = metaAddress(v)
		if size += len(list[i]); size > maxMetaAddressList {
			return list[:i]
		}
	}
	return list
}

// metaReferences shortens a References value to whole ids: the first, which
// names the thread, and as many of the latest as fit.
func metaReferences(v string) string {
	if len(v) <= maxMetaReferences {
		return v
	}
	ids := strings.Fields(v)
	if len(ids) == 0 {
		return ""
	}
	first := ids[0]
	if len(first) > MaxStoredHeaderBytes {
		first = ""
	}
	size, from := len(first), len(ids)
	for from > 1 && size+1+len(ids[from-1]) <= maxMetaReferences {
		from--
		size += 1 + len(ids[from])
	}
	return strings.TrimSpace(first + " " + strings.Join(ids[from:], " "))
}

// metaFilename shortens an attachment name and keeps its extension.
func metaFilename(v string) string {
	if len(v) <= maxMetaName {
		return v
	}
	ext := path.Ext(v)
	if len(ext) > 32 {
		ext = ""
	}
	return cutUTF8(v, maxMetaName-len(ext)) + ext
}
