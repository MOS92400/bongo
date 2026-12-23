package mail

import "strings"

const (
	// maxMsgIDLen is the longest message id written into a header, the line
	// limit of RFC 5322.
	maxMsgIDLen = 998
	// maxReferences bounds the ids of one References header.
	maxReferences = 100
	// foldReferencesAt is the length from which References takes one line per
	// id, so the header stays under the line limit.
	foldReferencesAt = 900
)

// CleanMsgID returns id when it can be written into an In-Reply-To or
// References header as it is, else "". The ids come from received mail, where
// an encoded word decodes to anything, line breaks included. Any printable
// ASCII without spaces or angle brackets is taken between the brackets: ids in
// real mail break the RFC 5322 grammar in many harmless ways, and dropping
// those would break threading.
func CleanMsgID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) < 3 || len(id) > maxMsgIDLen || id[0] != '<' || id[len(id)-1] != '>' {
		return ""
	}
	for i := 1; i < len(id)-1; i++ {
		if c := id[i]; c <= 0x20 || c >= 0x7F || c == '<' || c == '>' {
			return ""
		}
	}
	return id
}

// CleanReferences returns the usable ids of a References value, ready to be
// written into a header. Of a very long list it keeps the first id, which names
// the thread, and the most recent ones.
func CleanReferences(refs string) string {
	var ids []string
	size := 0
	// Ids may follow each other without a space.
	for _, f := range strings.Fields(strings.ReplaceAll(refs, "><", "> <")) {
		if id := CleanMsgID(f); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) > maxReferences {
		ids = append(ids[:1:1], ids[len(ids)-maxReferences+1:]...)
	}
	for _, id := range ids {
		size += len(id) + 1
	}
	if size > foldReferencesAt {
		return strings.Join(ids, "\r\n ")
	}
	return strings.Join(ids, " ")
}
