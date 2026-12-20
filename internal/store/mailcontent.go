package store

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/bongo-project/bongo/internal/mimesafe"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// MaxIndexedBodyBytes caps how much body text is handed to Bleve for a single
// message: 256 KiB, the size the 1.0 plan sets (US-P2). Words past it are not
// searchable; the message itself is stored whole.
//
// This is a guard against pathological input, not an indexing strategy:
// ordinary mail has a few KiB of text and a long newsletter tens of KiB, so
// only pasted logs, generated reports and very long forwarded chains reach
// it. The alternative is letting one mail dictate the size of a user's index
// and the memory used to build it. Quoted replies are indexed with the rest of
// the body (docs/design/search.md).
const MaxIndexedBodyBytes = 256 << 10

// Reasons MailIndexContent has nothing to return. Callers tell them apart with
// errors.Is: the first and last will never change for the message, the second
// may (the blob may not have synced to this node yet).
var (
	ErrMailNoRawMessage   = errors.New("message has no raw-message hash")
	ErrMailBlobUnreadable = errors.New("message blob unreadable")
	ErrMailUnparseable    = errors.New("message cannot be parsed")
)

// MailContent is what the derived indexes need from one stored message.
type MailContent struct {
	// Body is the extracted text, truncated to MaxIndexedBodyBytes on a
	// UTF-8 rune boundary.
	Body string
	// Preview and HasAttachments are the list-view values (see MailPreview).
	Preview        string
	HasAttachments bool
}

// MailIndexContent reads and MIME-parses a stored message once and returns the
// body text for full-text indexing plus the list-view preview and attachment
// flag.
//
// Body text is not carried in MailMeta; it lives only in the blob, and the
// search index no longer stores it, so every re-index of a message needs this
// read. Never call it from FSM.Apply: raft serialises Apply, so a blob read
// there stalls every writer.
//
// The error wraps ErrMailNoRawMessage, ErrMailBlobUnreadable (also for a nil
// blob store) or ErrMailUnparseable; the underlying cause is wrapped as well.
func MailIndexContent(bs *BlobStore, meta *bongov1.MailMeta) (MailContent, error) {
	if bs == nil {
		return MailContent{}, fmt.Errorf("%w: no blob store", ErrMailBlobUnreadable)
	}
	if meta.GetRawMessage().GetHash() == "" {
		return MailContent{}, ErrMailNoRawMessage
	}
	raw, err := RawMessageBytes(bs, meta)
	if err != nil {
		return MailContent{}, fmt.Errorf("%w: %w", ErrMailBlobUnreadable, err)
	}
	env, _, err := mimesafe.ReadEnvelope(raw)
	if err != nil {
		return MailContent{}, fmt.Errorf("%w: %w", ErrMailUnparseable, err)
	}
	body := env.Text
	if len(body) > MaxIndexedBodyBytes {
		// Back off to the start of the rune the cap falls in, so the cut
		// never leaves half a character. Bounded by utf8.UTFMax so invalid
		// input (a run of continuation bytes) cannot walk further back.
		n := MaxIndexedBodyBytes
		for i := 0; i < utf8.UTFMax && n > 0 && !utf8.RuneStart(body[n]); i++ {
			n--
		}
		body = body[:n]
	}
	preview, hasAttachments := MailPreview(env)
	return MailContent{Body: body, Preview: preview, HasAttachments: hasAttachments}, nil
}
