package handlers

import (
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"time"

	"github.com/jhillyerd/enmime/v2"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"

	"github.com/bongo-project/bongo/internal/smime"
	"github.com/bongo-project/bongo/internal/web/templates"
)

// applySMIME sets the S/MIME badge of a message being shown. It runs for the
// message view and the shared folder view only, never for thread siblings, so a
// page costs one verification at most. It reads no blob (raw comes from the one
// read applyEnvelopeBody already made), caches nothing and writes nothing.
//
// Certificate validity is judged now, when the message is shown: the zero time
// tells the verifier to use the clock. MailMeta.received_at is not used because
// delivery stores the sender's Date header there, which the sender can
// backdate into an expired certificate's validity. A signature from a
// certificate that has expired since the message arrived therefore shows as
// expired.
func (h *MailHandler) applySMIME(ctx context.Context, detail *templates.MessageDetail, env *enmime.Envelope, raw []byte, meta *bongov1.MailMeta, userID, guid string) {
	if h.smimeVerify == nil || len(raw) == 0 {
		return
	}
	res := h.smimeVerify(ctx, raw, meta.From, time.Time{})
	if res.Status == smime.Invalid || res.Status == smime.Valid {
		// The signature covers the bytes the verifier found; the body shown
		// comes from the MIME parser. Show a verdict only when both are the
		// same bytes.
		if !signedShapeMatches(env) || !displayedPartIsSigned(env, raw, res) {
			res = smime.Result{Status: smime.Invalid, Reason: smime.Unsupported, Internal: res.Internal}
		}
	}
	switch res.Status {
	case smime.Valid:
		// The name is the sender's choice, stripped of address-like
		// characters by the verifier; the address is what matched From.
		signer := res.Signer
		switch {
		case res.Signer != "" && res.Address != "":
			signer = res.Signer + " <" + res.Address + ">"
		case res.Address != "":
			signer = res.Address
		}
		detail.SMIME = &templates.SMIMEView{Kind: "valid", Signer: signer}
	case smime.Invalid:
		detail.SMIME = &templates.SMIMEView{Kind: "invalid", Reason: res.Reason.Key()}
		if res.Internal {
			h.logger.Warn("web: s/mime verification unavailable", "user", userID, "guid", guid, "reason", res.Reason.Key())
		}
	case smime.Encrypted:
		// The encrypted part stays listed so it can be saved and opened elsewhere.
		detail.SMIME = &templates.SMIMEView{Kind: "encrypted"}
		return
	default:
		return
	}
	h.hideSignaturePart(detail, env)
}

// hideSignaturePart removes the listing of the signature part of a signed
// message, which the badge stands for. Other entries keep their URLs, which
// embed their index, and servableParts is unchanged.
func (h *MailHandler) hideSignaturePart(detail *templates.MessageDetail, env *enmime.Envelope) {
	if env == nil || env.Root == nil {
		return
	}
	for i, p := range servableParts(env) {
		if p.Parent != env.Root || !isSignaturePart(p.ContentType) {
			continue
		}
		// applyEnvelopeBody lists one entry per servable part, in order, before
		// any entry that only the stored record names, so the index lines up.
		if i < len(detail.Attachments) {
			detail.Attachments = slices.Delete(detail.Attachments, i, i+1)
		}
		return
	}
}

func isSignaturePart(contentType string) bool {
	switch strings.ToLower(contentType) {
	case "application/pkcs7-signature", "application/x-pkcs7-signature":
		return true
	}
	return false
}

// displayedPartIsSigned reports whether the first child enmime shows is the
// part the verdict is about.
//
// enmime keeps no raw bytes per part, so its first child cannot be hashed
// directly, and comparing decoded content would miss what decoding hides
// (headers, charset and transfer encoding). What decides which bytes that child
// was parsed from is the boundary enmime split the root on: env.Root.Boundary,
// after enmime's own header repairs and RFC 2047 decoding. The stored message is
// split again on exactly that boundary with the verifier's rules, which refuse
// any line other than the three delimiter lines that contains it (preamble and
// epilogue included), so under one boundary there is only one first part for any
// parser to find. Its digest must equal the digest of the bytes the verifier
// checked. If the verifier read another boundary (a header enmime decodes or
// repairs differently), the two parts differ and the verdict is not shown.
func displayedPartIsSigned(env *enmime.Envelope, raw []byte, res smime.Result) bool {
	if env == nil || env.Root == nil || res.Digest == ([sha256.Size]byte{}) {
		return false
	}
	shown, ok := smime.FirstPartDigest(raw, env.Root.Boundary)
	return ok && shown == res.Digest
}

// signedShapeMatches reports whether the parsed message is a multipart/signed
// with exactly two children, the second a signature leaf, and whether every part
// the page can show comes from the first child, so the body and attachments
// under the badge are the ones that were signed.
//
// enmime treats a nested part with a boundary parameter as a multipart whatever
// its media type (text/plain and text/html excepted), so a signature part
// declaring one would grow children of its own (an HTML body, an attachment)
// that the signature never covered. The signature part must therefore have no
// children and no boundary, and as a second line of defence every part in the
// tree and every attachment, inline and other part enmime lists must be the
// first child or below it; the only exception is the signature leaf, which the
// badge stands for.
func signedShapeMatches(env *enmime.Envelope) bool {
	if env == nil || env.Root == nil {
		return false
	}
	root := env.Root
	if !strings.EqualFold(root.ContentType, "multipart/signed") {
		return false
	}
	first := root.FirstChild
	if first == nil || first.NextSibling == nil || first.NextSibling.NextSibling != nil {
		return false
	}
	sig := first.NextSibling
	if !isSignaturePart(sig.ContentType) || sig.FirstChild != nil || sig.Boundary != "" {
		return false
	}
	shown := func(p *enmime.Part) bool { return p == sig || underPart(p, first) }
	stray := root.BreadthMatchFirst(func(p *enmime.Part) bool { return p != root && !shown(p) })
	if stray != nil {
		return false
	}
	for _, list := range [][]*enmime.Part{env.Attachments, env.Inlines, env.OtherParts} {
		for _, p := range list {
			if !shown(p) {
				return false
			}
		}
	}
	return true
}

// underPart reports whether p is top or a descendant of it.
func underPart(p, top *enmime.Part) bool {
	for q := p; q != nil; q = q.Parent {
		if q == top {
			return true
		}
	}
	return false
}
