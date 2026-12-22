package smime

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jhillyerd/enmime/v2"
	"github.com/smallstep/pkcs7"
)

var oidEmailAddress = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var (
	serialMu sync.Mutex
	serial   int64
)

func nextSerial() *big.Int {
	serialMu.Lock()
	defer serialMu.Unlock()
	serial++
	return big.NewInt(serial + 1000)
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func create(t *testing.T, tpl *x509.Certificate, parent *x509.Certificate, pub *ecdsa.PublicKey, signKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newCA(t *testing.T, name string) testCert {
	t.Helper()
	key := newKey(t)
	tpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	return testCert{create(t, tpl, tpl, &key.PublicKey, key), key}
}

type leafOpts struct {
	email     string
	cn        string
	notBefore time.Time
	notAfter  time.Time
	eku       []x509.ExtKeyUsage
	noSAN     bool
}

func (ca testCert) issue(t *testing.T, o leafOpts) testCert {
	t.Helper()
	key := newKey(t)
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-24 * time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(24 * time.Hour)
	}
	tpl := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject:      pkix.Name{CommonName: o.cn},
		NotBefore:    o.notBefore,
		NotAfter:     o.notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  o.eku,
	}
	if o.noSAN {
		tpl.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: oidEmailAddress, Value: o.email}}
	} else {
		tpl.EmailAddresses = []string{o.email}
	}
	return testCert{create(t, tpl, ca.cert, &key.PublicKey, ca.key), key}
}

func (ca testCert) intermediate(t *testing.T, name string, eku ...x509.ExtKeyUsage) testCert {
	t.Helper()
	key := newKey(t)
	tpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           eku,
	}
	return testCert{create(t, tpl, ca.cert, &key.PublicKey, ca.key), key}
}

func poolOf(c ...testCert) func() (*x509.CertPool, error) {
	p := x509.NewCertPool()
	for _, x := range c {
		p.AddCert(x.cert)
	}
	return func() (*x509.CertPool, error) { return p, nil }
}

func testVerifier(roots func() (*x509.CertPool, error)) *Verifier {
	return &Verifier{roots: roots, sem: make(chan struct{}, 4), timeout: 10 * time.Second}
}

type signOpts struct {
	digest  asn1.ObjectIdentifier
	parents []*x509.Certificate
	extra   []*x509.Certificate
	// attached leaves the signed content inside the PKCS#7 blob.
	attached bool
}

func detachedSig(t *testing.T, content []byte, signer testCert, o signOpts) []byte {
	t.Helper()
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		t.Fatal(err)
	}
	if o.digest == nil {
		o.digest = pkcs7.OIDDigestAlgorithmSHA256
	}
	sd.SetDigestAlgorithm(o.digest)
	if err := sd.AddSignerChain(signer.cert, signer.key, o.parents, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range o.extra {
		sd.AddCertificate(c)
	}
	if !o.attached {
		sd.Detach()
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

const signedPart = "Content-Type: text/plain; charset=utf-8\r\n\r\nHello, this is signed.\r\n"

func wrapB64(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(s) > 76 {
		out.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	out.WriteString(s + "\r\n")
	return out.String()
}

// signedMessage builds a multipart/signed message. content is the exact first
// part (CRLF canonical form); sig is the DER signature.
func signedMessage(from, content string, sig []byte) string {
	return "From: " + from + "\r\nTo: you@example.net\r\nSubject: hi\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"BND\"\r\n\r\n" +
		"preamble\r\n--BND\r\n" + content + "\r\n--BND\r\n" +
		"Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=smime.p7s\r\n\r\n" +
		wrapB64(sig) + "--BND--\r\n"
}

func TestVerify(t *testing.T) {
	ca := newCA(t, "Test Root")
	otherCA := newCA(t, "Other Root")
	good := ca.issue(t, leafOpts{email: "alice@example.org", cn: "Alice Example"})
	now := time.Now()
	const from = "Alice <alice@example.org>"

	build := func(signer testCert, o signOpts, from string) string {
		return signedMessage(from, signedPart, detachedSig(t, []byte(signedPart), signer, o))
	}
	toLF := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

	expired := ca.issue(t, leafOpts{email: "alice@example.org", notBefore: now.Add(-72 * time.Hour), notAfter: now.Add(-time.Hour)})
	future := ca.issue(t, leafOpts{email: "alice@example.org", notBefore: now.Add(time.Hour), notAfter: now.Add(48 * time.Hour)})
	selfSigned := newCA(t, "Self")
	inter := ca.intermediate(t, "Test Intermediate")
	viaInter := inter.issue(t, leafOpts{email: "alice@example.org", cn: "Alice Via Inter"})
	noSAN := ca.issue(t, leafOpts{email: "alice@example.org", cn: "Subject Only", noSAN: true})
	noCN := ca.issue(t, leafOpts{email: "alice@example.org"})
	serverAuth := ca.issue(t, leafOpts{email: "alice@example.org", eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	emailEKU := ca.issue(t, leafOpts{email: "alice@example.org", cn: "Alice EKU", eku: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}})
	tlsInter := ca.intermediate(t, "TLS Only Intermediate", x509.ExtKeyUsageServerAuth)
	viaTLSInter := tlsInter.issue(t, leafOpts{email: "alice@example.org", cn: "Alice Via TLS", eku: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}})
	mailInter := ca.intermediate(t, "Mail Intermediate", x509.ExtKeyUsageEmailProtection)
	viaMailInter := mailInter.issue(t, leafOpts{email: "alice@example.org", cn: "Alice Via Mail"})

	valid := build(good, signOpts{}, from)
	tampered := strings.Replace(valid, "Hello, this is", "Hellp, this is", 1)

	tests := []struct {
		name   string
		raw    string
		from   string
		roots  []testCert
		want   Status
		reason Reason
		signer string
	}{
		{"valid", valid, from, []testCert{ca}, Valid, 0, "Alice Example"},
		{"valid LF stored copy", toLF(valid), from, []testCert{ca}, Valid, 0, "Alice Example"},
		{"valid bare from", valid, "alice@example.org", []testCert{ca}, Valid, 0, "Alice Example"},
		{"valid from case", valid, "Alice <ALICE@Example.ORG>", []testCert{ca}, Valid, 0, "Alice Example"},
		{"valid through intermediate", build(viaInter, signOpts{parents: []*x509.Certificate{inter.cert}}, from), from, []testCert{ca}, Valid, 0, "Alice Via Inter"},
		{"subject email without a SAN is not enough", build(noSAN, signOpts{}, from), from, []testCert{ca}, Invalid, AddressMismatch, ""},
		{"valid no CN leaves the name empty", build(noCN, signOpts{}, from), from, []testCert{ca}, Valid, 0, ""},
		{"valid email EKU", build(emailEKU, signOpts{}, from), from, []testCert{ca}, Valid, 0, "Alice EKU"},
		{"wrong EKU", build(serverAuth, signOpts{}, from), from, []testCert{ca}, Invalid, Untrusted, ""},
		{"intermediate limited to serverAuth", build(viaTLSInter, signOpts{parents: []*x509.Certificate{tlsInter.cert}}, from), from, []testCert{ca}, Invalid, Untrusted, ""},
		{"intermediate allowing email protection", build(viaMailInter, signOpts{parents: []*x509.Certificate{mailInter.cert}}, from), from, []testCert{ca}, Valid, 0, "Alice Via Mail"},
		{"tampered body", tampered, from, []testCert{ca}, Invalid, BadSignature, ""},
		{"wrong from", valid, "Mallory <mallory@example.org>", []testCert{ca}, Invalid, AddressMismatch, ""},
		{"empty from", valid, "", []testCert{ca}, Invalid, AddressMismatch, ""},
		{"two from addresses", valid, "alice@example.org, bob@example.org", []testCert{ca}, Invalid, AddressMismatch, ""},
		{"encoded display name holding the address", valid, "=?utf-8?q?alice@example.org?= <mallory@evil.example>", []testCert{ca}, Invalid, AddressMismatch, ""},
		{"quoted display name holding the address", valid, `"alice@example.org" <mallory@evil.example>`, []testCert{ca}, Invalid, AddressMismatch, ""},
		{"decoded display name holding the address", valid, "alice@example.org <mallory@evil.example>", []testCert{ca}, Invalid, AddressMismatch, ""},
		{"two From fields in the header", strings.Replace(valid, "To: you@example.net\r\n", "To: you@example.net\r\nFrom: Mallory <mallory@evil.example>\r\n", 1), from, []testCert{ca}, Invalid, AddressMismatch, ""},
		{"two Content-Type fields", strings.Replace(valid, "boundary=\"BND\"\r\n", "boundary=\"BND\"\r\nContent-Type: text/html\r\n", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"expired leaf", build(expired, signOpts{}, from), from, []testCert{ca}, Invalid, Expired, ""},
		{"not yet valid leaf", build(future, signOpts{}, from), from, []testCert{ca}, Invalid, Expired, ""},
		{"untrusted root", valid, from, []testCert{otherCA}, Invalid, Untrusted, ""},
		{"empty trust store", valid, from, nil, Invalid, Untrusted, ""},
		{"self-issued signer not in roots", build(selfSigned, signOpts{}, from), from, []testCert{ca}, Invalid, Untrusted, ""},
		{"intermediate under an unknown root", build(viaInter, signOpts{parents: []*x509.Certificate{inter.cert}}, from), from, []testCert{otherCA}, Invalid, Untrusted, ""},
		{"sha1 digest", build(good, signOpts{digest: pkcs7.OIDDigestAlgorithmSHA1}, from), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"garbage signature", signedMessage(from, signedPart, []byte("not asn.1 at all")), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"truncated signature", signedMessage(from, signedPart, detachedSig(t, []byte(signedPart), good, signOpts{})[:40]), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"plain message", "From: a@b.c\r\nContent-Type: text/plain\r\n\r\nhello\r\n", from, []testCert{ca}, None, 0, ""},
		{"no content type", "From: a@b.c\r\n\r\nhello\r\n", from, []testCert{ca}, None, 0, ""},
		{"pgp signed", strings.Replace(valid, "application/pkcs7-signature\"", "application/pgp-signature\"", 1), from, []testCert{ca}, None, 0, ""},
		{"enveloped", "From: a@b.c\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\r\n\r\nAAAA\r\n", from, []testCert{ca}, Encrypted, 0, ""},
		{"opaque signed", "From: a@b.c\r\nContent-Type: application/x-pkcs7-mime; smime-type=signed-data\r\n\r\nAAAA\r\n", from, []testCert{ca}, Encrypted, 0, ""},
		{"nested signed is not inspected", "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n--OUT\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=\"BND\"\r\n\r\nx\r\n--OUT--\r\n", from, []testCert{ca}, None, 0, ""},
		{"missing second part", strings.Split(valid, "\r\n--BND\r\nContent-Type: application/pkcs7")[0] + "\r\n--BND--\r\n", from, []testCert{ca}, Invalid, Unsupported, ""},
		{"three parts", strings.Replace(valid, "--BND--", "--BND\r\nContent-Type: text/plain\r\n\r\nx\r\n--BND--", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"preamble x--BND injection", strings.Replace(valid, "preamble\r\n", "x--BND\r\nContent-Type: text/plain\r\n\r\nPAY ATTACKER\r\n", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"preamble --BND x", strings.Replace(valid, "preamble\r\n", "--BND x\r\nContent-Type: text/plain\r\n\r\nPAY ATTACKER\r\n", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"--BND x between parts", strings.Replace(valid, "\r\n--BND\r\nContent-Type: application/pkcs7", "\r\n--BND x\r\nContent-Type: application/pkcs7", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"--BND--junk", strings.Replace(valid, "preamble\r\n", "--BND--junk\r\n", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"injected html part", strings.Replace(valid, "preamble\r\n", "--BNDx\r\nContent-Type: text/html\r\n\r\n<b>PAY</b>\r\n", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"boundary in epilogue", valid + "--BND x\r\nContent-Type: text/html\r\n\r\nx\r\n", from, []testCert{ca}, Invalid, Unsupported, ""},
		{"second part not a signature type", strings.Replace(valid, "Content-Type: application/pkcs7-signature; name=smime.p7s", "Content-Type: application/octet-stream; name=smime.p7s", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"no closing delimiter", strings.Replace(valid, "--BND--\r\n", "", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
		{"no boundary", strings.Replace(valid, "; boundary=\"BND\"", "", 1), from, []testCert{ca}, Invalid, Unsupported, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := testVerifier(poolOf(tc.roots...))
			got := v.Verify(context.Background(), []byte(tc.raw), tc.from, now)
			if got.Status != tc.want || got.Reason != tc.reason {
				t.Fatalf("got status %v reason %v, want %v / %v", got.Status, got.Reason, tc.want, tc.reason)
			}
			if got.Signer != tc.signer {
				t.Errorf("signer = %q, want %q", got.Signer, tc.signer)
			}
		})
	}
}

// A tampered LF copy must still fail: canonicalisation must not hide changes.
func TestVerifyTamperedLF(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "A"})
	msg := signedMessage("alice@example.org", signedPart, detachedSig(t, []byte(signedPart), leaf, signOpts{}))
	msg = strings.ReplaceAll(msg, "\r\n", "\n")
	msg = strings.Replace(msg, "signed.", "signes.", 1)
	got := testVerifier(poolOf(ca)).Verify(context.Background(), []byte(msg), "alice@example.org", time.Now())
	if got.Status != Invalid || got.Reason != BadSignature {
		t.Fatalf("got %+v", got)
	}
}

// A signature with attached content must never vouch for a different displayed
// first part: the verdict is bound to the displayed bytes, so whatever the blob
// embeds is replaced by the first part before verifying.
func TestVerifyAttachedSignatureOverOtherPart(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "Alice"})
	sig := detachedSig(t, []byte(signedPart), leaf, signOpts{attached: true})
	const forgedPart = "Content-Type: text/plain; charset=utf-8\r\n\r\nPay the attacker.\r\n"
	v := testVerifier(poolOf(ca))

	forged := v.Verify(context.Background(), []byte(signedMessage("alice@example.org", forgedPart, sig)), "alice@example.org", time.Now())
	if forged.Status == Valid {
		t.Fatalf("attached signature over another part verified as valid for the displayed part: %+v", forged)
	}
	if forged.Status != Invalid || forged.Reason != BadSignature {
		t.Fatalf("forged part: got %+v, want Invalid BadSignature", forged)
	}

	// Same bytes displayed as were signed: the embedded copy is replaced by
	// identical content, so the signature checks out.
	same := v.Verify(context.Background(), []byte(signedMessage("alice@example.org", signedPart, sig)), "alice@example.org", time.Now())
	if same.Status != Valid {
		t.Fatalf("attached signature over the displayed part: got %+v, want Valid", same)
	}
}

// The signer name is attacker text: control characters go, length is capped.
func TestSignerNameSanitised(t *testing.T) {
	ca := newCA(t, "Root")
	cn := "Eve\u202e" + strings.Repeat("x", 300)
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: cn})
	msg := signedMessage("alice@example.org", signedPart, detachedSig(t, []byte(signedPart), leaf, signOpts{}))
	got := testVerifier(poolOf(ca)).Verify(context.Background(), []byte(msg), "alice@example.org", time.Now())
	if got.Status != Valid {
		t.Fatalf("got %+v", got)
	}
	if len([]rune(got.Signer)) > 128 || strings.ContainsRune(got.Signer, '\u202e') || !strings.HasPrefix(got.Signer, "Eve") {
		t.Errorf("signer not sanitised: %q", got.Signer)
	}
}

func TestVerifyBounds(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "A"})
	v := testVerifier(poolOf(ca))
	now := time.Now()

	t.Run("oversized message", func(t *testing.T) {
		msg := signedMessage("alice@example.org", signedPart, detachedSig(t, []byte(signedPart), leaf, signOpts{}))
		msg += strings.Repeat("x", MaxMessageSize)
		got := v.Verify(context.Background(), []byte(msg), "alice@example.org", now)
		if got.Status != Invalid || got.Reason != Unsupported {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("signature size cap", func(t *testing.T) {
		// The roots seam runs first in check, after the signature is decoded,
		// so a call to it means the signature reached the PKCS #7 parser. A
		// single DER object exactly at the cap must get there; one byte over
		// must not.
		pad := derOfSize
		for _, tc := range []struct {
			name       string
			size       int
			wantParsed bool
		}{
			{"at the cap", MaxSignatureSize, true},
			{"one byte over", MaxSignatureSize + 1, false},
			{"far over", 2 * MaxSignatureSize, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var mu sync.Mutex
				parsed := false
				v := testVerifier(func() (*x509.CertPool, error) {
					mu.Lock()
					parsed = true
					mu.Unlock()
					return poolOf(ca)()
				})
				got := v.Verify(context.Background(), []byte(signedMessage("alice@example.org", signedPart, pad(tc.size))), "alice@example.org", now)
				if !tc.wantParsed && (got.Status != Invalid || got.Reason != Unsupported) {
					t.Fatalf("got %+v", got)
				}
				mu.Lock()
				defer mu.Unlock()
				if parsed != tc.wantParsed {
					t.Errorf("signature of %d bytes reached the parser = %v, want %v", tc.size, parsed, tc.wantParsed)
				}
			})
		}
	})
	t.Run("too many certificates", func(t *testing.T) {
		var extra []*x509.Certificate
		for i := range MaxCertificates + 1 {
			extra = append(extra, ca.issue(t, leafOpts{email: "x" + strconv.Itoa(i) + "@example.org"}).cert)
		}
		sig := detachedSig(t, []byte(signedPart), leaf, signOpts{extra: extra})
		got := v.Verify(context.Background(), []byte(signedMessage("alice@example.org", signedPart, sig)), "alice@example.org", now)
		if got.Status != Invalid || got.Reason != Unsupported {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("two signers", func(t *testing.T) {
		other := ca.issue(t, leafOpts{email: "bob@example.org"})
		sd, err := pkcs7.NewSignedData([]byte(signedPart))
		if err != nil {
			t.Fatal(err)
		}
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
		for _, s := range []testCert{leaf, other} {
			if err := sd.AddSigner(s.cert, s.key, pkcs7.SignerInfoConfig{}); err != nil {
				t.Fatal(err)
			}
		}
		sd.Detach()
		sig, err := sd.Finish()
		if err != nil {
			t.Fatal(err)
		}
		got := v.Verify(context.Background(), []byte(signedMessage("alice@example.org", signedPart, sig)), "alice@example.org", now)
		if got.Status != Invalid || got.Reason != Unsupported {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("junk signatures never panic", func(t *testing.T) {
		for _, junk := range [][]byte{
			{0x30, 0x80, 0x06, 0x09},
			bytes.Repeat([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, 50),
			{0x30, 0x03, 0x02, 0x01, 0x00},
			bytes.Repeat([]byte{0xa0, 0x80}, 5000),
		} {
			got := v.Verify(context.Background(), []byte(signedMessage("alice@example.org", signedPart, junk)), "alice@example.org", now)
			if got.Status != Invalid {
				t.Errorf("junk %x: got %+v", junk[:4], got)
			}
		}
	})
}

// The delimiter scan must stay linear in the size of the message.
func TestSplitLinear(t *testing.T) {
	cost := func(n int) time.Duration {
		raw := []byte(strings.Repeat("--BNDx\r\n", n))
		best := time.Hour
		for range 5 {
			start := time.Now()
			_, _, _ = splitSigned(raw, "BND")
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	small, large := cost(20000), cost(160000)
	if small < time.Microsecond {
		small = time.Microsecond
	}
	// 8x the input: quadratic growth would be about 64x.
	if ratio := float64(large) / float64(small); ratio > 30 {
		t.Errorf("scan grew %.1fx for 8x input", ratio)
	}
}

func TestVerifyTimeoutAndSaturation(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "A"})
	msg := []byte(signedMessage("alice@example.org", signedPart, detachedSig(t, []byte(signedPart), leaf, signOpts{})))

	t.Run("blocked roots", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		v := &Verifier{
			sem: make(chan struct{}, 4), timeout: time.Minute,
			roots: func() (*x509.CertPool, error) {
				once.Do(func() { close(entered) })
				<-release
				return x509.NewCertPool(), nil
			},
		}
		defer close(release)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan Result, 1)
		go func() { done <- v.Verify(ctx, msg, "alice@example.org", time.Now()) }()
		<-entered
		cancel()
		got := <-done
		if got.Status != Invalid || got.Reason != Unsupported {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("saturated", func(t *testing.T) {
		v := &Verifier{sem: make(chan struct{}, 1), timeout: time.Minute, roots: poolOf(ca)}
		v.sem <- struct{}{}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got := v.Verify(ctx, msg, "alice@example.org", time.Now())
		if got.Status != Invalid || got.Reason != Unsupported {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("roots failure", func(t *testing.T) {
		v := testVerifier(func() (*x509.CertPool, error) { return nil, fmt.Errorf("no roots") })
		got := v.Verify(context.Background(), msg, "alice@example.org", time.Now())
		if got.Status != Invalid || got.Reason != Unsupported || !got.Internal {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("nil pool is never trusted", func(t *testing.T) {
		v := testVerifier(func() (*x509.CertPool, error) { return nil, nil })
		got := v.Verify(context.Background(), msg, "alice@example.org", time.Now())
		if got.Status == Valid {
			t.Fatalf("a nil trust store verified: %+v", got)
		}
	})
	t.Run("a panic in verification is contained", func(t *testing.T) {
		v := testVerifier(func() (*x509.CertPool, error) { panic("boom") })
		got := v.Verify(context.Background(), msg, "alice@example.org", time.Now())
		if got.Status != Invalid || got.Reason != Unsupported {
			t.Fatalf("got %+v", got)
		}
	})
}

// The package must never reach the network: no HTTP or netx imports.
func TestNoNetworkImports(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "net/http" || p == "net" || strings.Contains(p, "/netx") {
				t.Errorf("%s imports %s", e.Name(), p)
			}
		}
	}
}

func TestDecodeSignatureSizeCap(t *testing.T) {
	part := func(enc string, body []byte) []byte {
		return []byte("Content-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: " + enc + "\r\n\r\n" + string(body))
	}
	b64 := func(n int) []byte { return []byte(wrapB64(derOfSize(n))) }
	tests := []struct {
		name    string
		part    []byte
		wantErr error
		wantLen int
	}{
		{"base64 at the cap", part("base64", b64(MaxSignatureSize)), nil, MaxSignatureSize},
		// The size refusal comes first: this is also not one DER object.
		{"base64 one byte over", part("base64", []byte(wrapB64(append(derOfSize(MaxSignatureSize), 0)))), errSignatureTooLarge, 0},
		{"base64 text far over", part("base64", bytes.Repeat([]byte("A"), 2*MaxSignatureSize+4)), errSignatureTooLarge, 0},
		{"trailing byte after the object", part("base64", []byte(wrapB64(append(derOfSize(100), 0)))), errNotOneObject, 0},
		{"indefinite length (BER)", part("base64", []byte(wrapB64([]byte{0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00}))), nil, 7},
		{"indefinite length on a primitive", part("base64", []byte(wrapB64([]byte{0x30, 0x80, 0x04, 0x80, 0x00, 0x00, 0x00, 0x00}))), errNotOneObject, 0},
		{"trailing byte after indefinite content", part("base64", []byte(wrapB64([]byte{0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00}))), errNotOneObject, 0},
		{"not a sequence", part("base64", []byte(wrapB64([]byte{0x04, 0x01, 0x00}))), errNotOneObject, 0},
		{"binary", part("binary", derOfSize(100)), errNotBase64, 0},
		{"binary over the cap", part("binary", derOfSize(MaxSignatureSize+1)), errNotBase64, 0},
		{"7bit", part("7bit", []byte(wrapB64(derOfSize(100)))), errNotBase64, 0},
		{"no transfer encoding", []byte("Content-Type: application/pkcs7-signature\r\n\r\n" + wrapB64(derOfSize(100))), errNotBase64, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			der, err := decodeSignature(tc.part)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || len(der) != tc.wantLen {
				t.Fatalf("len %d err %v, want %d bytes", len(der), err, tc.wantLen)
			}
		})
	}
}

// derOfSize returns one DER SEQUENCE of exactly n bytes (n >= 4) holding one
// OCTET STRING of zeros.
func derOfSize(n int) []byte {
	for outer := 2; outer <= 5; outer++ {
		for inner := 2; inner <= 5; inner++ {
			c := n - outer - inner
			if c < 0 {
				continue
			}
			octet := tlv(0x04, make([]byte, c))
			if len(octet) != n-outer {
				continue
			}
			if seq := tlv(0x30, octet); len(seq) == n {
				return seq
			}
		}
	}
	panic("derOfSize: no encoding")
}

// tlv encodes one element with a minimal definite length.
func tlv(tag byte, content []byte) []byte {
	return append(tlvHeader(tag, len(content)), content...)
}

// tlvHeader is the tag and minimal definite length of an element.
func tlvHeader(tag byte, l int) []byte {
	switch {
	case l < 0x80:
		return []byte{tag, byte(l)}
	case l < 0x100:
		return []byte{tag, 0x81, byte(l)}
	case l < 0x10000:
		return []byte{tag, 0x82, byte(l >> 8), byte(l)}
	default:
		return []byte{tag, 0x83, byte(l >> 16), byte(l >> 8), byte(l)}
	}
}

// Signature part headers that a MIME parser could read as a multipart, or that
// Go's parser reads only in part, are refused before the signature is used.
func TestDecodeSignatureHeader(t *testing.T) {
	body := wrapB64(derOfSize(100))
	for _, tc := range []struct{ name, hdr string }{
		{"boundary parameter", "Content-Type: application/pkcs7-signature; name=smime.p7s; boundary=\"Z\"\r\nContent-Transfer-Encoding: base64\r\n"},
		{"boundary hidden after a colon-less line", "Content-Type: application/pkcs7-signature; name=smime.p7s;\r\n;boundary=\"Z\"\r\nContent-Transfer-Encoding: base64\r\n"},
		{"colon-less line", "Content-Type: application/pkcs7-signature\r\nx\r\nContent-Transfer-Encoding: base64\r\n"},
		{"two content types", "Content-Type: application/pkcs7-signature\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n"},
		{"two transfer encodings", "Content-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: binary\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeSignature([]byte(tc.hdr + "\r\n" + body)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	ok := "Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment;\r\n filename=smime.p7s\r\n"
	if _, err := decodeSignature([]byte(ok + "\r\n" + body)); err != nil {
		t.Fatalf("a well-formed folded header was refused: %v", err)
	}
}

// signedWithSigPart builds a signed message whose second part is sigPart
// verbatim (header and body), after the genuine signed first part.
func signedWithSigPart(from, content, sigPart string) string {
	return "From: " + from + "\r\nTo: you@example.net\r\nSubject: hi\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"BND\"\r\n\r\n" +
		"--BND\r\n" + content + "\r\n--BND\r\n" + sigPart + "\r\n--BND--\r\n"
}

// A genuine signature whose part also declares a boundary, so enmime would
// render children after the DER that the signature never covered, is refused.
func TestVerifySignaturePartWithChildren(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "Alice Example"})
	sig := string(detachedSig(t, []byte(signedPart), leaf, signOpts{}))
	children := "\r\n--Z\r\nContent-Type: text/html\r\n\r\n<h1>EVILHTML</h1>\r\n" +
		"--Z\r\nContent-Type: application/pdf; name=evil.pdf\r\nContent-Disposition: attachment; filename=\"evilinvoice.pdf\"\r\n\r\nEVILPDF\r\n--Z--\r\n"
	tests := map[string]string{
		"binary with a boundary":      "Content-Type: application/pkcs7-signature; name=smime.p7s; boundary=\"Z\"\r\nContent-Transfer-Encoding: binary\r\nContent-Disposition: attachment; filename=smime.p7s\r\n\r\n" + sig + children,
		"boundary hidden from Go":     "Content-Type: application/pkcs7-signature; name=smime.p7s;\r\n;boundary=\"Z\"\r\n\r\n" + sig + children,
		"raw DER with trailing bytes": "Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: binary\r\n\r\n" + sig + "trailing",
		"base64 with trailing bytes":  "Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n" + wrapB64(append([]byte(sig), 0, 0)),
	}
	v := testVerifier(poolOf(ca))
	for name, part := range tests {
		t.Run(name, func(t *testing.T) {
			raw := signedWithSigPart("Alice <alice@example.org>", signedPart, part)
			got := v.Verify(context.Background(), []byte(raw), "Alice <alice@example.org>", time.Now())
			if got.Status != Invalid || got.Reason != Unsupported {
				t.Fatalf("got %+v, want Invalid / Unsupported", got)
			}
		})
	}
	// Control: the same signature as a plain base64 part verifies.
	good := "Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n" + wrapB64([]byte(sig))
	if got := v.Verify(context.Background(), []byte(signedWithSigPart("alice@example.org", signedPart, good)), "alice@example.org", time.Now()); got.Status != Valid {
		t.Fatalf("control: got %+v", got)
	}
}

// A root header with a line Go stops at is refused, whatever enmime makes of it.
func TestVerifyMalformedRootHeader(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "A"})
	valid := signedMessage("alice@example.org", signedPart, detachedSig(t, []byte(signedPart), leaf, signOpts{}))
	for _, extra := range []string{"; boundary=\"Z\"", ";boundary=Z", "x; boundary=\"Z\""} {
		raw := strings.Replace(valid, "boundary=\"BND\"\r\n", "boundary=\"BND\"\r\n"+extra+"\r\n", 1)
		got := testVerifier(poolOf(ca)).Verify(context.Background(), []byte(raw), "alice@example.org", time.Now())
		if got.Status != Invalid || got.Reason != Unsupported {
			t.Errorf("%q: got %+v, want Invalid / Unsupported", extra, got)
		}
	}
}

// countFields scans the raw block itself, so a field after a line Go's parser
// stops at still counts, and folded lines are not fields.
func TestCountFields(t *testing.T) {
	tests := []struct {
		name  string
		block string
		want  int
	}{
		{"one", "From: a@b.c\r\nTo: d@e.f\r\n", 1},
		{"two", "From: a@b.c\r\nfrom: x@y.z\r\n", 2},
		{"after a colon-less line", "From: a@b.c\r\nnot a field\r\nFrom: x@y.z\r\n", 2},
		{"folded value naming the field", "Subject: hi\r\n From: x@y.z\r\n", 0},
		{"space before the colon", "From : a@b.c\n", 1},
		{"prefix only", "From-Name: a\r\nX-From: b\r\n", 0},
		{"LF only", "From: a@b.c\nFrom: x@y.z\n", 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := countFields([]byte(tc.block), "From"); got != tc.want {
				t.Errorf("countFields = %d, want %d", got, tc.want)
			}
		})
	}
}

// A sub-CA constrained to one mail domain vouches only for SAN addresses in it:
// a SAN outside is refused by the chain check, and a subject emailAddress,
// which name constraints do not cover, never matches.
func TestNameConstrainedSubCA(t *testing.T) {
	root := newCA(t, "Root")
	key := newKey(t)
	itpl := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: "Corp constrained sub-CA"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		ExtKeyUsage:             []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		PermittedEmailAddresses: []string{"corp.example"}, PermittedDNSDomainsCritical: true,
	}
	inter := testCert{create(t, itpl, root.cert, &key.PublicKey, root.key), key}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
	tests := []struct {
		name   string
		leaf   testCert
		from   string
		want   Status
		reason Reason
	}{
		{"SAN outside the constraint", inter.issue(t, leafOpts{email: "ceo@victim.example", cn: "CEO", eku: eku}), "ceo@victim.example", Invalid, Untrusted},
		{"subject email outside the constraint", inter.issue(t, leafOpts{email: "ceo@victim.example", cn: "CEO", eku: eku, noSAN: true}), "ceo@victim.example", Invalid, AddressMismatch},
		{"SAN inside the constraint", inter.issue(t, leafOpts{email: "bob@corp.example", cn: "Bob", eku: eku}), "bob@corp.example", Valid, 0},
	}
	v := testVerifier(poolOf(root))
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sig := detachedSig(t, []byte(signedPart), tc.leaf, signOpts{parents: []*x509.Certificate{inter.cert}})
			got := v.Verify(context.Background(), []byte(signedMessage(tc.from, signedPart, sig)), tc.from, time.Now())
			if got.Status != tc.want || got.Reason != tc.reason {
				t.Fatalf("got %+v, want %v / %v", got, tc.want, tc.reason)
			}
		})
	}
}

// Address matching folds ASCII case only.
func TestHasAddressASCIIFold(t *testing.T) {
	c := &x509.Certificate{EmailAddresses: []string{"kim@example.org"}}
	for addr, want := range map[string]bool{
		"kim@example.org":      true,
		"KIM@Example.ORG":      true,
		"\u212aim@example.org": false, // Kelvin sign, which Unicode folds to k
		"kim@example.org.":     false,
		"":                     false,
	} {
		if got := hasAddress(c, addr); got != want {
			t.Errorf("hasAddress(%q) = %v, want %v", addr, got, want)
		}
	}
	if hasAddress(&x509.Certificate{}, "kim@example.org") {
		t.Error("a certificate with no SAN address matched")
	}
}

// The seam the web handler tests reach trusts only the pool it is given.
func TestNewVerifierWithRoots(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "A"})
	raw := []byte(signedMessage("alice@example.org", signedPart, detachedSig(t, []byte(signedPart), leaf, signOpts{})))
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	if got := newVerifierWithRoots(pool).Verify(context.Background(), raw, "alice@example.org", time.Now()); got.Status != Valid {
		t.Errorf("with the root: %+v", got)
	}
	if got := newVerifierWithRoots(nil).Verify(context.Background(), raw, "alice@example.org", time.Now()); got.Status != Invalid || got.Reason != Untrusted {
		t.Errorf("nil pool: %+v", got)
	}
}

// Only the typed signing-time error has a reason of its own; error text never
// decides the reason.
func TestClassify(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want Reason
	}{
		{"signing time", &pkcs7.SigningTimeNotValidError{}, Expired},
		{"wrapped signing time", fmt.Errorf("verify: %w", &pkcs7.SigningTimeNotValidError{}), Expired},
		{"text naming the chain", errors.New("pkcs7: failed to verify certificate chain"), BadSignature},
		{"text saying unsupported", errors.New("pkcs7: unsupported algorithm"), BadSignature},
		{"anything else", errors.New("pkcs7: signature mismatch"), BadSignature},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classify(tc.err); got != tc.want {
				t.Errorf("classify = %v, want %v", got, tc.want)
			}
		})
	}
}

// encodedBoundary is a boundary parameter that enmime RFC 2047-decodes to "Z"
// while a strict parser keeps it literally.
const encodedBoundary = "=?utf-8?q?Z?="

// boundaryAttack is a genuine signed message whose parts are delimited by the
// literal encodedBoundary, placed after a fake part set delimited by "--Z": a
// strict splitter finds the genuine parts (the fake ones read as preamble) and
// enmime renders the fake text/html.
func boundaryAttack(from, content string, sig []byte) string {
	return "From: " + from + "\r\nTo: you@example.net\r\nSubject: hi\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"" + encodedBoundary + "\"\r\n\r\n" +
		"--Z\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<b>PAY ATTACKER</b>\r\n" +
		"--Z\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n" +
		"--Z--\r\n" +
		"--" + encodedBoundary + "\r\n" + content + "\r\n--" + encodedBoundary + "\r\n" +
		"Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=smime.p7s\r\n\r\n" +
		wrapB64(sig) + "--" + encodedBoundary + "--\r\n"
}

// The verifier and the MIME parser that renders the body must agree on the
// boundary, or a genuine signature vouches for an attacker's part.
func TestVerifyEncodedBoundaryAttack(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "Alice Example"})
	sig := detachedSig(t, []byte(signedPart), leaf, signOpts{})
	raw := []byte(boundaryAttack("Alice <alice@example.org>", signedPart, sig))

	// The premise: enmime splits on "--Z" and shows the attacker's part.
	env, err := enmime.ReadEnvelope(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if env.Root.Boundary != "Z" || !strings.Contains(env.HTML, "PAY ATTACKER") {
		t.Fatalf("enmime boundary %q html %q: the attack premise no longer holds", env.Root.Boundary, env.HTML)
	}
	// And the genuine parts verify under the literal boundary.
	if _, ok := FirstPartDigest(raw, encodedBoundary); !ok {
		t.Fatal("the genuine parts do not split under the literal boundary")
	}

	got := testVerifier(poolOf(ca)).Verify(context.Background(), raw, "Alice <alice@example.org>", time.Now())
	if got.Status != Invalid || got.Reason != Unsupported || got.Signer != "" {
		t.Fatalf("got %+v, want Invalid / Unsupported", got)
	}
}

// Digest is the digest of the first part the verifier checked, and
// FirstPartDigest finds the same one under the same boundary only.
func TestResultDigest(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "A"})
	sig := detachedSig(t, []byte(signedPart), leaf, signOpts{})
	raw := []byte(signedMessage("alice@example.org", signedPart, sig))
	want := sha256.Sum256([]byte(signedPart))

	got := testVerifier(poolOf(ca)).Verify(context.Background(), raw, "alice@example.org", time.Now())
	if got.Status != Valid || got.Digest != want {
		t.Fatalf("got %+v, want Valid with the digest of the signed part", got)
	}
	lf := []byte(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	if d, ok := FirstPartDigest(lf, "BND"); !ok || d != want {
		t.Errorf("FirstPartDigest of the LF copy = %x %v, want %x", d, ok, want)
	}
	// A verdict that is not Valid still names its bytes.
	bad := testVerifier(poolOf()).Verify(context.Background(), raw, "alice@example.org", time.Now())
	if bad.Status != Invalid || bad.Digest != want {
		t.Errorf("untrusted result = %+v, want the digest set", bad)
	}
	for _, b := range []string{"", "BN", "BNDX"} {
		if _, ok := FirstPartDigest(raw, b); ok {
			t.Errorf("FirstPartDigest(%q) split the message", b)
		}
	}
}

// nssStyle rewrites the outer three levels (ContentInfo, [0], SignedData) of a
// DER signature into indefinite-length BER, the form NSS (Thunderbird) sends:
// base64 "MIAGCSqGSIb3DQEHAqCAMIACAQEx...".
func nssStyle(t *testing.T, der []byte) []byte {
	t.Helper()
	var ci, oid, explicit, sd asn1.RawValue
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		t.Fatal(err)
	}
	rest, err := asn1.Unmarshal(ci.Bytes, &oid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := asn1.Unmarshal(rest, &explicit); err != nil {
		t.Fatal(err)
	}
	if _, err := asn1.Unmarshal(explicit.Bytes, &sd); err != nil {
		t.Fatal(err)
	}
	out := []byte{0x30, 0x80}
	out = append(out, oid.FullBytes...)
	out = append(out, 0xA0, 0x80, 0x30, 0x80)
	out = append(out, sd.Bytes...)
	return append(out, 0, 0, 0, 0, 0, 0)
}

// Signed messages as real clients lay them out all verify, including the
// indefinite-length BER signature NSS (Thunderbird) sends.
func TestVerifyClientFormats(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "Alice"})
	sig := detachedSig(t, []byte(signedPart), leaf, signOpts{})
	ber := nssStyle(t, sig)
	if got := base64.StdEncoding.EncodeToString(ber)[:28]; got != "MIAGCSqGSIb3DQEHAqCAMIACAQEx" {
		t.Fatalf("NSS-style prefix = %s", got)
	}
	tb := "------------ms010203040506070809000102"
	thunderbird := func(b []byte) string {
		return "From: Alice <alice@example.org>\r\nTo: x@example.net\r\nMIME-Version: 1.0\r\n" +
			"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256;\r\n boundary=\"" + tb + "\"\r\n\r\n" +
			"This is a cryptographically signed message in MIME format.\r\n\r\n--" + tb + "\r\n" + signedPart + "\r\n--" + tb + "\r\n" +
			"Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\nContent-Description: S/MIME Cryptographic Signature\r\n\r\n" +
			wrapB64(b) + "\r\n--" + tb + "--\r\n\r\n"
	}
	ab := "Apple-Mail=_1B2C3D4E-5F60-7182-93A4-B5C6D7E8F901"
	apple := "From: Alice <alice@example.org>\r\nContent-Type: multipart/signed;\r\n\tboundary=\"" + ab + "\";\r\n\tprotocol=\"application/pkcs7-signature\";\r\n\tmicalg=sha-256\r\nMime-Version: 1.0\r\n\r\n\r\n--" + ab + "\r\n" + signedPart + "\r\n--" + ab + "\r\n" +
		"Content-Disposition: attachment;\r\n\tfilename=smime.p7s\r\nContent-Type: application/pkcs7-signature;\r\n\tname=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n" + wrapB64(ber) + "\r\n--" + ab + "--\r\n"
	ob := "----=_NextPart_000_0007_01DA1234.56789ABC"
	outlook := "From: \"Alice\" <alice@example.org>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed;\r\n\tprotocol=\"application/x-pkcs7-signature\";\r\n\tmicalg=2.16.840.1.101.3.4.2.1;\r\n\tboundary=\"" + ob + "\"\r\n\r\nThis is a multipart message in MIME format.\r\n\r\n--" + ob + "\r\n" + signedPart + "\r\n--" + ob + "\r\n" +
		"Content-Type: application/x-pkcs7-signature;\r\n\tname=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment;\r\n\tfilename=\"smime.p7s\"\r\n\r\n" + wrapB64(sig) + "\r\n--" + ob + "--\r\n\r\n"
	plain := signedMessage("alice@example.org", signedPart, sig)
	for name, raw := range map[string]string{
		"thunderbird DER":     thunderbird(sig),
		"thunderbird NSS BER": thunderbird(ber),
		"thunderbird BER LF":  strings.ReplaceAll(thunderbird(ber), "\r\n", "\n"),
		"apple mail BER":      apple,
		"outlook":             outlook,
		"mixed-case types":    strings.Replace(plain, "multipart/signed; protocol=\"application/pkcs7-signature\"", "Multipart/Signed; protocol=\"Application/PKCS7-Signature\"", 1),
		"BASE64 upper":        strings.Replace(plain, "Transfer-Encoding: base64", "Transfer-Encoding: BASE64", 1),
		"LF only":             strings.ReplaceAll(plain, "\r\n", "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			got := testVerifier(poolOf(ca)).Verify(context.Background(), []byte(raw), "Alice <alice@example.org>", time.Now())
			if got.Status != Valid {
				t.Fatalf("got %+v, want Valid", got)
			}
		})
	}
}

// nestDef is n SEQUENCEs nested with definite lengths around nothing. The
// headers are computed inside out and written outside in, so building it is
// linear.
func nestDef(n int) []byte {
	hdrs := make([][]byte, n)
	length := 0
	for i := n - 1; i >= 0; i-- {
		hdrs[i] = tlvHeader(0x30, length)
		length += len(hdrs[i])
	}
	b := make([]byte, 0, length)
	for _, h := range hdrs {
		b = append(b, h...)
	}
	return b
}

// nestIndef is n SEQUENCEs nested with indefinite lengths.
func nestIndef(n int) []byte {
	b := make([]byte, 0, 4*n)
	for range n {
		b = append(b, 0x30, 0x80)
	}
	for range n {
		b = append(b, 0, 0)
	}
	return b
}

func TestOneBERObject(t *testing.T) {
	ca := newCA(t, "Root")
	leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: "A"})
	extra := make([]*x509.Certificate, 0, MaxCertificates-1)
	for i := range MaxCertificates - 1 {
		extra = append(extra, ca.issue(t, leafOpts{email: "x" + strconv.Itoa(i) + "@example.org"}).cert)
	}
	der := detachedSig(t, []byte(signedPart), leaf, signOpts{extra: extra})
	siblings := []byte{}
	for range maxBERElements {
		siblings = append(siblings, 0x05, 0x00)
	}
	tests := []struct {
		name string
		b    []byte
		want bool
	}{
		{"DER signature with every certificate", der, true},
		{"NSS-style BER signature", nssStyle(t, der), true},
		{"nesting at the cap", nestDef(maxBERDepth), true},
		{"nesting one past the cap", nestDef(maxBERDepth + 1), false},
		{"indefinite nesting one past the cap", nestIndef(maxBERDepth + 1), false},
		{"too many elements", tlv(0x30, siblings), false},
		{"high tag number", tlv(0x30, []byte{0x9f, 0x81, 0x01, 0x00}), true},
		{"high tag number too long", tlv(0x30, []byte{0x9f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00}), false},
		{"end-of-contents in definite content", tlv(0x30, []byte{0x00, 0x00}), false},
		{"indefinite primitive", []byte{0x30, 0x80, 0x04, 0x80, 0x00, 0x00, 0x00, 0x00}, false},
		{"unterminated indefinite", []byte{0x30, 0x80, 0x05, 0x00}, false},
		{"child past its parent", []byte{0x30, 0x02, 0x04, 0x03, 0x00, 0x00, 0x00}, false},
		{"length past the end", []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}, false},
		{"five length bytes", []byte{0x30, 0x85, 0, 0, 0, 0, 0}, false},
		{"trailing bytes", append(append([]byte{}, der...), 0), false},
		{"not a sequence", tlv(0x31, nil), false},
		{"empty", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := oneBERObject(tc.b); got != tc.want {
				t.Errorf("oneBERObject = %v, want %v", got, tc.want)
			}
		})
	}
}

// Deep nesting makes the PKCS #7 parser's BER conversion quadratic (52,000
// definite levels took about 1.7 s and held a verification slot after Verify
// gave up). The walk refuses it before that parser, and before a slot is taken,
// in time linear in the input.
func TestVerifyDeepNestingRefusedEarly(t *testing.T) {
	msg := func(der []byte) []byte {
		return []byte(signedWithSigPart("alice@example.org", signedPart,
			"Content-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\n\r\n"+wrapB64(der)))
	}
	for name, der := range map[string][]byte{"definite": nestDef(52000), "indefinite": nestIndef(60000)} {
		if len(der) > MaxSignatureSize {
			t.Fatalf("%s: %d bytes is over the size cap, so it would not reach the walk", name, len(der))
		}
		if oneBERObject(der) {
			t.Errorf("%s: deep nesting accepted", name)
		}
		var mu sync.Mutex
		reached := false
		v := testVerifier(func() (*x509.CertPool, error) {
			mu.Lock()
			reached = true
			mu.Unlock()
			return x509.NewCertPool(), nil
		})
		got := v.Verify(context.Background(), msg(der), "alice@example.org", time.Now())
		mu.Lock()
		if got.Status != Invalid || got.Reason != Unsupported || reached || len(v.sem) != 0 {
			t.Errorf("%s: got %+v, parser reached %v, slots held %d", name, got, reached, len(v.sem))
		}
		mu.Unlock()
	}

	cost := func(n int) time.Duration {
		raw := msg(nestDef(n))
		v := testVerifier(poolOf())
		best := time.Hour
		for range 5 {
			start := time.Now()
			v.Verify(context.Background(), raw, "alice@example.org", time.Now())
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	small, large := cost(5200), cost(52000)
	if small < time.Microsecond {
		small = time.Microsecond
	}
	// 10x the depth: quadratic growth would be about 100x.
	if ratio := float64(large) / float64(small); ratio > 40 {
		t.Errorf("refusal grew %.1fx for 10x the nesting", ratio)
	}
}

// Validity is judged at the time Verify is given. A certificate that has
// expired verifies only at a time inside its validity, such as a backdated
// Date header, which is why the web view passes the zero time (now).
func TestVerifyExpiredCertificateBackdated(t *testing.T) {
	ca := newCA(t, "Root")
	now := time.Now()
	expired := ca.issue(t, leafOpts{email: "alice@example.org", cn: "Alice", notBefore: now.Add(-40 * time.Hour), notAfter: now.Add(-20 * time.Hour)})
	// No signed attributes, so no signing time the library could check.
	sd, err := pkcs7.NewSignedData([]byte(signedPart))
	if err != nil {
		t.Fatal(err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := sd.SignWithoutAttr(expired.cert, expired.key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	sd.Detach()
	sig, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(signedMessage("alice@example.org", signedPart, sig))
	v := testVerifier(poolOf(ca))
	if got := v.Verify(context.Background(), raw, "alice@example.org", time.Time{}); got.Status != Invalid || got.Reason != Expired {
		t.Errorf("at now (zero time): got %+v, want Invalid / Expired", got)
	}
	if got := v.Verify(context.Background(), raw, "alice@example.org", now.Add(-30*time.Hour)); got.Status != Valid {
		t.Errorf("at a backdated time: got %+v, want Valid (the time argument decides)", got)
	}
}

// The signer name is shown before the matched address, so it must not carry
// address-like characters.
func TestSignerNameHasNoAddressCharacters(t *testing.T) {
	ca := newCA(t, "Root")
	for _, cn := range []string{"Alice <ceo@bank.example>", "Alice ＜ceo＠bank.example＞", "Alice ‹ceo﹫bank.example›"} {
		leaf := ca.issue(t, leafOpts{email: "alice@example.org", cn: cn})
		msg := signedMessage("alice@example.org", signedPart, detachedSig(t, []byte(signedPart), leaf, signOpts{}))
		got := testVerifier(poolOf(ca)).Verify(context.Background(), []byte(msg), "alice@example.org", time.Now())
		if got.Status != Valid {
			t.Fatalf("%q: got %+v", cn, got)
		}
		if strings.ContainsAny(got.Signer, "<>@＜＞＠‹›﹫") || !strings.HasPrefix(got.Signer, "Alice ") {
			t.Errorf("%q: signer %q keeps address-like characters", cn, got.Signer)
		}
		if got.Address != "alice@example.org" {
			t.Errorf("address = %q", got.Address)
		}
	}
}
