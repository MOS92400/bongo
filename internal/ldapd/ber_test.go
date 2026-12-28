package ldapd

import (
	"bufio"
	"bytes"
	"errors"
	"testing"
	"time"
)

// msgFrame wraps an operation in an LDAPMessage.
func msgFrame(id int64, op []byte) []byte {
	return enc(tagSequence, encInt(id), op)
}

func nested(depth int) []byte {
	b := encInt(1)
	for range depth {
		b = enc(tagSequence, b)
	}
	return b
}

func manyInts(n int) []byte {
	parts := make([][]byte, n)
	for i := range parts {
		parts[i] = encInt(1)
	}
	return enc(tagSequence, parts...)
}

func searchOp(base string, scope, size int64, filter []byte, attrs ...string) []byte {
	var al [][]byte
	for _, a := range attrs {
		al = append(al, encOctet(a))
	}
	return enc(tagSearchRequest, encOctet(base), encEnum(scope), encEnum(0), encInt(size), encInt(0),
		enc(tagBoolean, []byte{0}), filter, enc(tagSequence, al...))
}

func eqFilter(attr, value string) []byte {
	return enc(tagFilterEquality, encOctet(attr), encOctet(value))
}

func TestDecodeMessageMalformed(t *testing.T) {
	okOp := enc(tagModifyRequest, encOctet("x"))
	tests := []struct {
		name  string
		frame []byte
		want  error
	}{
		{"empty", nil, ErrMalformed},
		{"one byte", []byte{0x30}, ErrMalformed},
		{"truncated long length", []byte{0x30, 0x82, 0x01}, ErrMalformed},
		{"indefinite length", []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00}, ErrMalformed},
		{"five byte length", []byte{0x30, 0x85, 0, 0, 0, 0, 3, 0x02, 0x01, 0x01}, ErrMalformed},
		{"length beyond frame", []byte{0x30, 0x7f, 0x02, 0x01, 0x01}, ErrMalformed},
		{"child longer than parent", []byte{0x30, 0x05, 0x02, 0x09, 0x01, 0x01, 0x01}, ErrMalformed},
		{"zero length frame", []byte{0x30, 0x00}, ErrMalformed},
		{"wrong outer tag", append([]byte{0x31}, msgFrame(1, okOp)[1:]...), ErrMalformed},
		{"high tag number", []byte{0x1f, 0x01, 0x00}, ErrMalformed},
		{"message id zero", msgFrame(0, okOp), ErrMalformed},
		{"message id negative", enc(tagSequence, enc(tagInteger, []byte{0xff}), okOp), ErrMalformed},
		{"message id not integer", enc(tagSequence, encOctet("a"), okOp), ErrMalformed},
		{"message id too wide", enc(tagSequence, enc(tagInteger, []byte{0x01, 0, 0, 0, 0}), okOp), ErrMalformed},
		{"no operation", enc(tagSequence, encInt(1)), ErrMalformed},
		{"trailing bytes", append(msgFrame(1, okOp), 0x00), ErrMalformed},
		{"bad controls tag", enc(tagSequence, encInt(1), okOp, encOctet("c")), ErrMalformed},
		{"depth 17", msgFrame(1, enc(tagModifyRequest, nested(15))), ErrTooComplex},
		{"element 513", msgFrame(1, enc(tagModifyRequest, manyInts(512))), ErrTooComplex},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := DecodeMessage(tc.frame)
			if !errors.Is(err, tc.want) {
				t.Fatalf("DecodeMessage err = %v (msg %v), want %v", err, m, tc.want)
			}
		})
	}
}

func TestDecodeMessageBoundsAccepted(t *testing.T) {
	// Just inside the limits decodes.
	if _, err := DecodeMessage(msgFrame(1, enc(tagModifyRequest, nested(13)))); err != nil {
		t.Fatalf("depth 16: %v", err)
	}
	if _, err := DecodeMessage(msgFrame(1, enc(tagModifyRequest, manyInts(500)))); err != nil {
		t.Fatalf("500 elements: %v", err)
	}
}

func TestDecodeSearchOperationErrors(t *testing.T) {
	tests := []struct {
		name string
		op   []byte
		want error
	}{
		{"bad scope", searchOp("", 3, 0, eqFilter("cn", "a")), ErrMalformed},
		{"unknown filter tag", searchOp("", 2, 0, enc(0xb0, encOctet("a"))), ErrMalformed},
		{"truncated body", enc(tagSearchRequest, encOctet("")), ErrMalformed},
		{"negative size limit", enc(tagSearchRequest, encOctet(""), encEnum(2), encEnum(0), enc(tagInteger, []byte{0xff}), encInt(0), enc(tagBoolean, []byte{0}), eqFilter("cn", "a"), enc(tagSequence)), ErrMalformed},
		{"long base", searchOp(string(bytes.Repeat([]byte("a"), 600)), 2, 0, eqFilter("cn", "a")), ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := DecodeMessage(msgFrame(7, tc.op))
			if err != nil {
				t.Fatalf("envelope error: %v", err)
			}
			if !errors.Is(m.ReqErr, tc.want) || m.ID != 7 || m.Tag != tagSearchRequest {
				t.Fatalf("ReqErr = %v, id %d tag %x", m.ReqErr, m.ID, m.Tag)
			}
		})
	}
}

func TestIntegerAndLengthEncodingRoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, 127, 128, 255, 256, 32767, 32768, 65535, 1 << 31, -1, -127, -128, -129, -32768, -32769, -(1 << 31)} {
		e := encInt(v)
		_, val, rest, err := tlv(e)
		if err != nil || len(rest) != 0 {
			t.Fatalf("encInt(%d): %v", v, err)
		}
		if got, ok := parseInt(val); !ok || got != v {
			t.Fatalf("round trip of %d gave %d (ok %v), bytes % x", v, got, ok, val)
		}
	}
	for _, n := range []int{0, 1, 127, 128, 255, 256, 65535, 65536, 1 << 24, MaxFrameBytes} {
		b := appendLength(nil, n)
		got, hdr, size, err := readHeader(append(append([]byte{0x04}, b...), make([]byte, n)...))
		if err != nil || got != 0x04 || size != n || hdr != 1+len(b) {
			t.Fatalf("length %d: hdr %d size %d err %v", n, hdr, size, err)
		}
	}
}

func TestReadFrameBounds(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want error
	}{
		{"over cap", []byte{0x30, 0x83, 0x01, 0x00, 0x00}, ErrFrameTooLarge},
		{"just over cap", []byte{0x30, 0x82, 0x40, 0x00}, ErrFrameTooLarge},
		{"indefinite", []byte{0x30, 0x80}, ErrMalformed},
		{"five byte length", []byte{0x30, 0x85, 0, 0, 0, 0, 1}, ErrMalformed},
		{"wrong tag", []byte{0x31, 0x00}, ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadFrame(bufio.NewReader(bytes.NewReader(tc.in)))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	// A frame at the cap is read; the buffer is only allocated after the check.
	body := bytes.Repeat([]byte{0x00}, MaxFrameBytes-4)
	in := append([]byte{0x30, 0x82, byte(len(body) >> 8), byte(len(body))}, body...)
	f, err := ReadFrame(bufio.NewReader(bytes.NewReader(in)))
	if err != nil || len(f) != MaxFrameBytes {
		t.Fatalf("frame at cap: len %d err %v", len(f), err)
	}
}

func FuzzDecodeMessage(f *testing.F) {
	bind := enc(tagBindRequest, encInt(3), encOctet("a@example.org"), encTaggedOctet(tagSimpleAuth, "pw"))
	f.Add(msgFrame(1, bind))
	f.Add(msgFrame(2, searchOp("dc=example,dc=org", 2, 10, enc(tagFilterOr, eqFilter("cn", "a"), enc(tagFilterPresent, []byte("mail"))), "cn", "mail")))
	f.Add(msgFrame(3, enc(tagExtRequest, encTaggedOctet(tagExtRequestName, oidStartTLS))))
	f.Add(msgFrame(4, enc(tagUnbindRequest)))
	f.Add(msgFrame(5, enc(tagModifyRequest, nested(5))))
	f.Add([]byte{0x30, 0x80})
	f.Fuzz(func(t *testing.T, in []byte) {
		// Neither the frame reader nor the decoder may panic or allocate
		// beyond the cap, whatever the bytes are.
		if fr, err := ReadFrame(bufio.NewReader(bytes.NewReader(in))); err == nil && len(fr) > MaxFrameBytes {
			t.Fatalf("frame over cap: %d", len(fr))
		}
		m, err := DecodeMessage(in)
		if err == nil && m.ID <= 0 {
			t.Fatalf("accepted message id %d", m.ID)
		}
	})
}

// best returns the fastest of several runs of fn, which keeps scheduler noise
// out of a growth ratio.
func best(runs int, fn func()) time.Duration {
	var min time.Duration
	for i := range runs {
		start := time.Now()
		fn()
		if d := time.Since(start); i == 0 || d < min {
			min = d
		}
	}
	return min
}

// Growth ratios, never fixed wall-clock bounds: eight times the input must cost
// about eight times as much, and anything quadratic would be sixty-four. The
// bound of 24 leaves room for a loaded CI runner.
func TestDecodeGrowthIsLinear(t *testing.T) {
	small := msgFrame(1, enc(tagModifyRequest, manyInts(50)))
	large := msgFrame(1, enc(tagModifyRequest, manyInts(400)))
	run := func(frame []byte) func() {
		return func() {
			for range 2000 {
				if _, err := DecodeMessage(frame); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	ds, dl := best(7, run(small)), best(7, run(large))
	if ratio := float64(dl) / float64(ds); ratio > 24 {
		t.Fatalf("8x input cost %.1fx", ratio)
	}
}
