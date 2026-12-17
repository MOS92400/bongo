package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// Compressed blob format.
//
// A blob file is either the raw message bytes (every blob written before
// compression existed, and every blob compression does not pay for) or a
// 56-byte header followed by one standard zstd frame:
//
//	0   4  0x184D2A5B little-endian (a zstd skippable frame)
//	4   4  48, little-endian (the length of the rest of the header)
//	8   8  "BONGOZ01"
//	16 32  SHA-256 of the raw content, binary (equal to the file name)
//	48  8  raw size, little-endian
//	56  .  zstd frame of the raw content
//
// A file counts as compressed if and only if its first 56 bytes parse as this
// header AND the embedded hash equals the hash the caller asked for. A plain
// zstd magic sniff would be wrong: an extracted attachment is stored raw and
// may itself be a .zst file. A raw blob that passes the check would have to
// contain its own SHA-256 near its start, which is infeasible, so the answer
// is never ambiguous and a read needs no hashing to decide.
const (
	blobSkippableMagic = 0x184D2A5B
	blobTag            = "BONGOZ01"
	blobHeaderLen      = 56
	blobHeaderBody     = blobHeaderLen - 8

	// minCompressSize is the smallest raw blob worth compressing: under it
	// the saving is lost to the filesystem block.
	minCompressSize = 4096
	// maxCompressSize is the largest raw blob stored compressed, and the
	// largest raw size a header may claim; maxDecoderMemory is the same bound.
	// It is the 64 MiB a peer may send in one blob sync, plus 1 MiB of slack,
	// so no compressed blob is larger than one a node can receive, and a
	// tampered header or frame makes a read decode at most this much.
	maxCompressSize  = 64<<20 + 1<<20
	maxDecoderMemory = maxCompressSize
	maxDecoderWindow = 64 << 20
)

// ErrBlobCorrupt is returned when a compressed blob does not decode to the
// raw size its header records.
var ErrBlobCorrupt = errors.New("compressed blob is corrupt")

func marshalBlobHeader(dst []byte, rawHash [sha256.Size]byte, rawSize int64) []byte {
	var h [blobHeaderLen]byte
	binary.LittleEndian.PutUint32(h[0:4], blobSkippableMagic)
	binary.LittleEndian.PutUint32(h[4:8], blobHeaderBody)
	copy(h[8:16], blobTag)
	copy(h[16:48], rawHash[:])
	binary.LittleEndian.PutUint64(h[48:56], uint64(rawSize)) // #nosec G115 -- sizes are non-negative
	return append(dst, h[:]...)
}

// parseBlobHeader reports whether b starts with a compressed-blob header for
// hash, and the raw size it records.
func parseBlobHeader(b []byte, hash string) (rawSize int64, ok bool) {
	if len(b) < blobHeaderLen ||
		binary.LittleEndian.Uint32(b[0:4]) != blobSkippableMagic ||
		binary.LittleEndian.Uint32(b[4:8]) != blobHeaderBody ||
		string(b[8:16]) != blobTag {
		return 0, false
	}
	want, err := hex.DecodeString(hash)
	if err != nil || !bytes.Equal(b[16:48], want) {
		return 0, false
	}
	n := binary.LittleEndian.Uint64(b[48:56])
	if n > maxCompressSize {
		return 0, false
	}
	return int64(n), true // #nosec G115 -- bounded above
}

// shouldCompress is the write policy: only blobs of at least minCompressSize
// whose compressed form, header included, is at most 7/8 of the raw size are
// stored compressed. Everything else stays raw, so random attachments and
// images are never touched.
func shouldCompress(rawSize, storedSize int64) bool {
	return rawSize >= minCompressSize && rawSize <= maxCompressSize && storedSize <= rawSize/8*7
}

var encoderPool = sync.Pool{New: func() any {
	e, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		panic(fmt.Sprintf("zstd encoder options: %v", err)) // constant options; cannot fail
	}
	return e
}}

var decoderPool = sync.Pool{New: func() any {
	d, err := zstd.NewReader(nil,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(maxDecoderMemory),
		zstd.WithDecoderMaxWindow(maxDecoderWindow))
	if err != nil {
		panic(fmt.Sprintf("zstd decoder options: %v", err)) // constant options; cannot fail
	}
	return d
}}

// compressBytes returns the file content for data when it should be stored
// compressed, or nil when it should stay raw.
func compressBytes(data []byte, rawHash [sha256.Size]byte) []byte {
	if int64(len(data)) < minCompressSize || int64(len(data)) > maxCompressSize {
		return nil
	}
	enc := encoderPool.Get().(*zstd.Encoder)
	defer encoderPool.Put(enc)
	buf := make([]byte, 0, blobHeaderLen+len(data)/2)
	buf = marshalBlobHeader(buf, rawHash, int64(len(data)))
	out := enc.EncodeAll(data, buf)
	if !shouldCompress(int64(len(data)), int64(len(out))) {
		return nil
	}
	return out
}

// compressFile streams the raw file src into dst as a compressed blob and
// reports the stored size. The caller decides with shouldCompress whether to
// keep it.
func compressFile(src, dst *os.File, rawHash [sha256.Size]byte, rawSize int64) (int64, error) {
	if _, err := dst.Write(marshalBlobHeader(nil, rawHash, rawSize)); err != nil {
		return 0, fmt.Errorf("writing blob header: %w", err)
	}
	enc := encoderPool.Get().(*zstd.Encoder)
	defer func() {
		enc.Reset(nil)
		encoderPool.Put(enc)
	}()
	enc.ResetContentSize(dst, rawSize)
	if _, err := io.Copy(enc, src); err != nil {
		return 0, fmt.Errorf("compressing blob: %w", err)
	}
	if err := enc.Close(); err != nil {
		return 0, fmt.Errorf("finishing compressed blob: %w", err)
	}
	fi, err := dst.Stat()
	if err != nil {
		return 0, fmt.Errorf("sizing compressed blob: %w", err)
	}
	return fi.Size(), nil
}

// blobReader decompresses one compressed blob and checks the length against
// the header, so a truncated or tampered file is an error and never short data.
type blobReader struct {
	f      *os.File
	dec    *zstd.Decoder
	want   int64
	got    int64
	err    error
	closed bool
}

func newBlobReader(f *os.File, rawSize int64) (*blobReader, error) {
	dec := decoderPool.Get().(*zstd.Decoder)
	if err := dec.Reset(f); err != nil {
		_ = dec.Reset(nil)
		decoderPool.Put(dec)
		return nil, fmt.Errorf("starting decoder: %w", err)
	}
	return &blobReader{f: f, dec: dec, want: rawSize}, nil
}

func (r *blobReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, os.ErrClosed
	}
	if r.err != nil {
		return 0, r.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Read one byte past the recorded size so a longer stream is noticed.
	if room := r.want - r.got + 1; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := r.dec.Read(p)
	r.got += int64(n)
	if r.got > r.want {
		r.err = fmt.Errorf("%w: longer than the recorded %d bytes", ErrBlobCorrupt, r.want)
		return 0, r.err
	}
	if errors.Is(err, io.EOF) {
		if r.got != r.want {
			r.err = fmt.Errorf("%w: %d bytes of the recorded %d", ErrBlobCorrupt, r.got, r.want)
			return n, r.err
		}
		r.err = io.EOF
		return n, io.EOF
	}
	if err != nil {
		r.err = fmt.Errorf("%w: %w", ErrBlobCorrupt, err)
		return n, r.err
	}
	return n, nil
}

// Close releases the decoder and the file. It does not report a bad frame
// checksum: zstd checks the frame CRC only when the stream is read to EOF, so a
// caller that stops after the recorded raw size never sees it. The integrity
// controls are the length check in Read and the content hash (Verify, and the
// re-hash of every blob a peer receives), not the CRC.
func (r *blobReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	// Reset(nil) releases the file; the decoder itself is never closed, so it
	// can go back to the pool.
	_ = r.dec.Reset(nil)
	decoderPool.Put(r.dec)
	r.dec = nil
	return r.f.Close()
}

// openBlob opens a blob and reports whether it is stored compressed, and its
// raw size when it is. A compressed file is left positioned after the header;
// a raw file at offset 0.
func (bs *BlobStore) openBlob(hash string) (f *os.File, compressed bool, rawSize int64, err error) {
	err = bs.try(hash, func(p string) error {
		var openErr error
		f, openErr = os.Open(p) // #nosec G304 -- hash is validated as lowercase SHA-256 before deriving the path
		return openErr
	})
	if err != nil {
		return nil, false, 0, err
	}
	var head [blobHeaderLen]byte
	n, rerr := f.ReadAt(head[:], 0)
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return nil, false, 0, errors.Join(fmt.Errorf("reading blob header: %w", rerr), f.Close())
	}
	if size, ok := parseBlobHeader(head[:n], hash); ok {
		if _, serr := f.Seek(blobHeaderLen, io.SeekStart); serr != nil {
			return nil, false, 0, errors.Join(fmt.Errorf("seeking past blob header: %w", serr), f.Close())
		}
		return f, true, size, nil
	}
	return f, false, 0, nil
}

// SetCompress turns compression of newly written blobs on or off. It affects
// only writes: every reader handles both formats whatever the setting, and an
// existing blob is never rewritten.
func (bs *BlobStore) SetCompress(on bool) { bs.compress.Store(on) }

// DecodeBlobFile returns the raw bytes of a blob file's content read from
// disk, and whether the file was stored compressed. hash is the blob's name.
// It exists for tools that read blob files directly (the load generator's
// storage report) and must not parse the format themselves.
func DecodeBlobFile(content []byte, hash string) (raw []byte, compressed bool, err error) {
	size, ok := parseBlobHeader(content, hash)
	if !ok {
		return content, false, nil
	}
	// Stream through the decoder, never DecodeAll, so a frame that expands
	// past the recorded size is cut off one byte after it instead of being
	// decoded in full.
	dec := decoderPool.Get().(*zstd.Decoder)
	defer func() {
		_ = dec.Reset(nil)
		decoderPool.Put(dec)
	}()
	if err := dec.Reset(bytes.NewReader(content[blobHeaderLen:])); err != nil {
		return nil, true, fmt.Errorf("%w: %w", ErrBlobCorrupt, err)
	}
	var buf bytes.Buffer
	buf.Grow(int(min(size, 16<<20)))
	if _, err := buf.ReadFrom(io.LimitReader(dec, size+1)); err != nil {
		return nil, true, fmt.Errorf("%w: %w", ErrBlobCorrupt, err)
	}
	switch n := int64(buf.Len()); {
	case n > size:
		return nil, true, fmt.Errorf("%w: longer than the recorded %d bytes", ErrBlobCorrupt, size)
	case n < size:
		return nil, true, fmt.Errorf("%w: %d bytes of the recorded %d", ErrBlobCorrupt, n, size)
	}
	return buf.Bytes(), true, nil
}

// compressTemp compresses the raw temp file at rawPath into a second temp file
// and returns its path and size, or "" when the blob should stay raw. The
// second file is removed on every path that does not return it.
func (bs *BlobStore) compressTemp(rawPath string, sum [sha256.Size]byte, rawSize int64) (string, int64, error) {
	src, err := os.Open(rawPath) // #nosec G304 -- a temp file this store created
	if err != nil {
		return "", 0, fmt.Errorf("reopening blob temp file: %w", err)
	}
	defer src.Close()
	dst, err := os.CreateTemp(bs.tmpDir, "blob-*")
	if err != nil {
		return "", 0, fmt.Errorf("creating compressed temp file: %w", err)
	}
	dstPath := dst.Name()
	stored, err := compressFile(src, dst, sum, rawSize)
	if err == nil {
		if serr := bs.syncFile(dst); serr != nil {
			err = fmt.Errorf("syncing compressed temp file: %w", serr)
		}
	}
	if cerr := dst.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("closing compressed temp file: %w", cerr)
	}
	if err != nil {
		return "", 0, errors.Join(err, cleanupTempFile(dstPath))
	}
	if !shouldCompress(rawSize, stored) {
		return "", 0, cleanupTempFile(dstPath)
	}
	return dstPath, stored, nil
}
