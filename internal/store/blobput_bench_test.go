package store

import (
	"bytes"
	"fmt"
	"testing"
)

// BenchmarkBlobPutReader measures one streamed blob write, the cost the SMTP
// path pays per accepted message (file and directory fsync included):
//
//	go test -run '^$' -bench BlobPutReader -count 5 ./internal/store/
func BenchmarkBlobPutReader(b *testing.B) {
	for _, tc := range []struct {
		name     string
		size     int
		compress bool
	}{
		{"raw/2KiB", 2 << 10, false},
		{"compressed/64KiB", 64 << 10, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			bs, err := NewBlobStore(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			bs.SetCompress(tc.compress)
			base := compressibleText(tc.size)
			b.SetBytes(int64(tc.size))
			b.ResetTimer()
			for i := 0; b.Loop(); i++ {
				// A distinct body each time, or the dedup hit skips the write.
				data := append([]byte(fmt.Sprintf("%012d", i)), base...)
				if _, _, err := bs.PutReader(bytes.NewReader(data)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
