package pipeline

import (
	"fmt"
	"log/slog"
	"testing"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// BenchmarkSpoolWriteEnvelope measures one envelope write (file and directory
// fsync included), which the runner pays after every stage:
//
//	go test -run '^$' -bench SpoolWriteEnvelope -count 5 ./internal/pipeline/
func BenchmarkSpoolWriteEnvelope(b *testing.B) {
	spool, err := NewSpoolStore(b.TempDir(), slog.New(slog.DiscardHandler))
	if err != nil {
		b.Fatal(err)
	}
	env := &bongov1.QueueEnvelope{Id: "bench-env", Sender: "s@example.com", Recipients: []string{"r@example.com"}, BlobHash: "deadbeef"}
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		env.Id = fmt.Sprintf("bench-%d", i%64)
		if err := spool.WriteEnvelope("incoming", env); err != nil {
			b.Fatal(err)
		}
	}
}
