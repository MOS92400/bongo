package pipeline

import (
	"os"
	"testing"

	"github.com/bongo-project/bongo/internal/fsx"
)

// TestMain turns the durability flush into a no-op for the whole package: the
// tests write thousands of blobs and envelopes, and a real flush costs
// milliseconds each on macOS (F_FULLFSYNC). The tests that check the flush is
// requested and that its failure fails the write install their own hook.
func TestMain(m *testing.M) {
	fsx.SyncFile = func(*os.File) error { return nil }
	os.Exit(m.Run())
}
