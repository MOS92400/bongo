// Package fsx holds the small durability helpers shared by the packages that
// write files which must survive a power loss: the pipeline spool, the blob
// store and the cluster start-up marker. It imports only the standard library
// so any package can use it without an import cycle.
package fsx

import (
	"fmt"
	"os"
)

// SyncFile flushes f to stable storage. It is a variable so a test can make
// the flush fail; production code never assigns it.
var SyncFile = func(f *os.File) error { return f.Sync() }

// SyncDir flushes the directory entries of dir (a created, renamed or removed
// file) to stable storage.
func SyncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- callers pass directories the server itself manages
	if err != nil {
		return fmt.Errorf("opening %s to sync: %w", dir, err)
	}
	if err := SyncFile(d); err != nil {
		_ = d.Close()
		return fmt.Errorf("syncing %s: %w", dir, err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", dir, err)
	}
	return nil
}
