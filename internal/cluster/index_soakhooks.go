//go:build soakhooks

package cluster

import (
	"errors"
	"io/fs"
	"os"
	"time"
)

// While the file named by BONGO_SOAK_INDEX_GATE exists, the index worker
// waits, so a memory run can fill the index queue and hold it full
// (docs/load-testing.md 7.7a). Remove the file before stopping the server: a
// shutdown waits for the worker. No release target passes the tag.
func init() {
	path := os.Getenv("BONGO_SOAK_INDEX_GATE")
	if path == "" {
		return
	}
	indexGate = func() {
		for {
			if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}
