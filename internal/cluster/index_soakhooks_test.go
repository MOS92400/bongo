//go:build !soakhooks

package cluster

import "testing"

// TestIndexGateIsAbsent pins that only a soakhooks build can hold the indexer.
func TestIndexGateIsAbsent(t *testing.T) {
	t.Setenv("BONGO_SOAK_INDEX_GATE", t.TempDir())
	if indexGate != nil {
		t.Error("indexGate is set outside a soakhooks build")
	}
}
