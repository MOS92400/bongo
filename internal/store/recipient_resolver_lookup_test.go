package store

import (
	"errors"
	"strings"
	"testing"
)

// A read error (not a miss) in a tier that decides the route stops resolution
// with ErrRecipientLookupFailed: never "not local", never unavailable, never a
// fall-through to the catch-all.
func TestRecipientResolver_ReadFailureIsLookupFailed(t *testing.T) {
	errDisk := errors.New("disk read failed")
	tests := []struct {
		name    string
		failKey string
		setup   func(t *testing.T, ps *PebbleStore, as *AddressStore, sys *SystemIndex)
	}{
		{"tier 1 address index", "/system/address/bob@example.com", func(t *testing.T, ps *PebbleStore, as *AddressStore, sys *SystemIndex) {
			putAddress(t, as, "bob@example.com", "bob-id", "primary")
		}},
		{"tier 2a alias key", "/system/alias/bob@example.com", nil},
		{"tier 3 catch-all", string(CatchAllKey("example.com")), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ps, as, sys, resolver := newResolverTestEnv(t)
			// A catch-all owner exists, so a fall-through would deliver to it.
			if err := ps.Set(CatchAllKey("example.com"), []byte("catchall-id")); err != nil {
				t.Fatal(err)
			}
			putUserProfile(t, ps, "catchall-id", "owner@example.com", false)
			putUserProfile(t, ps, "bob-id", "bob@example.com", false)
			if tc.setup != nil {
				tc.setup(t, ps, as, sys)
			}
			ps.readFault = func(key []byte) error {
				if strings.HasSuffix(string(key), tc.failKey) || string(key) == tc.failKey {
					return errDisk
				}
				return nil
			}
			id, err := resolver.ResolveRecipient("bob@example.com")
			if !errors.Is(err, ErrRecipientLookupFailed) {
				t.Fatalf("got (%q, %v), want ErrRecipientLookupFailed", id, err)
			}
			if errors.Is(err, ErrRecipientUnavailable) {
				t.Error("lookup failure must not match ErrRecipientUnavailable")
			}
			if !errors.Is(err, errDisk) {
				t.Error("cause not wrapped")
			}
			if id != "" {
				t.Errorf("resolved to %q despite the failed read", id)
			}

			// Positive control: with the read healthy the same address resolves
			// (to the user or the catch-all owner), proving the failure was the cause.
			ps.readFault = nil
			if id, err := resolver.ResolveRecipient("bob@example.com"); err != nil || id == "" {
				t.Errorf("healthy read: got (%q, %v)", id, err)
			}
		})
	}
}

// A genuine miss keeps today's answer.
func TestRecipientResolver_MissIsStillNotLocal(t *testing.T) {
	_, _, _, resolver := newResolverTestEnv(t)
	_, err := resolver.ResolveRecipient("nobody@example.org")
	if err == nil || errors.Is(err, ErrRecipientLookupFailed) || !strings.Contains(err.Error(), "not a local address") {
		t.Fatalf("got %v, want not a local address", err)
	}
}
