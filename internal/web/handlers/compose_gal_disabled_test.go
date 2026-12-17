package handlers

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/web/middleware"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// TestGALSearchSkipsDisabledAccounts checks that compose autocomplete never
// offers an individually disabled local account, with an enabled account that
// matches the same query as the positive control.
func TestGALSearchSkipsDisabledAccounts(t *testing.T) {
	e := newResourceEnv(t)
	sm, err := store.NewSearchManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sm.Close() })

	tests := []struct {
		id, email, name string
		disabled        bool
		want            bool
	}{
		{"zed-on", "zed.on@example.org", "Zed On", false, true},
		{"zed-off", "zed.off@example.org", "Zed Off", true, false},
	}
	for _, tc := range tests {
		data, err := proto.Marshal(&bongov1.UserProfile{Email: tc.email, DisplayName: tc.name, Disabled: tc.disabled})
		if err != nil {
			t.Fatal(err)
		}
		if err := (&directApplierTags{ps: e.q.ps}).ApplyCommand(&bongov1.RaftCommand{
			Op: bongov1.Op_OP_PUT, Key: []byte("/user/" + tc.id + "/profile"), Value: data,
		}, time.Second); err != nil {
			t.Fatal(err)
		}
		if err := sm.IndexProfile(tc.id, tc.email, tc.name); err != nil {
			t.Fatal(err)
		}
	}
	ch := NewComposeHandler(e.q.ps, nil, nil, sm, nil, discardLogger())

	req := httptest.NewRequest("GET", "/api/gal?q=zed", nil)
	req = req.WithContext(middleware.WithUserContext(req.Context(), aliceID, aliceAdr))
	rr := httptest.NewRecorder()
	ch.GALSearch(rr, req)
	var got []map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, rr.Body.String())
	}
	offered := map[string]bool{}
	for _, g := range got {
		offered[g["email"]] = true
	}
	for _, tc := range tests {
		if offered[tc.email] != tc.want {
			t.Errorf("%s offered = %v, want %v (got %v)", tc.email, offered[tc.email], tc.want, got)
		}
	}
}
