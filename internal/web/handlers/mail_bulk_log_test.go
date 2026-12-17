package handlers

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/bongo-project/bongo/internal/store"
)

// TestBulkActionLogsCarryNoFolderName checks that neither the success line nor
// the failure line of a bulk action names the folder. The log must still have
// the line, so the assertion cannot pass on an empty buffer.
func TestBulkActionLogsCarryNoFolderName(t *testing.T) {
	const folder = "Secret-Project-Folder"
	tests := []struct {
		name     string
		failMove bool
		wantCode int
		wantLine string
	}{
		{"success", false, http.StatusOK, "web: bulk action"},
		{"failed move", true, http.StatusInternalServerError, "web: bulk archive failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newMailTagsTestEnv(t)
			var buf bytes.Buffer
			env.handler.logger = slog.New(slog.NewTextHandler(&buf, nil))
			user := "user-log"
			uid := env.seedMessage(t, user, folder, "g1", nil)
			if tc.failMove {
				env.handler.mailboxes = store.NewMailboxStore(env.ps, failMoveApplier{env.applier})
			}
			if rec := doBulkRequest(env.handler, user, folder, "archive", uid); rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantCode, rec.Body.String())
			}
			out := buf.String()
			if !strings.Contains(out, tc.wantLine) {
				t.Fatalf("log has no %q line: %s", tc.wantLine, out)
			}
			if strings.Contains(out, folder) {
				t.Errorf("log carries the folder name: %s", out)
			}
		})
	}
}
