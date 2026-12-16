package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bongo-project/bongo/internal/i18n"
	"github.com/bongo-project/bongo/internal/web/templates"
)

// TestDashboardSearchIndexLag checks the lag row: a global admin sees the
// figures (or "not available" without an indexer, or "caught up"), and a
// domain admin is redirected and sees none of them.
func TestDashboardSearchIndexLag(t *testing.T) {
	env := newAdminScopeTestEnv(t)
	global := func() *http.Request {
		return withGlobalAdmin(httptest.NewRequest(http.MethodGet, "/admin", nil), env.globalAdminID)
	}
	body := func(r *http.Request) (int, string) {
		w := httptest.NewRecorder()
		env.h.Dashboard(w, r)
		return w.Code, w.Body.String()
	}

	_, got := body(global())
	if !strings.Contains(got, i18n.T("en", "admin.searchLag.title")) || !strings.Contains(got, i18n.T("en", "admin.searchLag.unavailable")) {
		t.Error("no indexer: the row should say not available")
	}

	env.h.SetIndexLag(func() (templates.IndexLagView, bool) { return templates.IndexLagView{}, true })
	_, got = body(global())
	if !strings.Contains(got, i18n.T("en", "admin.searchLag.caughtUp")) {
		t.Error("idle indexer: the row should say caught up")
	}

	env.h.SetIndexLag(func() (templates.IndexLagView, bool) {
		return templates.IndexLagView{Pending: 42, Oldest: 7 * time.Second, CatchupUsers: 3}, true
	})
	want := fmt.Sprintf(i18n.T("en", "admin.searchLag.detail"), 42, 7, 3)
	_, got = body(global())
	if !strings.Contains(got, want) {
		t.Errorf("global admin does not see %q", want)
	}

	code, got := body(withDomainAdmin1(httptest.NewRequest(http.MethodGet, "/admin", nil), env.domainAdmin1ID))
	if code != http.StatusSeeOther {
		t.Fatalf("domain admin status = %d, want redirect", code)
	}
	if strings.Contains(got, want) || strings.Contains(got, i18n.T("en", "admin.searchLag.title")) {
		t.Error("a domain admin was shown the search index lag")
	}
}
