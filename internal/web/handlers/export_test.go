package handlers

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/bongo-project/bongo/internal/export"
	"github.com/bongo-project/bongo/internal/web/middleware"
)

type exportTestClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *exportTestClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *exportTestClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type exportTestEnv struct {
	*adminScopeTestEnv
	mgr   *export.Manager
	dir   string
	clock *exportTestClock
	user  *ExportHandler
}

func newExportTestEnv(t *testing.T) *exportTestEnv {
	t.Helper()
	base := newAdminScopeTestEnv(t)
	clock := &exportTestClock{t: time.Now()}
	dir := t.TempDir()
	mgr := export.New(export.Config{DataDir: dir, Pebble: base.ps, Now: clock.now})
	t.Cleanup(mgr.Close)
	base.h.SetExports(mgr)
	return &exportTestEnv{adminScopeTestEnv: base, mgr: mgr, dir: dir, clock: clock, user: NewExportHandler(mgr, discardLogger())}
}

// userRouter serves the user routes for one session user.
func (e *exportTestEnv) userRequest(userID, method, path string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(middleware.WithUserContext(req.Context(), userID, userID+"@example.com")))
		})
	})
	e.user.Register(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

// waitReady waits for a build to leave "building" and for its slot to be
// freed, and returns its record. The record is written Ready before the build
// leaves the manager's running set, so a Start straight after seeing Ready
// can still be refused as busy; waiting for the slot keeps the next Start (and
// the 429 checks after it) deterministic.
func (e *exportTestEnv) waitReady(t *testing.T, target, requester, id string) export.Record {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		for _, rec := range e.mgr.List(target, requester) {
			if rec.ID == id && rec.Status != export.StatusBuilding {
				if rec.Status != export.StatusReady {
					t.Fatalf("export %s ended %s", id, rec.Status)
				}
				e.waitSlotFree(t, target, requester, deadline)
				return rec
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("export did not finish")
	return export.Record{}
}

// waitSlotFree waits until target has no build running. The probe is a Start
// by a requester that already has an export of target today: Start checks the
// running build before the daily limit, so it answers ErrBusy while the slot
// is held and ErrDaily once it is free, and starts nothing either way.
func (e *exportTestEnv) waitSlotFree(t *testing.T, target, requester string, deadline time.Time) {
	t.Helper()
	for time.Now().Before(deadline) {
		id, err := e.mgr.Start(target, requester)
		switch {
		case errors.Is(err, export.ErrDaily):
			return
		case errors.Is(err, export.ErrBusy):
			time.Sleep(time.Millisecond)
		default:
			t.Fatalf("slot probe: Start = %q, %v; want ErrBusy or ErrDaily", id, err)
		}
	}
	t.Fatal("export slot was not freed")
}

func (e *exportTestEnv) adminDownload(target, id string, withCtx func(*http.Request) *http.Request) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/admin/users/"+target+"/exports/"+id+"/download", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("userID", target)
	rctx.URLParams.Add("eid", id)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	r = withCtx(r)
	w := httptest.NewRecorder()
	e.h.DownloadUserExport(w, r)
	return w
}

func (e *exportTestEnv) adminStart(target string, withCtx func(*http.Request) *http.Request) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/admin/users/"+target+"/export", nil)
	r = withChiParam(r, "userID", target)
	r = withCtx(r)
	w := httptest.NewRecorder()
	e.h.StartUserExport(w, r)
	return w
}

func TestExportUserFlow(t *testing.T) {
	e := newExportTestEnv(t)
	uid := e.d1UserID

	w := e.userRequest(uid, http.MethodPost, "/settings/export")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/settings/export?flash=export-started") {
		t.Fatalf("start: %d %q", w.Code, w.Header().Get("Location"))
	}
	recs := e.mgr.List(uid, uid)
	if len(recs) != 1 {
		t.Fatalf("records = %v", recs)
	}
	id := recs[0].ID
	e.waitReady(t, uid, uid, id)

	// A second export the same day: 429 with Retry-After on the page.
	w = e.userRequest(uid, http.MethodPost, "/settings/export")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Errorf("second start: %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}

	// The page lists it with a download link.
	w = e.userRequest(uid, http.MethodGet, "/settings/export")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "/settings/export/"+id+"/download") {
		t.Errorf("page: %d, no download link", w.Code)
	}

	// Download: fixed name and hardening headers, and a readable archive.
	w = e.userRequest(uid, http.MethodGet, "/settings/export/"+id+"/download")
	if w.Code != http.StatusOK {
		t.Fatalf("download: %d", w.Code)
	}
	for k, want := range map[string]string{
		"Content-Type":           "application/zip",
		"Content-Disposition":    `attachment; filename="bongo-export.zip"`,
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if last := zr.File[len(zr.File)-1].Name; last != "manifest.json" {
		t.Errorf("last entry = %s", last)
	}
}

func TestExportDownloadNotFoundMatrix(t *testing.T) {
	e := newExportTestEnv(t)
	user := e.d1UserID
	other := e.regularUserID

	userExport, err := e.mgr.Start(user, user)
	if err != nil {
		t.Fatal(err)
	}
	e.waitReady(t, user, user, userExport)
	adminExport, err := e.mgr.Start(user, e.globalAdminID)
	if err != nil {
		t.Fatal(err)
	}
	e.waitReady(t, user, e.globalAdminID, adminExport)

	type result struct {
		name string
		code int
		body string
	}
	var got []result
	record := func(name string, w *httptest.ResponseRecorder) {
		got = append(got, result{name, w.Code, w.Body.String()})
	}

	record("bad id shape", e.userRequest(user, http.MethodGet, "/settings/export/not-an-id/download"))
	record("traversal", e.userRequest(user, http.MethodGet, "/settings/export/..%2F"+userExport+"/download"))
	record("absent", e.userRequest(user, http.MethodGet, "/settings/export/"+strings.Repeat("0", 32)+"/download"))
	record("another user's", e.userRequest(other, http.MethodGet, "/settings/export/"+userExport+"/download"))
	record("user fetching an admin export", e.userRequest(user, http.MethodGet, "/settings/export/"+adminExport+"/download"))
	record("admin fetching the user's export", e.adminDownload(user, userExport, func(r *http.Request) *http.Request { return withGlobalAdmin(r, e.globalAdminID) }))
	record("another admin fetching an admin export", e.adminDownload(user, adminExport, func(r *http.Request) *http.Request { return withGlobalAdmin(r, e.domainAdmin1ID) }))
	record("domain admin outside scope", e.adminDownload(user, adminExport, func(r *http.Request) *http.Request {
		ctx := middleware.WithUserContext(r.Context(), e.globalAdminID, "x@example.com")
		return r.WithContext(middleware.WithAdminScopeContext(ctx, domainAdminScope(testDomain2)))
	}))
	record("unknown target", e.adminDownload("nobody", adminExport, func(r *http.Request) *http.Request { return withGlobalAdmin(r, e.globalAdminID) }))
	record("bad id on admin route", e.adminDownload(user, "../x", func(r *http.Request) *http.Request { return withGlobalAdmin(r, e.globalAdminID) }))

	for _, g := range got {
		if g.code != http.StatusNotFound || g.body != got[0].body {
			t.Errorf("%s: status %d body %q, want the common 404 %q", g.name, g.code, g.body, got[0].body)
		}
	}
	if got[0].body != "export not found\n" {
		t.Errorf("404 body = %q", got[0].body)
	}

	// The legitimate downloads work.
	if w := e.userRequest(user, http.MethodGet, "/settings/export/"+userExport+"/download"); w.Code != http.StatusOK {
		t.Errorf("own download: %d", w.Code)
	}
	if w := e.adminDownload(user, adminExport, func(r *http.Request) *http.Request { return withGlobalAdmin(r, e.globalAdminID) }); w.Code != http.StatusOK {
		t.Errorf("admin download: %d", w.Code)
	}

	// Expiry: the same 404 for both routes.
	e.clock.advance(export.Retention + time.Minute)
	if w := e.userRequest(user, http.MethodGet, "/settings/export/"+userExport+"/download"); w.Code != http.StatusNotFound || w.Body.String() != got[0].body {
		t.Errorf("expired user export: %d %q", w.Code, w.Body.String())
	}
	if w := e.adminDownload(user, adminExport, func(r *http.Request) *http.Request { return withGlobalAdmin(r, e.globalAdminID) }); w.Code != http.StatusNotFound || w.Body.String() != got[0].body {
		t.Errorf("expired admin export: %d %q", w.Code, w.Body.String())
	}
}

func TestAdminDomainAdminExportScope(t *testing.T) {
	e := newExportTestEnv(t)

	// A domain admin cannot start an export of another domain's user: the same
	// 403 as every other user action, and nothing is started.
	w := e.adminStart(e.d2UserID, func(r *http.Request) *http.Request { return withDomainAdmin1(r, e.domainAdmin1ID) })
	if w.Code != http.StatusForbidden {
		t.Errorf("out of scope start: %d, want 403", w.Code)
	}
	if recs := e.mgr.List(e.d2UserID, e.domainAdmin1ID); len(recs) != 0 {
		t.Errorf("an export was started: %v", recs)
	}

	// In scope: started, and offered to that admin only.
	w = e.adminStart(e.d1UserID, func(r *http.Request) *http.Request { return withDomainAdmin1(r, e.domainAdmin1ID) })
	if w.Code != http.StatusSeeOther {
		t.Fatalf("in scope start: %d", w.Code)
	}
	recs := e.mgr.List(e.d1UserID, e.domainAdmin1ID)
	if len(recs) != 1 {
		t.Fatalf("admin's exports = %v", recs)
	}
	e.waitReady(t, e.d1UserID, e.domainAdmin1ID, recs[0].ID)
	if got := e.mgr.List(e.d1UserID, e.d1UserID); len(got) != 0 {
		t.Errorf("the user sees the admin's export: %v", got)
	}
	if w := e.adminDownload(e.d1UserID, recs[0].ID, func(r *http.Request) *http.Request { return withDomainAdmin1(r, e.domainAdmin1ID) }); w.Code != http.StatusOK {
		t.Errorf("admin download: %d", w.Code)
	}
	// The user's own allowance is untouched by the admin's export.
	if w := e.userRequest(e.d1UserID, http.MethodPost, "/settings/export"); w.Code != http.StatusSeeOther {
		t.Errorf("the user's own export was refused: %d", w.Code)
	}
}

func TestAdminUserPageListsOnlyOwnExports(t *testing.T) {
	e := newExportTestEnv(t)
	id, err := e.mgr.Start(e.d1UserID, e.globalAdminID)
	if err != nil {
		t.Fatal(err)
	}
	e.waitReady(t, e.d1UserID, e.globalAdminID, id)
	other, err := e.mgr.Start(e.d1UserID, e.domainAdmin1ID)
	if err == nil {
		e.waitReady(t, e.d1UserID, e.domainAdmin1ID, other)
	}

	r := httptest.NewRequest(http.MethodGet, "/admin/users/"+e.d1UserID, nil)
	r = withChiParam(withGlobalAdmin(r, e.globalAdminID), "userID", e.d1UserID)
	w := httptest.NewRecorder()
	e.h.ShowUser(w, r)
	body := w.Body.String()
	if !strings.Contains(body, "/admin/users/"+e.d1UserID+"/exports/"+id+"/download") {
		t.Errorf("the admin's own export is not offered")
	}
	if other != "" && strings.Contains(body, other) {
		t.Errorf("another admin's export is listed")
	}
	if !strings.Contains(body, "/admin/users/"+e.d1UserID+"/export") {
		t.Errorf("no start button")
	}
}

func TestDeleteUserRemovesExportFiles(t *testing.T) {
	e := newExportTestEnv(t)
	target := e.d1UserID
	id, err := e.mgr.Start(target, target)
	if err != nil {
		t.Fatal(err)
	}
	e.waitReady(t, target, target, id)
	dirs := func() int {
		entries, _ := os.ReadDir(e.dir + "/exports")
		return len(entries)
	}
	if dirs() != 1 {
		t.Fatalf("fixture: %d export directories", dirs())
	}
	if w := e.deleteAs(t, target, e.globalAdminID); w.Code >= 400 {
		t.Fatalf("delete: %d", w.Code)
	}
	if dirs() != 0 {
		t.Errorf("export directory survived the account deletion")
	}
}

func TestExportStartRefusals(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		retry      bool
	}{
		{"busy", &export.LimitError{Err: export.ErrBusy, RetryAfter: time.Minute}, http.StatusTooManyRequests, true},
		{"daily", &export.LimitError{Err: export.ErrDaily, RetryAfter: 90 * time.Minute}, http.StatusTooManyRequests, true},
		{"node busy", &export.LimitError{Err: export.ErrNodeBusy, RetryAfter: time.Minute}, http.StatusServiceUnavailable, true},
		{"low disk", export.ErrLowDisk, http.StatusServiceUnavailable, true},
		{"unknown account", export.ErrNoUser, http.StatusNotFound, false},
		{"other", context.Canceled, http.StatusInternalServerError, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, _, wait := exportRefusal(tt.err)
			if status != tt.wantStatus || (wait > 0) != tt.retry {
				t.Errorf("exportRefusal = %d, %v", status, wait)
			}
		})
	}
	w := httptest.NewRecorder()
	setRetryAfter(w, 1500*time.Millisecond)
	if got := w.Header().Get("Retry-After"); got != "2" {
		t.Errorf("Retry-After = %q, want 2", got)
	}
}
