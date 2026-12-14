package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bongo-project/bongo/internal/web/middleware"
)

// The theme, layout and density controls post one field to /settings
// (bongo-components.js). Such a save must leave every other preference as it
// was: before, it reset the time zone to UTC, switched infinite scroll off and
// cleared the forward address.
func TestSaveSettingsOneFieldKeepsTheRest(t *testing.T) {
	for _, one := range []url.Values{
		{"theme": {"dark"}},
		{"layout_mode": {"three-pane"}},
		{"density": {"compact"}},
	} {
		env := newPrefsTestEnv(t)
		userID, email := "user-partial", "partial@example.com"

		full := baseSettingsForm()
		full.Set("timezone", "Europe/Berlin")
		full.Set("infinite_scroll", "1")
		full.Set("forward_address", "me@elsewhere.example")
		full.Set("forward_keep_copy", "1")
		if w := env.doSettingsPost(t, userID, email, full); w.Code != http.StatusSeeOther {
			t.Fatalf("full save: status = %d: %s", w.Code, w.Body.String())
		}
		before := env.prefStore.Get(userID)
		if before.Timezone != "Europe/Berlin" || !before.InfiniteScroll || before.ForwardAddress != "me@elsewhere.example" {
			t.Fatalf("full save did not store the values: tz=%q scroll=%v fwd=%q", before.Timezone, before.InfiniteScroll, before.ForwardAddress)
		}

		if w := env.doSettingsPost(t, userID, email, one); w.Code != http.StatusSeeOther {
			t.Fatalf("%v: status = %d: %s", one, w.Code, w.Body.String())
		}
		got := env.prefStore.Get(userID)
		if got.Timezone != "Europe/Berlin" {
			t.Errorf("%v: timezone = %q, want Europe/Berlin", one, got.Timezone)
		}
		if !got.InfiniteScroll {
			t.Errorf("%v: infinite scroll switched off", one)
		}
		if got.ForwardAddress != "me@elsewhere.example" || !got.ForwardKeepCopy {
			t.Errorf("%v: forward = %q keep=%v, want kept", one, got.ForwardAddress, got.ForwardKeepCopy)
		}
	}
}

// The posted field itself still applies on a one-field save.
func TestSaveSettingsOneFieldApplies(t *testing.T) {
	env := newPrefsTestEnv(t)
	userID, email := "user-partial-2", "partial2@example.com"
	if w := env.doSettingsPost(t, userID, email, url.Values{"density": {"spacious"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", w.Code)
	}
	if got := env.prefStore.Get(userID).Density.String(); got != "DENSITY_SPACIOUS" {
		t.Fatalf("density = %s, want DENSITY_SPACIOUS", got)
	}
}

// The full form unticks a checkbox and clears the forward address by leaving
// the field out; that still works when the form is marked.
func TestSaveSettingsFullFormClears(t *testing.T) {
	env := newPrefsTestEnv(t)
	userID, email := "user-partial-3", "partial3@example.com"
	full := baseSettingsForm()
	full.Set("infinite_scroll", "1")
	full.Set("forward_address", "me@elsewhere.example")
	env.doSettingsPost(t, userID, email, full)

	if w := env.doSettingsPost(t, userID, email, baseSettingsForm()); w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", w.Code)
	}
	got := env.prefStore.Get(userID)
	if got.InfiniteScroll || got.ForwardAddress != "" {
		t.Fatalf("full form did not clear: scroll=%v fwd=%q", got.InfiniteScroll, got.ForwardAddress)
	}
}

// A time zone that does not load, "Local" or an empty value leaves the stored
// zone unchanged.
func TestSaveSettingsRejectsUnknownTimezone(t *testing.T) {
	env := newPrefsTestEnv(t)
	userID, email := "user-tz", "tz@example.com"
	form := baseSettingsForm()
	form.Set("timezone", "Africa/Johannesburg")
	env.doSettingsPost(t, userID, email, form)

	for _, bad := range []string{"Mars/Olympus_Mons", "Local", "", "../../etc/passwd"} {
		form := baseSettingsForm()
		form.Set("timezone", bad)
		if w := env.doSettingsPost(t, userID, email, form); w.Code != http.StatusSeeOther {
			t.Fatalf("%q: status = %d", bad, w.Code)
		}
		if got := env.prefStore.Get(userID).Timezone; got != "Africa/Johannesburg" {
			t.Fatalf("%q: timezone = %q, want Africa/Johannesburg", bad, got)
		}
	}
}

// The settings page marks its form as the whole form, and shows the saved
// zone as selected.
func TestSettingsPageMarksFullFormAndSelectsZone(t *testing.T) {
	env := newPrefsTestEnv(t)
	userID, email := "user-tz-page", "tzpage@example.com"
	form := baseSettingsForm()
	form.Set("timezone", "Europe/Berlin")
	env.doSettingsPost(t, userID, email, form)

	req := httptest.NewRequest(http.MethodGet, "/settings", nil)
	req = req.WithContext(middleware.WithUserContext(req.Context(), userID, email))
	w := httptest.NewRecorder()
	env.handler.ShowSettings(w, req)
	body := w.Body.String()
	if !strings.Contains(body, `name="settings_form"`) {
		t.Error("settings form has no settings_form marker")
	}
	if !strings.Contains(body, `<option value="Europe/Berlin" selected`) {
		t.Error("saved zone Europe/Berlin is not selected")
	}
}
