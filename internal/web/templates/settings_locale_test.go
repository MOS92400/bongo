package templates

import (
	"bytes"
	"html"
	"regexp"
	"strings"
	"testing"

	"github.com/bongo-project/bongo/internal/i18n"
	"github.com/bongo-project/bongo/internal/store"
	"github.com/bongo-project/bongo/internal/web/middleware"
)

var localeOptionRe = regexp.MustCompile(`<option value="([^"]*)"( selected)?>([^<]*)</option>`)

// localeOptions returns the options of the settings language selector as
// value, selected and label.
func localeOptions(t *testing.T, page string) [][3]string {
	t.Helper()
	start := strings.Index(page, `<select name="locale"`)
	if start < 0 {
		t.Fatal("settings page has no locale selector")
	}
	end := strings.Index(page[start:], "</select>")
	var out [][3]string
	for _, m := range localeOptionRe.FindAllStringSubmatch(page[start:start+end], -1) {
		out = append(out, [3]string{m[1], m[2], html.UnescapeString(m[3])})
	}
	return out
}

// The language selector lists every offered locale in AvailableLocales order,
// labels a beta locale with the marker in the viewer's language, and selects
// the stored preference as the middleware resolves it.
func TestSettingsLanguageSelector(t *testing.T) {
	tests := []struct {
		name         string
		viewer       string
		stored       string
		wantSelected string
	}{
		{"empty preference selects english", "en", "", "en"},
		{"french viewer", "fr", "fr", "fr"},
		{"german viewer", "de", "de", "de"},
		{"spanish viewer", "es", "es", "es"},
		{"brazilian viewer", "pt-BR", "pt-BR", "pt-BR"},
		{"lower-case stored tag", "pt-BR", "pt-br", "pt-BR"},
		{"unoffered stored value selects english", "en", "nl", "en"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := csrfRenderCtx(t)
			ctx = middleware.WithLocale(ctx, tc.viewer)
			prefs := store.DefaultPreferences()
			prefs.Locale = tc.stored
			var buf bytes.Buffer
			if err := SettingsPage(prefs, "u@example.com", "", ForwardView{}).Render(ctx, &buf); err != nil {
				t.Fatal(err)
			}
			opts := localeOptions(t, buf.String())
			locales := i18n.AvailableLocales()
			if len(opts) != len(locales) {
				t.Fatalf("selector has %d options %v, want %d", len(opts), opts, len(locales))
			}
			selected := 0
			for i, l := range locales {
				o := opts[i]
				if o[0] != l.Code {
					t.Errorf("option %d value = %q, want %q", i, o[0], l.Code)
				}
				want := l.Name
				if l.Beta {
					want = l.Name + " (" + i18n.NewI18n("en").T(tc.viewer, "settings.languageBeta") + ")"
				}
				if o[2] != want {
					t.Errorf("option %s label = %q, want %q", l.Code, o[2], want)
				}
				if o[1] != "" {
					selected++
					if o[0] != tc.wantSelected {
						t.Errorf("selected option = %q, want %q", o[0], tc.wantSelected)
					}
				}
			}
			if selected != 1 {
				t.Errorf("%d options selected, want exactly 1", selected)
			}
		})
	}
}

// A pt-BR viewer gets the Portuguese catalogue, not the English fallback.
func TestSettingsPageRendersBrazilianPortuguese(t *testing.T) {
	ctx, _ := csrfRenderCtx(t)
	ctx = middleware.WithLocale(ctx, "pt-BR")
	var buf bytes.Buffer
	if err := SettingsPage(store.DefaultPreferences(), "u@example.com", "", ForwardView{}).Render(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{`lang="pt-BR"`, "Configurações", "Localização", "Fuso horário"} {
		if !strings.Contains(out, want) {
			t.Errorf("pt-BR settings page lacks %q", want)
		}
	}
	if strings.Contains(out, ">Timezone<") {
		t.Error("pt-BR settings page shows the English Timezone label")
	}
}

// The attachment notice language picker labels a beta locale the same way.
func TestAttachmentPolicyLanguageBetaLabel(t *testing.T) {
	ctx, _ := csrfRenderCtx(t)
	f := AttachmentPolicyForm{Domain: "example.com", Language: "pt-BR", Languages: []LocaleOption{
		{Code: "en", Name: "English"},
		{Code: "pt-BR", Name: "Português (Brasil)", Beta: true},
	}}
	var buf bytes.Buffer
	if err := AdminAttachmentPolicy(f, "admin@example.com").Render(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	out := html.UnescapeString(buf.String())
	if !strings.Contains(out, `<option value="pt-BR" selected>Português (Brasil) (beta)</option>`) {
		t.Errorf("attachment policy page lacks the selected pt-BR beta option")
	}
	if !strings.Contains(out, `<option value="en">English</option>`) {
		t.Errorf("attachment policy page lacks the plain English option")
	}
}
