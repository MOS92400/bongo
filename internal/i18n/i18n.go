// Package i18n provides internationalization infrastructure for Bongo.
// It wraps the go-i18n/v2 library with a simplified API and embeds
// all message catalogue files.
package i18n

import (
	"embed"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"

	goi18n "github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"
)

//go:embed messages/*.json
var messageFiles embed.FS

// LocaleInfo describes one locale the web UI offers.
type LocaleInfo struct {
	// Code is the BCP 47 tag stored in user preferences, sent as the
	// html lang attribute and passed to T, for example "en" or "pt-BR".
	Code string
	// Name is the language's own name for itself, shown untranslated in
	// every selector.
	Name string
	// Beta marks a catalogue that is offered but still awaits review by a
	// native speaker; selectors label it with settings.languageBeta.
	Beta bool
}

// availableLocales is the single list of offered locales, in the order the
// selectors show them. Adding a locale is its catalogue in messages/ (named
// by fileName) plus one entry here.
var availableLocales = []LocaleInfo{
	{Code: "en", Name: "English"},
	{Code: "fr", Name: "Français"},
	{Code: "de", Name: "Deutsch"},
	{Code: "es", Name: "Español"},
	{Code: "pt-BR", Name: "Português (Brasil)"},
}

// fileName returns the catalogue file of a locale code: the code with "-"
// written as "_" ("pt-BR" is messages/pt_BR.json). go-i18n reads the tag
// from the file name and parses "pt_BR" as pt-BR.
func fileName(code string) string {
	return "messages/" + strings.ReplaceAll(code, "-", "_") + ".json"
}

// AvailableLocales returns the offered locales in display order. It needs no
// Init and returns a copy the caller may change.
func AvailableLocales() []LocaleInfo {
	return slices.Clone(availableLocales)
}

// SupportedLocale reports whether code is exactly one of the offered codes.
func SupportedLocale(code string) bool {
	return slices.ContainsFunc(availableLocales, func(l LocaleInfo) bool { return l.Code == code })
}

// MatchLocale maps a language tag to an offered code. The tag is parsed as
// BCP 47, so case and "_" do not matter ("pt-br" and "pt_BR" are "pt-BR").
// A tag with no exact match takes the first offered locale of the same
// language ("pt" and "pt-PT" are "pt-BR", "en-GB" is "en"). It reports false
// for an empty, malformed or unoffered language.
func MatchLocale(tag string) (string, bool) {
	t, err := language.Parse(tag)
	if err != nil || t == language.Und {
		return "", false
	}
	want := t.String()
	for _, l := range availableLocales {
		if strings.EqualFold(l.Code, want) {
			return l.Code, true
		}
	}
	base, _ := t.Base()
	for _, l := range availableLocales {
		lb, _ := language.Make(l.Code).Base()
		if lb == base {
			return l.Code, true
		}
	}
	return "", false
}

// I18n wraps go-i18n Bundle with a simplified API.
type I18n struct {
	bundle *goi18n.Bundle
}

// global is the package-level I18n instance, initialised by Init().
var global *I18n

// Init creates the package-level I18n instance with the given default locale.
// It must be called once at startup before any call to T().
func Init(defaultLocale string) {
	global = NewI18n(defaultLocale)
}

// Global returns the package-level I18n instance. It panics if Init has not been called.
func Global() *I18n {
	if global == nil {
		panic("i18n: Init() has not been called")
	}
	return global
}

// T translates a message using the global I18n instance.
// If Init has not been called, the messageID is returned as-is.
func T(locale, messageID string) string {
	if global == nil {
		return messageID
	}
	return global.T(locale, messageID)
}

// NewI18n creates a new I18n instance with the given default locale.
// It loads all embedded message files. If a file fails to load, it
// logs a warning and continues so the application can still start.
func NewI18n(defaultLocale string) *I18n {
	tag := language.Make(defaultLocale)
	if tag == language.Und {
		tag = language.English
	}

	bundle := goi18n.NewBundle(tag)
	bundle.RegisterUnmarshalFunc("json", json.Unmarshal)

	for _, locale := range availableLocales {
		filename := fileName(locale.Code)
		if _, err := bundle.LoadMessageFileFS(messageFiles, filename); err != nil {
			slog.Warn("i18n: failed to load message file", "file", filename, "error", err)
		}
	}

	return &I18n{bundle: bundle}
}

// Localizer returns a go-i18n Localizer for the given locale code.
// Falls back to the bundle default language if locale is unknown.
func (i *I18n) Localizer(locale string) *goi18n.Localizer {
	return goi18n.NewLocalizer(i.bundle, locale, "en")
}

// T localizes a message by ID for the given locale.
// An optional data map can be provided for template interpolation.
// If the message ID is not found in any locale, the ID itself is returned.
func (i *I18n) T(locale, messageID string, data ...map[string]interface{}) string {
	loc := i.Localizer(locale)

	cfg := &goi18n.LocalizeConfig{
		MessageID: messageID,
	}

	if len(data) > 0 && data[0] != nil {
		cfg.TemplateData = data[0]
	}

	result, err := loc.Localize(cfg)
	if err != nil {
		// Message not found: return the ID as a safe fallback.
		return messageID
	}
	return result
}
