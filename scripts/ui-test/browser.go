package main

import "errors"

// findBrowser returns the path of an installed Chrome or Chromium. lookPath is
// launcher.LookPath in production. It never falls back to a download.
func findBrowser(lookPath func() (string, bool)) (string, error) {
	bin, ok := lookPath()
	if !ok || bin == "" {
		return "", errors.New("no Chrome/Chromium binary found; the UI test suite needs one installed (it never downloads a browser)")
	}
	return bin, nil
}
