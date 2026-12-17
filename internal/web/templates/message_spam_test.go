package templates

import (
	"strings"
	"testing"
)

// The open message offers Spam, or Not spam when it lives in Junk, and posts
// to the existing routes. Like every other toolbar POST it carries no token of
// its own: the page-level hx-headers sends the CSRF token.
func TestMessageToolbarSpamButton(t *testing.T) {
	tests := []struct {
		name          string
		mailbox, real string
		wantPost      string
		wantLabel     string
		notPost       string
	}{
		{"inbox offers spam", "INBOX", "", `hx-post="/mail/INBOX/7/spam"`, "Spam", `hx-post="/mail/INBOX/7/not-spam"`},
		{"archive offers spam", "Archive", "", `hx-post="/mail/Archive/7/spam"`, "Spam", `hx-post="/mail/Archive/7/not-spam"`},
		{"junk offers not spam", "Junk", "", `hx-post="/mail/Junk/7/not-spam"`, "Not spam", `hx-post="/mail/Junk/7/spam"`},
		{"folder below junk offers not spam", "Junk/Old", "", `hx-post="/mail/Junk%2FOld/7/not-spam"`, "Not spam", `hx-post="/mail/Junk%2FOld/7/spam"`},
		{"virtual mailbox uses the real one", "starred", "Junk", `hx-post="/mail/starred/7/not-spam"`, "Not spam", `hx-post="/mail/starred/7/spam"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := viewFixture()
			msg.Mailbox, msg.RealMailbox = tt.mailbox, tt.real
			for name, out := range allViews(t, msg, nil) {
				if name == "messageTags" {
					continue
				}
				if !strings.Contains(out, tt.wantPost) {
					t.Errorf("%s: missing %s", name, tt.wantPost)
				}
				if !strings.Contains(out, ">"+tt.wantLabel+"<") {
					t.Errorf("%s: label %q missing", name, tt.wantLabel)
				}
				if strings.Contains(out, tt.notPost) {
					t.Errorf("%s: unexpected %s", name, tt.notPost)
				}
			}
		})
	}
}
