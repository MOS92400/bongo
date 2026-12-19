package depfloor

import (
	"strings"
	"testing"
)

// knownLimitationsSection returns the text of the "Known limitations" section
// of SECURITY.md, from its heading to the next "## " heading, with whitespace
// collapsed so wrapped sentences match.
func knownLimitationsSection(t *testing.T, doc string) string {
	t.Helper()
	lines := strings.Split(doc, "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "## Known limitations" {
			start = i + 1
			break
		}
	}
	if start < 0 {
		t.Fatal("SECURITY.md has no \"## Known limitations\" heading")
	}
	end := len(lines)
	for i := start; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "## ") {
			end = i
			break
		}
	}
	return strings.Join(strings.Fields(strings.Join(lines[start:end], "\n")), " ")
}

// TestSecurityKnownLimitationsClustering pins the 1.x support scope and the
// existing clustering facts in the Known limitations section of SECURITY.md.
func TestSecurityKnownLimitationsClustering(t *testing.T) {
	section := knownLimitationsSection(t, readRepoFile(t, "SECURITY.md"))
	tests := []string{
		"supported configuration for 1.x",
		"experimental until 2.0",
		"v0.11.0",
		"mutual TLS",
		"not been run in production",
		"background catch-up",
		"not version-aware",
		"same release",
		"8300 to 8302",
		"Reports in this area are welcome",
	}
	for _, want := range tests {
		t.Run(want, func(t *testing.T) {
			if !strings.Contains(section, want) {
				t.Errorf("SECURITY.md Known limitations lacks %q", want)
			}
		})
	}
}

// securityReviewSection returns the body of the "## Security review" section
// of SECURITY.md and fails the test if the section is missing or misplaced.
// Matching is scoped to the section: "private" and "Known limitations" appear
// elsewhere in the file, so a whole-file check would pass without it.
func securityReviewSection(t *testing.T) string {
	t.Helper()
	lines := strings.Split(readRepoFile(t, "SECURITY.md"), "\n")
	report, review, response := -1, -1, -1
	for i, l := range lines {
		switch strings.TrimSpace(l) {
		case "## Reporting a vulnerability":
			report = i
		case "## Security review":
			review = i
		case "## Response":
			response = i
		}
	}
	if review < 0 {
		t.Fatal(`SECURITY.md has no "## Security review" H2 section`)
	}
	if report < 0 || response < 0 || report >= review || review >= response {
		t.Fatalf("section order wrong: reporting=%d review=%d response=%d; want the review section between them", report, review, response)
	}
	var body []string
	for _, l := range lines[review+1:] {
		if strings.HasPrefix(l, "## ") {
			break
		}
		body = append(body, l)
	}
	return strings.Join(strings.Fields(strings.Join(body, "\n")), " ")
}

// TestSecurityReviewSection pins the open invitation to review: the four
// areas, the private reporting route and where accepted findings end up.
func TestSecurityReviewSection(t *testing.T) {
	body := securityReviewSection(t)
	for _, token := range []string{
		"SMTP", "IMAP", "POP3",
		"web authentication",
		"sharing",
		"admin pages",
		"private vulnerability reporting",
		"not in a public issue",
		"Known limitations",
		"docs/design/auth.md",
		"docs/design/sharing.md",
		"docs/design/mail.md",
		"docs/design/settings.md",
	} {
		if !strings.Contains(body, token) {
			t.Errorf("SECURITY.md security review section does not mention %q", token)
		}
	}
}
