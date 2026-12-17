package depfloor

import (
	"strings"
	"testing"
)

// This file lives in depfloor because the package already reads repository
// files from the test working directory. It is independent of
// TestMinimumVersions: it only checks that the 1.x compatibility policy keeps
// its required sections and load-bearing facts.

// TestCompatibilityDocSections fails if docs/compatibility.md loses a required
// section, so the policy cannot be edited down to nothing unnoticed.
func TestCompatibilityDocSections(t *testing.T) {
	doc := readRepoFile(t, "docs/compatibility.md")
	lines := strings.Split(doc, "\n")
	for _, heading := range []string{
		"Stable surfaces",
		"Not covered",
		"Upgrade path",
		"Support window",
		"Downgrade",
	} {
		t.Run(heading, func(t *testing.T) {
			for _, l := range lines {
				if strings.TrimSpace(l) == "## "+heading {
					return
				}
			}
			t.Errorf("docs/compatibility.md has no %q H2 section", "## "+heading)
		})
	}
}

// TestCompatibilityDocFacts checks the tokens the policy depends on.
func TestCompatibilityDocFacts(t *testing.T) {
	doc := readRepoFile(t, "docs/compatibility.md")
	for _, token := range []string{
		"v0.17",
		"compress_blobs",
		"control_addr",
		"node-restore.md",
		"backup.md",
		"keyspace.md",
		"pipeline.retry",
		"learn_enabled",
	} {
		if !strings.Contains(doc, token) {
			t.Errorf("docs/compatibility.md does not mention %q", token)
		}
	}
}

// TestCompatibilityDocLinked checks the policy is reachable from the places an
// operator upgrades from.
func TestCompatibilityDocLinked(t *testing.T) {
	for _, rel := range []string{"docs/install.md", "deploy/README.md", "SECURITY.md"} {
		if !strings.Contains(readRepoFile(t, rel), "compatibility.md") {
			t.Errorf("%s does not link to compatibility.md", rel)
		}
	}
}
