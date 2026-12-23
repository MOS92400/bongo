package js_test

import (
	"strings"
	"testing"
)

// The spam scan is mounted as x-data="spamScan" and reads its mailbox from
// data-mailbox on its own element. A component that took the name as an
// argument would need it written into the x-data expression, which Alpine
// evaluates: a quote in a mailbox name from the URL then ran as code.
func TestSpamScanReadsItsMailboxFromTheElement(t *testing.T) {
	js := readJS(t, "bongo-components.js")
	start := strings.Index(js, "Alpine.data('spamScan',")
	if start < 0 {
		t.Fatal("bongo-components.js has no spamScan component")
	}
	scan := js[start:]
	end := strings.Index(scan, "\n  }));")
	if end < 0 {
		t.Fatal("cannot find the end of the spamScan component")
	}
	scan = scan[:end]

	if !strings.HasPrefix(scan, "Alpine.data('spamScan', () => ({") {
		t.Error("spamScan must take no argument: the mailbox may not be passed in the x-data expression")
	}
	for _, method := range []string{"async startScan() {", "cancelScan() {"} {
		i := strings.Index(scan, "\n    "+method)
		if i < 0 {
			t.Errorf("spamScan has no %s", method)
			continue
		}
		body := scan[i:]
		if j := strings.Index(body, "\n    },"); j >= 0 {
			body = body[:j]
		}
		if !strings.Contains(body, "const mailbox = this.$root.dataset.mailbox;") {
			t.Errorf("%s must read the mailbox from data-mailbox on the component root", method)
		}
		if !strings.Contains(body, "encodeURIComponent(mailbox)") {
			t.Errorf("%s must escape the mailbox in the scan URL", method)
		}
	}
}
