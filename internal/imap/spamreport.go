package imap

import (
	"context"
	"time"

	"github.com/emersion/go-imap/v2"

	"github.com/bongo-project/bongo/internal/antispam"
	"github.com/bongo-project/bongo/internal/store"
)

// spamReportTimeout bounds one training call, matching the store's
// ApplyCommand timeout.
const spamReportTimeout = 5 * time.Second

// spamReporter trains the acting user's filter. *antispam.Reporter satisfies it.
type spamReporter interface {
	Report(ctx context.Context, userID, guid string, isSpam bool) (antispam.Outcome, error)
	TrainedAs(userID, guid string) string
}

// spamReport is one message a client reported, and the direction. A
// correction-only report trains only a message that is currently trained as
// spam: see keywordReport.
type spamReport struct {
	guid           string
	spam           bool
	correctionOnly bool
}

// keywordReport builds the report for a stored $Junk or $NotJunk. Some clients
// (Thunderbird, Apple Mail) set $NotJunk on ordinary incoming mail from their
// own filter. Training every such message as not spam would fill the filter
// with whatever arrives and spend the user's hourly budget, so outside Junk a
// $NotJunk counts only as a correction of a message trained as spam. Inside
// Junk it is the same as moving the message out.
func keywordReport(mailbox, guid string, spam bool) spamReport {
	return spamReport{guid: guid, spam: spam, correctionOnly: !spam && !store.InOrBelowJunk(mailbox)}
}

// moveSpamDirection says whether moving or copying a message from src to dst
// is a spam report. Into Junk (or below it) from anywhere else is spam. Out of
// Junk to anywhere but Junk and Trash is not spam: Trash is how a client
// deletes, which says nothing about the message being wanted.
func moveSpamDirection(src, dst string) (spam, ok bool) {
	switch {
	case store.InOrBelowJunk(dst) && !store.InOrBelowJunk(src):
		return true, true
	case store.InOrBelowJunk(src) && !store.InOrBelowJunk(dst) && !store.InOrBelowTrash(dst):
		return false, true
	}
	return false, false
}

// keywordSpamDirection says whether a STORE of keywords is a spam report.
// Keywords are lower-cased without the "$". Only +FLAGS and FLAGS report, and
// a request naming both $Junk and $NotJunk is contradictory and reports nothing.
func keywordSpamDirection(op imap.StoreFlagsOp, keywords []string) (spam, ok bool) {
	if op == imap.StoreFlagsDel {
		return false, false
	}
	var junk, notJunk bool
	for _, kw := range keywords {
		switch kw {
		case "junk":
			junk = true
		case "notjunk":
			notJunk = true
		}
	}
	if junk == notJunk {
		return false, false
	}
	return junk, true
}

// ownsTransfer reports whether a transfer from srcOwner to dstOwner stays
// inside the session user's own account. Training is only ever the acting
// user's own messages in their own folders, so a shared folder, a cross-owner
// transfer or anything else is never a report, in either direction.
func (s *session) ownsTransfer(srcOwner, dstOwner string) bool {
	return !s.selShared && s.userID != "" && srcOwner == s.userID && dstOwner == s.userID
}

// transferSpamDirection is moveSpamDirection for a COPY or MOVE that stays
// inside the session user's own account; any other transfer is no report.
func (s *session) transferSpamDirection(srcName, srcOwner, dstName, dstOwner string) (spam, ok bool) {
	spam, ok = moveSpamDirection(srcName, dstName)
	return spam, ok && s.ownsTransfer(srcOwner, dstOwner)
}

// reportSpam trains the reports after the command's own work is committed and
// its untagged data is written; the tagged OK waits for it, bounded by the
// rate limit and a 5 second timeout per report. A
// training failure, a spent budget or an rspamd problem is logged with
// identifiers only and never changes the IMAP response: the move or flag has
// happened, and a NO would only make the client retry. It stops at the first
// failure or spent budget, as every later report would meet the same.
func (s *session) reportSpam(reports []spamReport) {
	if s.spam == nil {
		return
	}
	for _, r := range reports {
		if r.correctionOnly && s.spam.TrainedAs(s.userID, r.guid) != store.BayesSpam {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), spamReportTimeout)
		out, err := s.spam.Report(ctx, s.userID, r.guid, r.spam)
		cancel()
		antispam.LogOutcome(s.logger, "imap", s.userID, r.guid, r.spam, out, err)
		if err != nil || out == antispam.OutcomeRateLimited {
			return
		}
	}
}
