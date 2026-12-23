package store

import (
	"sort"
	"time"

	"github.com/bongo-project/bongo/internal/icalevent"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// Series is a recurring event opened to look at its exceptions, so a caller
// that compares many occurrences reads the stored object once.
type Series struct{ set *recurrenceSet }

// OpenSeries opens a recurring event. It reports false for an event with no
// rule or one whose rule does not parse.
func OpenSeries(event *bongov1.Event) (*Series, bool) {
	if event == nil || event.Rrule == "" {
		return nil, false
	}
	s, err := newRecurrenceSet(event)
	if err != nil {
		return nil, false
	}
	return &Series{set: s}, true
}

// Exceptions lists the RECURRENCE-IDs of the series' exceptions, sorted:
// cancelled are the occurrences an EXDATE removes (a date-only EXDATE on a
// timed series resolves to the occurrence of that day) and those an override
// with STATUS:CANCELLED removes; overridden are those a live override
// replaces. EXDATE and RECURRENCE-ID values are matched by instant, whatever
// their TZID, trailing Z or VALUE=DATE. An EXDATE that names no occurrence of
// the rule is left out.
func (sr *Series) Exceptions() (cancelled, overridden []string) {
	s := sr.set
	seen := map[string]bool{}
	addCancelled := func(key int64) {
		if !s.onRule(time.Unix(key, 0).In(s.loc)) {
			return
		}
		if rid := s.recurrenceID(key); !seen[rid] {
			seen[rid] = true
			cancelled = append(cancelled, rid)
		}
	}
	for key := range s.exInstants {
		addCancelled(key)
	}
	// The occurrences on the excluded days, each after its midnight, found
	// in one walk to the end of the last of the days. A day the walk does
	// not reach is left out, like an EXDATE off the rule.
	starts := map[string]time.Time{}
	var last time.Time
	for day := range s.exDays {
		d, err := time.ParseInLocation("20060102", day, s.loc)
		if err != nil {
			continue
		}
		starts[day] = d
		if next := d.AddDate(0, 0, 1); next.After(last) {
			last = next
		}
	}
	if len(starts) > 0 {
		var keys []int64
		_ = s.walk(last, func(occ time.Time) bool {
			if d, ok := starts[occ.In(s.loc).Format("20060102")]; ok && occ.After(d) {
				keys = append(keys, s.key(occ))
			}
			return true
		})
		for _, key := range keys {
			addCancelled(key)
		}
	}
	for key, o := range s.overrides {
		rid := s.recurrenceID(key)
		if seen[rid] {
			continue
		}
		seen[rid] = true
		if o.cancelled {
			cancelled = append(cancelled, rid)
		} else {
			overridden = append(overridden, rid)
		}
	}
	sort.Strings(cancelled)
	sort.Strings(overridden)
	return cancelled, overridden
}

// Occurrence returns the occurrence named by rid twice: plain as the rule
// alone makes it (nil when rid is not a slot of the rule), and effective as the
// series shows it, with its override applied (nil when it is excluded or
// cancelled, or not an occurrence at all). Unlike FindOccurrence, the
// effective occurrence of an override that lists ATTENDEEs has that list in
// place of the master's (RFC 5545) and carries the larger of the series' and
// the override's SEQUENCE. FindOccurrence is left as it is: whose REPLY is
// accepted and what views show are decided from the master's list.
func (sr *Series) Occurrence(rid string) (plain, effective *bongov1.Event) {
	s := sr.set
	t, ok := s.parseRecurrenceID(rid)
	if !ok {
		return nil, nil
	}
	key := s.key(t)
	at := t.In(s.loc)
	onRule := s.onRule(at)
	if onRule {
		plain = s.instance(key, t.Unix(), t.Unix()+s.duration)
	}
	if o, ok := s.overrides[key]; ok {
		if o.cancelled {
			return plain, nil
		}
		effective = s.overrideInstance(key, o)
		if len(o.attendees) > 0 {
			effective.Attendees = o.attendees
		}
		effective.Sequence = max(effective.Sequence, icalevent.ClampSequence(o.sequence))
		return plain, effective
	}
	if onRule && !s.excluded(at) {
		effective = s.instance(key, t.Unix(), t.Unix()+s.duration)
	}
	return plain, effective
}
