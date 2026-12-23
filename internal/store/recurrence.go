package store

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/emersion/go-ical"
	"github.com/teambition/rrule-go"
	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/icalevent"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// Recurrence expansion is the one place that turns a stored series into
// occurrences, and every view, free/busy and the reminder loop read it through
// ListByDateRange. It follows RFC 5545:
//
//   - the rule is evaluated in the event's TZID, so a 09:00 local series stays
//     at 09:00 across DST changes; an all-day series is evaluated in UTC;
//   - EXDATE and RECURRENCE-ID are matched to instances by instant, never by
//     the UTC date string;
//   - a RECURRENCE-ID override replaces its instance (title, place and times)
//     and is listed where it now falls; an override with STATUS:CANCELLED only
//     removes the instance.
//
// Limitations, deliberately not handled: RDATE, and RECURRENCE-ID with
// RANGE=THISANDFUTURE (the override applies to its own instance only).
//
// Expanded instances keep the series guid; RecurrenceId names the occurrence.
//
// Limits. The rule of a stored series is whatever its writer sent, and the
// library that evaluates it (rrule-go) puts no bound on the work a rule asks
// for: it walks every rule from DTSTART, steps on to the year 9999 inside one
// call when a rule has no further occurrence, never returns from some rules,
// and indexes past its year tables on others. The reminder workers expand
// every user's series each minute, so one stored rule must not be able to
// cost more than a bounded amount:
//
//   - newRecurrenceSetFor refuses a rule over the size limits below, and for
//     a DAILY or finer rule one that can never recur (fineRule). It applies
//     the day-level parts of such a rule itself (dayFilter), so the library
//     yields at every step of it and a walk can be stopped;
//   - every reader of a set goes through a cursor (walk, onRule), which
//     gives up after seriesWalkCap slots from DTSTART and turns a panic of
//     the library into an error;
//   - instances gives up when what it has copied passes instanceCloneCap,
//     and no longer copies the ical_raw of the series for each instance only
//     to drop it.
//
// What no count bounds is a YEARLY, MONTHLY or WEEKLY rule whose parts never
// agree: the library steps it to the year 9999 in one call, as it always
// has. The size limits bound what each step costs and so the whole walk, to
// some hundreds of milliseconds for the worst rule they admit.
//
// Every refusal wraps ErrRecurrenceLimit. A series over a limit is treated
// like one whose rule does not parse: it has no occurrences to find, and
// ListByDateRange shows its base occurrence only.

// ErrRecurrenceLimit marks a series the expander will not walk: its rule is
// over a limit, never recurs, or failed inside the rule library.
var ErrRecurrenceLimit = errors.New("recurrence rule is over the expander's limits")

const (
	// maxRuleLen bounds the rule text that is parsed at all. Rules written by
	// calendar clients are well under 200 bytes.
	maxRuleLen = 1024
	// maxRuleValues bounds the values a rule lists over all its BY parts and
	// maxSetPositions those of BYSETPOS: the library scans the lists for
	// every day it considers, and BYSETPOS once more for each of its values.
	maxRuleValues   = 64
	maxSetPositions = 8
	// maxTimesOfDay bounds BYHOUR x BYMINUTE x BYSECOND, the times of day
	// the library lays out in full for each day of a step.
	maxTimesOfDay = 24 * 60
	// maxRuleInterval keeps the library's stepping arithmetic from
	// overflowing.
	maxRuleInterval = math.MaxInt32
	// seriesWalkCap bounds the slots one reader walks from DTSTART, so a rule
	// that recurs every second ends the walk instead of spinning. A slot of
	// an HOURLY or finer rule with BYHOUR, BYMINUTE or BYSECOND parts counts
	// for the steps the library takes to reach it (recurrenceSet.stepCost).
	seriesWalkCap = 200000
	// instanceCloneCap bounds what one expansion copies, in units of about
	// 128 bytes: an instance counts instanceCost and one more for each
	// attendee copied with it; an occurrence of a task counts instanceCost
	// twice, for the instance and the task made from it, and one more for
	// each cloneUnitBytes of the stored object that task carries. A daily
	// series with the largest stored attendee list fits for two years, the
	// horizon of a resource booking.
	instanceCloneCap = 200000
	instanceCost     = 4
	cloneUnitBytes   = 128
)

// overLimit builds the error of a refused series.
func overLimit(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRecurrenceLimit, fmt.Sprintf(format, args...))
}

// recurrenceIDRe is the form of an occurrence identifier: a UTC date-time, or
// a date for an all-day series.
var recurrenceIDRe = regexp.MustCompile(`^(\d{8}T\d{6}Z|\d{8})$`)

// override is a RECURRENCE-ID VEVENT of the stored iCalendar.
type override struct {
	cancelled   bool
	start, end  int64
	allDay      bool
	hasEnd      bool
	title       *string
	description *string
	location    *string
	// partstats maps a normalised attendee address to the PARTSTAT the
	// override's ATTENDEE lines carry, so an answer to one occurrence reaches
	// the expanded instance.
	partstats map[string]string
	// attendees is the override's own ATTENDEE list and sequence its own
	// SEQUENCE. Only Series reads them; the expansion keeps the master's list.
	attendees []*bongov1.Attendee
	sequence  int
}

type recurrenceSet struct {
	event      *bongov1.Event
	rule       *rrule.RRule
	loc        *time.Location
	allDay     bool
	duration   int64
	exInstants map[int64]bool
	exDays     map[string]bool // "20060102" in loc, from date-only EXDATEs on a timed series
	overrides  map[int64]*override
	// todo marks a series built from a VTODO (see todoSet): ical_raw is read
	// for VTODO components, and an override with STATUS:COMPLETED drops its
	// occurrence like a cancelled one.
	todo bool
	// dueAnchor is set when the series has no DTSTART and recurs on DUE.
	dueAnchor bool
	// bounded says the rule has an UNTIL or a COUNT.
	bounded bool
	// days and count are set for a DAILY or finer rule with day-level parts:
	// rule is then built without them and without COUNT, and the cursor
	// applies both (see dayFilter).
	days  *dayFilter
	count int
	// stepCost is what one slot of the rule costs a walk (seriesWalkCap).
	stepCost int
	// lookup is the walk onRule continues from one call to the next, and
	// looked the slots it has passed.
	lookup *cursor
	looked map[int64]bool
	// cloneCost is what one instance costs an expansion (instanceCloneCap).
	cloneCost int
	// master is the series without ical_raw and exdates, which no instance
	// carries; instance copies it. It is made on first use.
	master *bongov1.Event
}

// newRecurrenceSet prepares the expansion of a recurring event.
func newRecurrenceSet(event *bongov1.Event) (*recurrenceSet, error) {
	return newRecurrenceSetFor(event, false, false)
}

// newRecurrenceSetFor is newRecurrenceSet for an event or, with todo set, the
// shim of a VTODO (see todoSet); dueAnchor says the series recurs on DUE.
func newRecurrenceSetFor(event *bongov1.Event, todo, dueAnchor bool) (*recurrenceSet, error) {
	if len(event.Rrule) > maxRuleLen {
		return nil, overLimit("the rule is %d bytes long, the expander takes %d", len(event.Rrule), maxRuleLen)
	}
	opt, err := rrule.StrToROption(event.Rrule)
	if err != nil {
		return nil, fmt.Errorf("parsing rrule %q: %w", event.Rrule, err)
	}
	s := &recurrenceSet{
		event:      event,
		loc:        time.UTC,
		allDay:     event.AllDay,
		duration:   event.EndTime - event.StartTime,
		exInstants: map[int64]bool{},
		exDays:     map[string]bool{},
		overrides:  map[int64]*override{},
		todo:       todo,
		dueAnchor:  dueAnchor,
		bounded:    !opt.Until.IsZero() || opt.Count != 0,
		stepCost:   1,
		cloneCost:  instanceCost + len(event.Attendees),
	}
	// An all-day series is a run of dates and takes no zone. A name that does
	// not load (a client's custom TZID) falls back to UTC; icalevent.Zone logs
	// it once. A Windows name such as "W. Europe Standard Time" loads through
	// Zone's CLDR table.
	if !event.AllDay {
		s.loc = icalevent.ZoneOrUTC(event.Timezone)
	}
	opt.Dtstart = time.Unix(event.StartTime, 0).In(s.loc)
	if err := checkRuleSize(opt); err != nil {
		return nil, err
	}
	s.rule, err = rrule.NewRRule(*opt)
	if err != nil {
		return nil, fmt.Errorf("creating rrule: %w", err)
	}
	if opt.Freq >= rrule.DAILY {
		if err := s.fineRule(opt); err != nil {
			return nil, err
		}
	}

	for _, ex := range event.Exdates {
		s.addExclusion(ex, "")
	}
	s.readIcal(event.IcalRaw)
	return s, nil
}

// checkRuleSize refuses a parsed rule the library would spend unbounded
// memory or time on whatever its occurrences are. It runs before the library
// builds the rule, which lays out the times of day at once.
func checkRuleSize(opt *rrule.ROption) error {
	// An iCalendar date has a four-digit year. A start before the year 0
	// would set the library walking the years up to it.
	if opt.Dtstart.Year() < 0 {
		return overLimit("the series starts before the year 0")
	}
	if opt.Interval > maxRuleInterval {
		return overLimit("INTERVAL is %d, the expander takes %d", opt.Interval, maxRuleInterval)
	}
	values := len(opt.Bysetpos) + len(opt.Bymonth) + len(opt.Bymonthday) + len(opt.Byyearday) +
		len(opt.Byweekno) + len(opt.Byweekday) + len(opt.Byhour) + len(opt.Byminute) +
		len(opt.Bysecond) + len(opt.Byeaster)
	if values > maxRuleValues {
		return overLimit("the rule lists %d values in its BY parts, the expander takes %d", values, maxRuleValues)
	}
	if n := len(opt.Bysetpos); n > maxSetPositions {
		return overLimit("BYSETPOS lists %d values, the expander takes %d", n, maxSetPositions)
	}
	if n := timesPerStep(opt); n > maxTimesOfDay {
		return overLimit("BYHOUR, BYMINUTE and BYSECOND make %d times, the expander takes %d", n, maxTimesOfDay)
	}
	return nil
}

// timesPerStep is the number of times of day the library lays out for one
// step of the rule: the product of the BYHOUR, BYMINUTE and BYSECOND lists
// that expand at its frequency, each counting one when it is absent.
func timesPerStep(opt *rrule.ROption) int {
	n := func(list []int) int { return max(1, len(list)) }
	switch {
	case opt.Freq < rrule.HOURLY:
		return n(opt.Byhour) * n(opt.Byminute) * n(opt.Bysecond)
	case opt.Freq == rrule.HOURLY:
		return n(opt.Byminute) * n(opt.Bysecond)
	case opt.Freq == rrule.MINUTELY:
		return n(opt.Bysecond)
	}
	return 1
}

// fineRule prepares a DAILY or finer rule, which the library steps a day, an
// hour, a minute or a second at a time. Such a rule is taken only when every
// step of it yields an occurrence, so that walk sees each step and can stop:
//
//   - BYWEEKNO and BYEASTER are refused. Both only ever filter such a rule,
//     the library would apply them, and dayFilter does not model them. RFC
//     5545 allows BYWEEKNO on a YEARLY rule only and has no BYEASTER.
//   - BYSETPOS must name one of the times of a step, or no step yields.
//   - The clock of an HOURLY or finer rule must reach a time its BYHOUR,
//     BYMINUTE and BYSECOND parts let through. The library steps the clock in
//     a loop that only such a time ends.
//   - The day-level parts go to dayFilter, and the rule is built again
//     without them.
//
// opt has passed the library's own bounds check.
func (s *recurrenceSet) fineRule(opt *rrule.ROption) error {
	if len(opt.Byweekno) > 0 || len(opt.Byeaster) > 0 {
		return overLimit("BYWEEKNO and BYEASTER are not taken on a %v rule", opt.Freq)
	}
	if len(opt.Bysetpos) > 0 {
		times, named := timesPerStep(opt), false
		for _, pos := range opt.Bysetpos {
			named = named || (pos >= -times && pos <= times)
		}
		if !named {
			return overLimit("the rule never recurs: BYSETPOS names none of the %d times of a step", times)
		}
	}
	if opt.Freq > rrule.DAILY && len(opt.Byhour)+len(opt.Byminute)+len(opt.Bysecond) > 0 {
		steps, hits := clockCycle(opt)
		if hits == 0 {
			return overLimit("the rule never recurs: INTERVAL steps from DTSTART reach no time its BYHOUR, BYMINUTE and BYSECOND parts allow")
		}
		s.stepCost = (steps + hits - 1) / hits
	}
	if len(opt.Bymonth)+len(opt.Bymonthday)+len(opt.Byyearday)+len(opt.Byweekday) == 0 {
		return nil
	}
	s.days = newDayFilter(opt)
	s.count = max(opt.Count, 0)
	plain := *opt
	plain.Bymonth, plain.Bymonthday, plain.Byyearday, plain.Byweekday, plain.Count = nil, nil, nil, nil, 0
	rule, err := rrule.NewRRule(plain)
	if err != nil {
		return fmt.Errorf("creating rrule: %w", err)
	}
	s.rule = rule
	return nil
}

// clockCycle steps the clock of an HOURLY or finer rule as the library does,
// INTERVAL at a time from DTSTART and modulo one day, until it is back where
// it started: at most 24, 1440 or 86400 steps. It returns the number of steps
// in that cycle and how many of them land on a time the library lets through
// at this frequency. BYMINUTE on an HOURLY rule and BYSECOND on an HOURLY or
// MINUTELY one expand a step and are not tested.
func clockCycle(opt *rrule.ROption) (steps, hits int) {
	const day = 24 * 60 * 60
	unit := 1
	switch opt.Freq {
	case rrule.HOURLY:
		unit = 60 * 60
	case rrule.MINUTELY:
		unit = 60
	}
	var hours [24]bool
	var minutes, seconds [60]bool
	mark := func(ok []bool, list []int, tested bool) {
		for i := range ok {
			ok[i] = !tested || len(list) == 0
		}
		if tested {
			for _, v := range list {
				ok[v] = true
			}
		}
	}
	mark(hours[:], opt.Byhour, true)
	mark(minutes[:], opt.Byminute, opt.Freq >= rrule.MINUTELY)
	mark(seconds[:], opt.Bysecond, opt.Freq >= rrule.SECONDLY)

	h, m, sec := opt.Dtstart.Clock()
	start := h*3600 + m*60 + sec
	step := max(opt.Interval, 1) % day * unit % day
	for c := start; ; {
		c = (c + step) % day
		steps++
		if hours[c/3600] && minutes[c/60%60] && seconds[c%60] {
			hits++
		}
		if c == start {
			return steps, hits
		}
	}
}

// dayFilter holds the day-level parts of a DAILY or finer rule: BYMONTH,
// BYMONTHDAY, BYYEARDAY and BYDAY. At these frequencies each of them only
// lets a day through or not. The library tests them a day at a time and
// yields nothing until a day passes, so a rule whose parts never or seldom
// agree (BYMONTH=2;BYMONTHDAY=30) keeps it stepping to the year 9999 inside
// one call. The set therefore hands the library the rule without these parts
// and without COUNT, and walk applies them to each occurrence: the same days
// pass, in the same order, and COUNT counts the ones that do.
type dayFilter struct {
	months, monthDays, yearDays, weekdays []int
}

func newDayFilter(opt *rrule.ROption) *dayFilter {
	f := &dayFilter{months: opt.Bymonth, monthDays: opt.Bymonthday, yearDays: opt.Byyearday}
	// At these frequencies the library reads a BYDAY ordinal (2MO) as the
	// plain weekday.
	for i := range opt.Byweekday {
		f.weekdays = append(f.weekdays, opt.Byweekday[i].Day())
	}
	return f
}

// pass reports whether the day of occ, in the zone of the series, passes
// every part. A negative BYMONTHDAY or BYYEARDAY counts from the end of the
// month or year.
func (f *dayFilter) pass(occ time.Time) bool {
	year, month, day := occ.Date()
	if len(f.months) > 0 && !slices.Contains(f.months, int(month)) {
		return false
	}
	// The library numbers weekdays from Monday.
	if len(f.weekdays) > 0 && !slices.Contains(f.weekdays, (int(occ.Weekday())+6)%7) {
		return false
	}
	if len(f.monthDays) > 0 {
		last := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
		if !slices.Contains(f.monthDays, day) && !slices.Contains(f.monthDays, day-last-1) {
			return false
		}
	}
	if len(f.yearDays) > 0 {
		yearDay := occ.YearDay()
		last := time.Date(year, time.December, 31, 0, 0, 0, 0, time.UTC).YearDay()
		if !slices.Contains(f.yearDays, yearDay) && !slices.Contains(f.yearDays, yearDay-last-1) {
			return false
		}
	}
	return true
}

// cursor steps through the slots of a set's rule, in order from DTSTART. It
// is the only caller of the library's iterator, and so what bounds every
// reader of a set: it gives up with ErrRecurrenceLimit once the slots it has
// pulled pass seriesWalkCap, and when the library panics, which it does on
// BYEASTER offsets and BYDAY ordinals that index past its year tables.
type cursor struct {
	s    *recurrenceSet
	next rrule.Next
	// spent is the cost of the slots pulled (recurrenceSet.stepCost), and
	// counted the slots passed on, for a COUNT the set applies itself.
	spent, counted int
	// held is a slot pulled from the library and not passed on yet.
	held    time.Time
	holding bool
	// done says the walk is over, and err that it gave up.
	done bool
	err  error
}

// step returns the next slot of the rule that is not after until (the zero
// time for no end). It reports false when there is none: at the end of the
// rule, at until, and with an error when the walk gave up.
func (c *cursor) step(until time.Time) (time.Time, bool, error) {
	for !c.done {
		if !c.holding {
			c.pull()
			continue
		}
		// until is tested before the day filter, so a walk ends at until
		// whatever the filter lets through.
		if !until.IsZero() && c.held.After(until) {
			return time.Time{}, false, nil
		}
		c.holding = false
		if c.s.days != nil && !c.s.days.pass(c.held) {
			continue
		}
		// count is zero unless the set applies COUNT itself.
		if c.counted++; c.counted == c.s.count {
			c.done = true
		}
		return c.held, true, nil
	}
	return time.Time{}, false, c.err
}

// pull takes the next slot from the library into held, or ends the walk.
// Only the library runs under the recover.
func (c *cursor) pull() {
	defer func() {
		if r := recover(); r != nil {
			c.done, c.err = true, overLimit("the rule library failed on the rule: %v", r)
		}
	}()
	if c.next == nil {
		c.next = c.s.rule.Iterator()
	}
	occ, ok := c.next()
	switch {
	case !ok:
		c.done = true
	case c.spent+c.s.stepCost > seriesWalkCap:
		c.done, c.err = true, overLimit("more than %d slots from the start of the series", seriesWalkCap)
	default:
		c.spent += c.s.stepCost
		c.held, c.holding = occ, true
	}
}

// walk calls visit for each occurrence of the rule, in order from DTSTART. It
// stops when visit returns false, when the rule ends, and at the first slot
// after until (the zero time for a walk with no end of its own). A caller
// that gets an error has seen only part of the series.
func (s *recurrenceSet) walk(until time.Time, visit func(occ time.Time) bool) error {
	c := &cursor{s: s}
	for {
		occ, ok, err := c.step(until)
		if !ok {
			return err
		}
		if !visit(occ) {
			return nil
		}
	}
}

// onRule reports whether the rule has an occurrence at t. The slots it walks
// to find out stay in the set, so the lookups of one set (Series looks up
// each exception of a stored series) walk the rule once between them. A slot
// the walk does not reach answers false.
func (s *recurrenceSet) onRule(t time.Time) bool {
	if s.lookup == nil {
		s.lookup, s.looked = &cursor{s: s}, map[int64]bool{}
	}
	for {
		occ, ok, _ := s.lookup.step(t)
		if !ok {
			return s.looked[t.Unix()]
		}
		s.looked[occ.Unix()] = true
	}
}

// containsFold reports whether b holds sub, ignoring ASCII case, without
// allocating. Property names are case-insensitive in iCalendar.
func containsFold(b []byte, sub string) bool {
	needle := []byte(sub)
	n := len(needle)
	for i := 0; i+n <= len(b); i++ {
		if bytes.EqualFold(b[i:i+n], needle) {
			return true
		}
	}
	return false
}

// readIcal collects EXDATEs and RECURRENCE-ID overrides from ical_raw. The
// reminder loop expands every user's series each minute, so a stored object
// with neither property is not decoded at all.
func (s *recurrenceSet) readIcal(raw []byte) {
	if len(raw) == 0 || (!containsFold(raw, "EXDATE") && !containsFold(raw, "RECURRENCE-ID")) {
		return
	}
	cal, err := ical.NewDecoder(bytes.NewReader(raw)).Decode()
	if err != nil {
		return
	}
	name, master := ical.CompEvent, (*ical.Component)(nil)
	if s.todo {
		name, master = ical.CompToDo, icalevent.TodoMaster(cal)
	} else {
		master, _ = icalevent.Master(cal)
	}
	for _, c := range cal.Children {
		if c.Name != name {
			continue
		}
		if c == master {
			for _, p := range c.Props[ical.PropExceptionDates] {
				for _, v := range strings.Split(p.Value, ",") {
					s.addExclusion(strings.TrimSpace(v), p.Params.Get(ical.PropTimezoneID))
				}
			}
			continue
		}
		rid := c.Props.Get(ical.PropRecurrenceID)
		if rid == nil {
			continue
		}
		at, _, ok := s.parseTime(rid)
		if !ok {
			continue
		}
		s.overrides[s.key(at)] = s.parseOverride(c, s.key(at))
	}
}

// addExclusion records one EXDATE value. tzid is its TZID parameter, if any.
func (s *recurrenceSet) addExclusion(v, tzid string) {
	if v == "" {
		return
	}
	loc := s.loc
	if l, ok := icalevent.Zone(tzid); ok {
		loc = l
	}
	t, dateOnly, ok := icalevent.ParseExdate(v, loc)
	if !ok {
		return
	}
	switch {
	case dateOnly && s.allDay:
		s.exInstants[time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Unix()] = true
	case dateOnly:
		s.exDays[t.Format("20060102")] = true
	default:
		s.exInstants[t.Unix()] = true
	}
}

// parseTime reads a DATE or DATE-TIME property, honouring a trailing Z and the
// TZID parameter and defaulting to the series zone.
func (s *recurrenceSet) parseTime(p *ical.Prop) (t time.Time, dateOnly, ok bool) {
	loc := s.loc
	switch {
	case strings.EqualFold(p.Params.Get("VALUE"), "DATE") || len(p.Value) == len("20060102"):
		t, err := time.ParseInLocation("20060102", p.Value, time.UTC)
		if err != nil {
			return time.Time{}, false, false
		}
		if !s.allDay {
			t = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
		}
		return t, true, true
	case strings.HasSuffix(p.Value, "Z"):
		t, err := time.ParseInLocation("20060102T150405Z", p.Value, time.UTC)
		return t, false, err == nil
	}
	if l, found := icalevent.Zone(p.Params.Get(ical.PropTimezoneID)); found {
		loc = l
	}
	t, err := time.ParseInLocation("20060102T150405", p.Value, loc)
	return t, false, err == nil
}

// key is the identity of an instance: its start instant, or for an all-day
// series the UTC midnight of its date.
func (s *recurrenceSet) key(t time.Time) int64 {
	if s.allDay {
		u := t.UTC()
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC).Unix()
	}
	return t.Unix()
}

// parseOverride reads one RECURRENCE-ID component; slot is the key of the
// instance it replaces.
func (s *recurrenceSet) parseOverride(c *ical.Component, slot int64) *override {
	o := &override{}
	if st := c.Props.Get(ical.PropStatus); st != nil {
		v := strings.TrimSpace(st.Value)
		// Clients write COMPLETED on a VTODO override when one occurrence is
		// ticked off; it leaves the open views.
		if strings.EqualFold(v, "CANCELLED") || (s.todo && strings.EqualFold(v, "COMPLETED")) {
			o.cancelled = true
			return o
		}
	}
	o.attendees = icalevent.ParseAttendees(c.Props)
	o.sequence = icalevent.Sequence(c.Props)
	o.start, o.end = s.event.StartTime, s.event.EndTime
	if s.todo {
		// An override without a date stays in its own slot.
		o.start = slot
		o.end = slot + s.duration
	}
	o.allDay = s.allDay
	if p := c.Props.Get(ical.PropDateTimeStart); p != nil {
		if t, dateOnly, ok := s.parseTime(p); ok {
			o.start, o.allDay = t.Unix(), dateOnly
			o.end = o.start + s.duration
		}
	}
	if p := c.Props.Get(ical.PropDue); s.todo && p != nil {
		if t, dateOnly, ok := s.parseTime(p); ok {
			if s.dueAnchor {
				o.start, o.allDay = t.Unix(), dateOnly
				o.end = o.start
			}
			o.end, o.hasEnd = t.Unix(), true
		}
	} else if p := c.Props.Get(ical.PropDateTimeEnd); p != nil {
		if t, _, ok := s.parseTime(p); ok {
			o.end, o.hasEnd = t.Unix(), true
		}
	} else if p := c.Props.Get(ical.PropDuration); p != nil {
		if d, err := p.Duration(); err == nil {
			o.end, o.hasEnd = o.start+int64(d/time.Second), true
		}
	}
	text := func(name string) *string {
		if c.Props.Get(name) == nil {
			return nil
		}
		v, err := c.Props.Text(name)
		if err != nil {
			return nil
		}
		return &v
	}
	for _, a := range c.Props.Values(ical.PropAttendee) {
		ps := a.Params.Get(ical.ParamParticipationStatus)
		addr := strings.TrimSpace(a.Value)
		if len(addr) >= 7 && strings.EqualFold(addr[:7], "mailto:") {
			addr = addr[7:]
		}
		addr = NormaliseAddress(addr)
		if ps == "" || addr == "" {
			continue
		}
		if o.partstats == nil {
			o.partstats = map[string]string{}
		}
		o.partstats[addr] = strings.ToUpper(ps)
	}
	o.title = text(ical.PropSummary)
	o.description = text(ical.PropDescription)
	o.location = text(ical.PropLocation)
	return o
}

func (s *recurrenceSet) excluded(occ time.Time) bool {
	if s.exInstants[s.key(occ)] {
		return true
	}
	return !s.allDay && len(s.exDays) > 0 && s.exDays[occ.In(s.loc).Format("20060102")]
}

// recurrenceID formats the identifier of the occurrence whose slot is key.
func (s *recurrenceSet) recurrenceID(key int64) string {
	t := time.Unix(key, 0).UTC()
	if s.allDay {
		return t.Format("20060102")
	}
	return t.Format("20060102T150405Z")
}

func (s *recurrenceSet) instance(key, start, end int64) *bongov1.Event {
	// Clone so every field of the master (organiser, attendees, sequence,
	// status and any added later) reaches the instance; then take the
	// occurrence's own times and identity. An instance carries neither the
	// stored object nor the EXDATE list, so the master is copied without
	// them once for the set, and that copy for each instance.
	if s.master == nil {
		s.master = proto.Clone(s.event).(*bongov1.Event)
		s.master.IcalRaw, s.master.Exdates = nil, nil
	}
	inst := proto.Clone(s.master).(*bongov1.Event)
	inst.StartTime = start
	inst.EndTime = end
	inst.RecurrenceId = s.recurrenceID(key)
	return inst
}

// overrideEnd is the end of an override: its own, or its start plus the
// duration of the series.
func (s *recurrenceSet) overrideEnd(o *override) int64 {
	if o.hasEnd {
		return o.end
	}
	return o.start + s.duration
}

func (s *recurrenceSet) overrideInstance(key int64, o *override) *bongov1.Event {
	inst := s.instance(key, o.start, s.overrideEnd(o))
	inst.AllDay = o.allDay
	if o.title != nil {
		inst.Title = *o.title
	}
	if o.description != nil {
		inst.Description = *o.description
	}
	if o.location != nil {
		inst.Location = *o.location
	}
	// The master's attendees carry the series answer; an override that holds
	// its own PARTSTAT for an attendee replaces it for this occurrence only.
	for _, a := range inst.Attendees {
		if ps, ok := o.partstats[NormaliseAddress(a.Address)]; ok {
			a.Partstat = ps
		}
	}
	return inst
}

// instances lists the occurrences that overlap [rangeStart, rangeEnd). It
// fails when the walk does (walk) and when the instances to copy pass
// instanceCloneCap; nothing is returned then.
func (s *recurrenceSet) instances(rangeStart, rangeEnd int64) ([]*bongov1.Event, error) {
	var out []*bongov1.Event
	room := instanceCloneCap
	err := s.walk(time.Unix(rangeEnd, 0), func(occ time.Time) bool {
		start := occ.Unix()
		end := start + s.duration
		if start >= rangeEnd || end <= rangeStart {
			return true
		}
		key := s.key(occ)
		if s.excluded(occ) {
			return true
		}
		// The original slot stays empty whether or not the override lands in
		// range; overrides are placed below by their own times.
		if _, moved := s.overrides[key]; moved {
			return true
		}
		if room -= s.cloneCost; room < 0 {
			return false
		}
		out = append(out, s.instance(key, start, end))
		return true
	})
	if err != nil {
		return nil, err
	}
	for key, o := range s.overrides {
		if o.cancelled || o.start >= rangeEnd || s.overrideEnd(o) <= rangeStart {
			continue
		}
		if room -= s.cloneCost; room < 0 {
			break
		}
		out = append(out, s.overrideInstance(key, o))
	}
	if room < 0 {
		return nil, overLimit("the range holds more instances than one expansion copies")
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].StartTime != out[j].StartTime {
			return out[i].StartTime < out[j].StartTime
		}
		return out[i].RecurrenceId < out[j].RecurrenceId
	})
	return out, nil
}

// find returns the occurrence named by a RECURRENCE-ID value, or false when
// the series has no such occurrence (not on the rule, excluded or cancelled).
func (s *recurrenceSet) find(rid string) (*bongov1.Event, bool) {
	t, ok := s.parseRecurrenceID(rid)
	if !ok {
		return nil, false
	}
	key := s.key(t)
	if o, ok := s.overrides[key]; ok {
		if o.cancelled {
			return nil, false
		}
		return s.overrideInstance(key, o), true
	}
	at := t.In(s.loc)
	if s.excluded(at) || !s.onRule(at) {
		return nil, false
	}
	return s.instance(key, t.Unix(), t.Unix()+s.duration), true
}

// parseRecurrenceID reads a canonical RECURRENCE-ID value: a UTC date-time for
// a timed series, a date for an all-day one.
func (s *recurrenceSet) parseRecurrenceID(rid string) (time.Time, bool) {
	if !recurrenceIDRe.MatchString(rid) {
		return time.Time{}, false
	}
	if len(rid) == len("20060102") {
		if !s.allDay {
			return time.Time{}, false
		}
		d, err := time.ParseInLocation("20060102", rid, time.UTC)
		return d, err == nil
	}
	if s.allDay {
		return time.Time{}, false
	}
	d, err := time.ParseInLocation("20060102T150405Z", rid, time.UTC)
	return d, err == nil
}

// ExpandRecurrence generates the occurrences of a recurring event that
// overlap [rangeStart, rangeEnd). An event without a rule is returned as is.
// Instances keep the series guid and carry their RECURRENCE-ID in
// RecurrenceId. A series over the expander's limits (see the top of this
// file) fails with an error that wraps ErrRecurrenceLimit.
func ExpandRecurrence(event *bongov1.Event, rangeStart, rangeEnd int64) ([]*bongov1.Event, error) {
	if event.Rrule == "" {
		return []*bongov1.Event{event}, nil
	}
	s, err := newRecurrenceSet(event)
	if err != nil {
		return nil, err
	}
	return s.instances(rangeStart, rangeEnd)
}

// FindOccurrence returns the occurrence of a recurring event identified by
// rid (its RECURRENCE-ID: "20300513T090000Z", or "20300513" for an all-day
// series). It reports false for a value that is not an occurrence of the
// series, so a caller can refuse anything else.
func FindOccurrence(event *bongov1.Event, rid string) (*bongov1.Event, bool) {
	if event.Rrule == "" {
		return nil, false
	}
	s, err := newRecurrenceSet(event)
	if err != nil {
		return nil, false
	}
	return s.find(rid)
}

// SeriesEndsBy reports whether a recurring event is bounded (UNTIL or COUNT)
// and nothing of it ends after t. It answers false on any doubt: no rule, an
// open-ended rule, a rule that does not parse or is over the expander's
// limits, or an override that is not cancelled and ends after t. EXDATEs are
// ignored, which errs towards "not past".
func SeriesEndsBy(event *bongov1.Event, t time.Time) bool {
	if event == nil || event.Rrule == "" {
		return false
	}
	s, err := newRecurrenceSet(event)
	if err != nil || !s.bounded {
		return false
	}
	after, later := t.Add(-time.Duration(s.duration)*time.Second), false
	err = s.walk(time.Time{}, func(occ time.Time) bool {
		later = occ.After(after)
		return !later
	})
	if err != nil || later {
		return false
	}
	for _, o := range s.overrides {
		if o.cancelled {
			continue
		}
		end := o.end
		if !o.hasEnd {
			end = o.start + s.duration
		}
		if end > t.Unix() {
			return false
		}
	}
	return true
}

// EventEntirelyPast reports whether nothing of event ends after now: a single
// event or an expanded occurrence whose end (its start when it has none) is
// before now, or a bounded series by SeriesEndsBy. An open-ended series never
// is, and nor is a nil event.
//
// All-day events are stored as UTC-midnight dates with an exclusive end, so
// they are judged by the wall clock of loc (nil means UTC): one dated
// yesterday in loc is past from local midnight. Timed events are instants and
// ignore loc. RDATE is not modelled (see the top of this file) and is not
// looked at.
func EventEntirelyPast(event *bongov1.Event, now time.Time, loc *time.Location) bool {
	if event == nil {
		return false
	}
	if !event.AllDay {
		// An expanded occurrence keeps the master's RRULE but is one slot.
		if event.Rrule != "" && event.RecurrenceId == "" {
			return SeriesEndsBy(event, now)
		}
		return max(event.EndTime, event.StartTime) < now.Unix()
	}
	if loc == nil {
		loc = time.UTC
	}
	w := now.In(loc)
	floating := time.Date(w.Year(), w.Month(), w.Day(), w.Hour(), w.Minute(), w.Second(), 0, time.UTC)
	if event.Rrule != "" && event.RecurrenceId == "" {
		return SeriesEndsBy(event, floating)
	}
	end := event.EndTime
	if end <= event.StartTime {
		end = event.StartTime + 86400
	}
	// The end is exclusive: the event is past at the midnight that ends it.
	return end <= floating.Unix()
}

// todoSet holds a recurring VTODO as a recurrence set. The set expands a
// shim Event whose times are the task's anchor (DTSTART, else DUE) and whose
// duration is DUE minus the anchor; mapBack turns an instance into a Task.
type todoSet struct {
	*recurrenceSet
	task   *bongov1.Task
	hasDue bool
}

// newTodoSet returns nil for a task that does not recur, has no usable
// anchor, or whose rule does not parse or is over the expander's limits.
func newTodoSet(task *bongov1.Task) *todoSet {
	if task == nil || len(task.IcalRaw) == 0 || !containsFold(task.IcalRaw, "RRULE") {
		return nil
	}
	cal, err := ical.NewDecoder(bytes.NewReader(task.IcalRaw)).Decode()
	if err != nil {
		return nil
	}
	m := icalevent.TodoMaster(cal)
	if m == nil {
		return nil
	}
	rr := m.Props.Get(ical.PropRecurrenceRule)
	if rr == nil {
		return nil
	}
	dtstart, due := m.Props.Get(ical.PropDateTimeStart), m.Props.Get(ical.PropDue)
	anchor := dtstart
	if anchor == nil {
		anchor = due
	}
	if anchor == nil {
		return nil
	}
	at, dateOnly, ok := icalevent.PropInstant(anchor, time.UTC)
	if !ok {
		return nil
	}
	ev := &bongov1.Event{
		Guid: task.Guid, CalendarId: task.CalendarId, Title: task.Summary,
		Description: task.Description,
		StartTime:   at.Unix(), EndTime: at.Unix(),
		AllDay: dateOnly, Rrule: strings.TrimSpace(rr.Value),
		Timezone: anchor.Params.Get(ical.PropTimezoneID),
		IcalRaw:  task.IcalRaw,
	}
	hasDue := due != nil
	if hasDue && anchor != due {
		if d, _, ok := icalevent.PropInstant(due, time.UTC); ok && d.Unix() > ev.StartTime {
			ev.EndTime = d.Unix()
		}
	}
	s, err := newRecurrenceSetFor(ev, true, anchor == due)
	if err != nil {
		return nil
	}
	// mapBack copies the task, ical_raw included, for each occurrence.
	s.cloneCost += instanceCost + len(task.IcalRaw)/cloneUnitBytes
	return &todoSet{recurrenceSet: s, task: task, hasDue: hasDue}
}

// mapBack turns an instance of the shim event into a copy of the task. The
// stored task is never touched.
func (t *todoSet) mapBack(inst *bongov1.Event) *bongov1.Task {
	out := proto.Clone(t.task).(*bongov1.Task)
	out.Summary = inst.Title
	out.Description = inst.Description
	if t.hasDue {
		out.Due = inst.EndTime
	}
	if !t.dueAnchor && t.task.Start != 0 {
		out.Start = inst.StartTime
	}
	return out
}

// ExpandTodo lists the occurrences of a recurring VTODO whose due instant lies
// in [rangeStart, rangeEnd), as copies of the task with Due (and Start, when
// the task has one) moved to the occurrence and an override's SUMMARY applied.
// EXDATE, RECURRENCE-ID overrides and a COMPLETED or CANCELLED override are
// honoured. A task that does not recur is returned as is, and so is one whose
// series is over the expander's limits (see the top of this file), like one
// whose rule does not parse. RDATE and THISANDFUTURE are not handled.
func ExpandTodo(task *bongov1.Task, rangeStart, rangeEnd int64) ([]*bongov1.Task, error) {
	s := newTodoSet(task)
	if s == nil {
		return []*bongov1.Task{task}, nil
	}
	// A zero-duration instance at rangeStart would otherwise be dropped.
	insts, err := s.instances(rangeStart-1, rangeEnd)
	if err != nil {
		return []*bongov1.Task{task}, nil //nolint:nilerr // the task itself stands in for a series that cannot be walked
	}
	out := make([]*bongov1.Task, 0, len(insts))
	for _, inst := range insts {
		if inst.EndTime < rangeStart || inst.EndTime >= rangeEnd {
			continue
		}
		out = append(out, s.mapBack(inst))
	}
	return out, nil
}

// NextTodoOccurrence finds the first occurrence of a recurring VTODO whose due
// instant is not before notBefore, and reports true. When the series has none
// (it ended), it returns the last occurrence and false. It returns nil and
// false for a task that does not recur, or whose series cannot be walked
// within seriesWalkCap slots.
func NextTodoOccurrence(task *bongov1.Task, notBefore time.Time) (*bongov1.Task, bool) {
	s := newTodoSet(task)
	if s == nil {
		return nil, false
	}
	nb := notBefore.Unix()
	var next, last *bongov1.Event
	err := s.walk(time.Time{}, func(occ time.Time) bool {
		start := occ.Unix()
		end := start + s.duration
		if s.excluded(occ) {
			return true
		}
		key := s.key(occ)
		if _, moved := s.overrides[key]; moved {
			return true
		}
		if end < nb {
			last = s.instance(key, start, end)
			return true
		}
		next = s.instance(key, start, end)
		return false
	})
	if err != nil {
		return nil, false
	}
	for key, o := range s.overrides {
		if o.cancelled {
			continue
		}
		inst := s.overrideInstance(key, o)
		switch {
		case inst.EndTime >= nb && (next == nil || inst.EndTime < next.EndTime):
			next = inst
		case inst.EndTime < nb && (last == nil || inst.EndTime > last.EndTime):
			last = inst
		}
	}
	switch {
	case next != nil:
		return s.mapBack(next), true
	case last != nil:
		return s.mapBack(last), false
	}
	return nil, false
}
