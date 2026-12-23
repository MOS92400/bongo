package store

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/teambition/rrule-go"

	"github.com/bongo-project/bongo/internal/icalevent"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// The tests in this file hold the expander to its limits (see the top of
// recurrence.go): whatever the rule of a stored series says, reading the
// series costs a bounded amount of time and memory.

// limitDeadline is far above what a reader may spend on one series, with the
// race detector on. A reader that is still running then has no bound.
const limitDeadline = time.Minute

// within runs fn and fails the test when it has not returned by
// limitDeadline. fn must not call t.Fatal: it runs on its own goroutine.
func within(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(limitDeadline):
		t.Fatalf("%s did not return within %v", what, limitDeadline)
	}
}

// limitStart is a Monday at 10:00:00 UTC: an even hour, minute 0, second 0.
var limitStart = time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)

// ruleEvent is an hour-long series that starts at start.
func ruleEvent(rule string, start time.Time) *bongov1.Event {
	return &bongov1.Event{
		Guid: "series", Title: "Series", CalendarId: "default",
		StartTime: start.Unix(), EndTime: start.Add(time.Hour).Unix(), Rrule: rule,
	}
}

// ruleTask is a recurring VTODO first due at due.
func ruleTask(rule string, due time.Time, extra string) *bongov1.Task {
	raw := todoICal("BEGIN:VTODO\nUID:t-limits\nSUMMARY:Task\nDUE:" + due.UTC().Format("20060102T150405Z") +
		"\nRRULE:" + rule + extra + "\nEND:VTODO")
	return &bongov1.Task{Guid: "t-limits", CalendarId: "cal", Summary: "Task", Due: due.Unix(), IcalRaw: raw}
}

// numbers is "from,from+1,...", n values long.
func numbers(from, n int) string {
	v := make([]string, n)
	for i := range v {
		v[i] = strconv.Itoa(from + i)
	}
	return strings.Join(v, ",")
}

func attendees(n int) []*bongov1.Attendee {
	out := make([]*bongov1.Attendee, n)
	for i := range out {
		out[i] = &bongov1.Attendee{Address: fmt.Sprintf("guest%d@example.org", i), Partstat: "NEEDS-ACTION"}
	}
	return out
}

// readers is what every reader of one series answered.
type readers struct {
	expandErr, beforeErr, visibleErr error
	found, ends, opened              bool
	listed                           []*bongov1.Event
	listErr                          error
	todos                            []*bongov1.Task
	nextTodo                         *bongov1.Task
}

// readSeries takes a series with the rule through every reader of the
// expander, the listing the reminder loop and the views use included.
func readSeries(t *testing.T, es *EventStore, user, rule string, start time.Time) (r readers, task *bongov1.Task) {
	t.Helper()
	ev := ruleEvent(rule, start)
	if _, err := es.Create(user, ev); err != nil {
		t.Fatalf("Create: %v", err)
	}
	task = ruleTask(rule, start, "")
	from, to := start.Add(-time.Hour), start.AddDate(0, 0, 2)
	within(t, "reading "+rule, func() {
		_, r.expandErr = ExpandRecurrence(ev, from.Unix(), to.Unix())
		_, r.found = FindOccurrence(ev, start.Format("20060102T150405Z"))
		r.ends = SeriesEndsBy(ev, to)
		_, r.beforeErr = InstancesBefore(ev, to)
		_, r.visibleErr = VisibleInstancesBefore(ev, to)
		if sr, ok := OpenSeries(ev); ok {
			r.opened = true
			sr.Exceptions()
			if plain, effective := sr.Occurrence(start.Format("20060102T150405Z")); plain != nil || effective != nil {
				r.found = true
			}
		}
		r.listed, r.listErr = es.ListByDateRange(user, from.Unix(), to.Unix(), "")
		r.todos, _ = ExpandTodo(task, from.Unix(), to.Unix())
		r.nextTodo, _ = NextTodoOccurrence(task, start)
	})
	return r, task
}

// checkRefused asserts what a reader makes of a series the expander refuses:
// an error that wraps ErrRecurrenceLimit, no occurrence, the base occurrence
// in a listing, and the task itself for a VTODO.
func checkRefused(t *testing.T, r readers, task *bongov1.Task) {
	t.Helper()
	for name, err := range map[string]error{
		"ExpandRecurrence": r.expandErr, "InstancesBefore": r.beforeErr, "VisibleInstancesBefore": r.visibleErr,
	} {
		if !errors.Is(err, ErrRecurrenceLimit) {
			t.Errorf("%s: err = %v, want one that wraps ErrRecurrenceLimit", name, err)
		}
	}
	if r.found {
		t.Error("an occurrence was found in a refused series")
	}
	if r.ends {
		t.Error("SeriesEndsBy answered true for a series that cannot be walked")
	}
	if r.listErr != nil || len(r.listed) != 1 || r.listed[0].Title != "Series" || r.listed[0].RecurrenceId != "" {
		t.Errorf("ListByDateRange = %v, %v; want the base occurrence only", r.listed, r.listErr)
	}
	if len(r.todos) != 1 || r.todos[0] != task {
		t.Errorf("ExpandTodo = %v, want the task itself", r.todos)
	}
	if r.nextTodo != nil {
		t.Errorf("NextTodoOccurrence = %v, want none", r.nextTodo)
	}
}

// A sub-daily rule whose INTERVAL never lands the clock on one of its BYHOUR,
// BYMINUTE or BYSECOND values keeps the library in a loop that nothing ends.
// Such a rule, and one whose BYSETPOS names no time of a step, is refused
// before the library sees it.
func TestRuleThatNeverRecursIsRefused(t *testing.T) {
	es := newEventTestEnv(t)
	for i, rule := range []string{
		"FREQ=HOURLY;INTERVAL=2;BYHOUR=1",
		"FREQ=HOURLY;INTERVAL=24;BYHOUR=5",
		"FREQ=MINUTELY;INTERVAL=60;BYMINUTE=30",
		"FREQ=SECONDLY;INTERVAL=3600;BYSECOND=30",
		"FREQ=MINUTELY;INTERVAL=1440;BYHOUR=11",
		"FREQ=SECONDLY;INTERVAL=86400;BYMINUTE=1",
		"FREQ=HOURLY;BYSETPOS=2",
		"FREQ=DAILY;BYHOUR=9;BYSETPOS=-2",
	} {
		t.Run(rule, func(t *testing.T) {
			r, task := readSeries(t, es, fmt.Sprintf("u%d", i), rule, limitStart)
			checkRefused(t, r, task)
			if r.opened {
				t.Error("OpenSeries opened a series whose rule never recurs")
			}
		})
	}
}

// clockCycle walks the clock of a sub-daily rule as the library steps it: the
// states INTERVAL reaches from DTSTART (10:00:00 here), and how many of them
// the rule lets through. None means the rule never recurs.
func TestClockCycle(t *testing.T) {
	tests := []struct {
		rule        string
		steps, hits int
	}{
		{"FREQ=HOURLY;INTERVAL=2;BYHOUR=1", 12, 0},
		{"FREQ=HOURLY;INTERVAL=2;BYHOUR=12,14", 12, 2},
		{"FREQ=HOURLY;INTERVAL=24;BYHOUR=5", 1, 0},
		{"FREQ=HOURLY;INTERVAL=24;BYHOUR=10", 1, 1},
		// BYMINUTE expands an hourly step; it does not filter it.
		{"FREQ=HOURLY;BYHOUR=9;BYMINUTE=7", 24, 1},
		{"FREQ=MINUTELY;INTERVAL=60;BYMINUTE=30", 24, 0},
		{"FREQ=MINUTELY;INTERVAL=90;BYMINUTE=0,30", 16, 16},
		{"FREQ=MINUTELY;BYHOUR=9", 1440, 60},
		{"FREQ=SECONDLY;INTERVAL=3600;BYSECOND=30", 24, 0},
		{"FREQ=SECONDLY;BYHOUR=9;BYMINUTE=0;BYSECOND=0", 86400, 1},
		{"FREQ=SECONDLY;INTERVAL=2147483647;BYHOUR=3", 86400, 3600},
	}
	for _, tc := range tests {
		t.Run(tc.rule, func(t *testing.T) {
			opt, err := rrule.StrToROption(tc.rule)
			if err != nil {
				t.Fatal(err)
			}
			opt.Dtstart = limitStart
			if steps, hits := clockCycle(opt); steps != tc.steps || hits != tc.hits {
				t.Errorf("clockCycle = %d steps, %d hits; want %d, %d", steps, hits, tc.steps, tc.hits)
			}
		})
	}
}

// The library indexes past its year tables on these rules. The panic must
// not leave the expander: the reminder loop has no recover.
func TestRuleTheLibraryPanicsOnIsRefused(t *testing.T) {
	es := newEventTestEnv(t)
	for i, rule := range []string{
		"FREQ=YEARLY;BYEASTER=400",
		"FREQ=MONTHLY;BYDAY=-53MO",
		"FREQ=MONTHLY;BYDAY=53MO",
	} {
		t.Run(rule, func(t *testing.T) {
			r, task := readSeries(t, es, fmt.Sprintf("u%d", i), rule, limitStart)
			checkRefused(t, r, task)
		})
	}
}

// A walk gives up after seriesWalkCap slots from DTSTART, whoever reads.
func TestSeriesWalkIsCapped(t *testing.T) {
	es := newEventTestEnv(t)
	tests := []struct {
		name, rule string
		start      time.Time
	}{
		{"every second for three days", "FREQ=SECONDLY", limitStart.AddDate(0, 0, -3)},
		{"every hour since 1970", "FREQ=HOURLY;UNTIL=99991231T235959Z", time.Unix(0, 0).UTC()},
		{"every minute on days that never come", "FREQ=MINUTELY;BYMONTH=2;BYMONTHDAY=30", limitStart.AddDate(-2, 0, 0)},
		{"every hour at many times", "FREQ=HOURLY;BYMINUTE=" + numbers(0, 60) + ";BYSECOND=0,20,40", limitStart.AddDate(0, -2, 0)},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			user := fmt.Sprintf("u%d", i)
			ev := ruleEvent(tc.rule, tc.start)
			if _, err := es.Create(user, ev); err != nil {
				t.Fatalf("Create: %v", err)
			}
			from, to := limitStart, limitStart.AddDate(0, 0, 1)
			var r readers
			within(t, "reading "+tc.rule, func() {
				_, r.expandErr = ExpandRecurrence(ev, from.Unix(), to.Unix())
				_, r.beforeErr = InstancesBefore(ev, to)
				_, r.visibleErr = VisibleInstancesBefore(ev, to)
				_, r.found = FindOccurrence(ev, limitStart.Format("20060102T150405Z"))
				r.ends = SeriesEndsBy(ev, time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC))
				r.listed, r.listErr = es.ListByDateRange(user, from.Unix(), to.Unix(), "")
			})
			for name, err := range map[string]error{
				"ExpandRecurrence": r.expandErr, "InstancesBefore": r.beforeErr, "VisibleInstancesBefore": r.visibleErr,
			} {
				if !errors.Is(err, ErrRecurrenceLimit) {
					t.Errorf("%s: err = %v, want one that wraps ErrRecurrenceLimit", name, err)
				}
			}
			if r.found || r.ends {
				t.Errorf("found = %v, ends = %v; want neither past the cap", r.found, r.ends)
			}
			if r.listErr != nil || len(r.listed) != 0 {
				t.Errorf("ListByDateRange = %d events, %v; want none, the base occurrence is out of range", len(r.listed), r.listErr)
			}
		})
	}
}

// One expansion copies a bounded amount, however many occurrences overlap the
// range and however long each one lasts.
func TestExpansionCopiesAreCapped(t *testing.T) {
	day := limitStart.AddDate(0, 0, 1)

	t.Run("occurrences that last a month", func(t *testing.T) {
		// 90,000 slots up to the end of the range, each overlapping it.
		ev := ruleEvent("FREQ=SECONDLY", limitStart)
		ev.EndTime = limitStart.AddDate(0, 0, 30).Unix()
		var err error
		within(t, "expanding", func() { _, err = ExpandRecurrence(ev, day.Unix(), day.Add(time.Hour).Unix()) })
		if !errors.Is(err, ErrRecurrenceLimit) {
			t.Fatalf("err = %v, want one that wraps ErrRecurrenceLimit", err)
		}
	})

	t.Run("attendees count", func(t *testing.T) {
		ev := ruleEvent("FREQ=MINUTELY", limitStart)
		ev.Attendees = attendees(30)
		// 1,440 instances of 34 units fit; five days of them do not.
		got, err := ExpandRecurrence(ev, day.Unix(), day.AddDate(0, 0, 1).Unix())
		if err != nil || len(got) != 1440+59 {
			t.Fatalf("one day: %d instances, %v; want 1499", len(got), err)
		}
		if _, err = ExpandRecurrence(ev, day.Unix(), day.AddDate(0, 0, 5).Unix()); !errors.Is(err, ErrRecurrenceLimit) {
			t.Fatalf("five days: err = %v, want one that wraps ErrRecurrenceLimit", err)
		}
	})

	t.Run("two years of a daily series with the largest attendee list fit", func(t *testing.T) {
		ev := ruleEvent("FREQ=DAILY;COUNT=731", limitStart)
		ev.Attendees = attendees(icalevent.MaxStoredAttendees)
		got, err := ExpandRecurrence(ev, 0, limitStart.AddDate(3, 0, 0).Unix())
		if err != nil || len(got) != 731 {
			t.Fatalf("%d instances, %v; want 731", len(got), err)
		}
	})

	t.Run("a task carries its stored object", func(t *testing.T) {
		small := ruleTask("FREQ=DAILY", limitStart, "")
		got, err := ExpandTodo(small, limitStart.Unix(), limitStart.AddDate(1, 0, 0).Unix())
		if err != nil || len(got) != 365 {
			t.Fatalf("small task: %d occurrences, %v; want 365", len(got), err)
		}
		large := ruleTask("FREQ=DAILY", limitStart, "\nDESCRIPTION:"+strings.Repeat("x", 200<<10))
		if newTodoSet(large) == nil {
			t.Fatal("the large task does not open as a series; the test proves nothing")
		}
		got, err = ExpandTodo(large, limitStart.Unix(), limitStart.AddDate(1, 0, 0).Unix())
		if err != nil || len(got) != 1 || got[0] != large {
			t.Fatalf("large task: %d occurrences, %v; want the task itself", len(got), err)
		}
	})
}

// A rule over a size limit is refused before the library lays anything out.
func TestRuleOverASizeLimitIsRefused(t *testing.T) {
	tests := []struct {
		name, rule string
		start      time.Time
	}{
		{"rule text", "FREQ=DAILY;BYMONTHDAY=" + strings.TrimSuffix(strings.Repeat("1,", 600), ","), limitStart},
		{"BY values", "FREQ=DAILY;BYMONTHDAY=" + numbers(1, 31) + ";BYMINUTE=" + numbers(0, 34), limitStart},
		{"BYSETPOS values", "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=" + numbers(1, 9), limitStart},
		{"times of day", "FREQ=DAILY;BYHOUR=" + numbers(0, 24) + ";BYMINUTE=" + numbers(0, 31) + ";BYSECOND=0,30", limitStart},
		{"INTERVAL", "FREQ=DAILY;INTERVAL=2147483648", limitStart},
		{"BYWEEKNO on a daily rule", "FREQ=DAILY;BYWEEKNO=20", limitStart},
		{"BYEASTER on an hourly rule", "FREQ=HOURLY;BYEASTER=0", limitStart},
		{"start before the year 0", "FREQ=YEARLY", time.Date(-5, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev := ruleEvent(tc.rule, tc.start)
			var err error
			within(t, "expanding", func() {
				_, err = ExpandRecurrence(ev, tc.start.Unix(), tc.start.AddDate(0, 0, 2).Unix())
			})
			if !errors.Is(err, ErrRecurrenceLimit) {
				t.Fatalf("err = %v, want one that wraps ErrRecurrenceLimit", err)
			}
		})
	}
}

// The limits turn away what cannot be bounded, not sub-daily rules as such.
func TestBoundedFineRulesStillExpand(t *testing.T) {
	at := func(d time.Duration) string { return limitStart.Add(d).Format("2006-01-02T15:04") }
	tests := []struct {
		rule        string
		days        int
		want        int
		first, last string
	}{
		{"FREQ=MINUTELY;INTERVAL=30;COUNT=6", 30, 6, at(0), at(150 * time.Minute)},
		{"FREQ=SECONDLY;COUNT=10", 30, 10, at(0), at(0)},
		{"FREQ=HOURLY", 1, 24, at(0), at(23 * time.Hour)},
		{"FREQ=SECONDLY", 0, 3600, at(0), at(59 * time.Minute)},
		{"FREQ=HOURLY;INTERVAL=2;BYHOUR=12,14", 2, 4, at(2 * time.Hour), at(28 * time.Hour)},
		{"FREQ=HOURLY;BYHOUR=9;BYSETPOS=1", 2, 2, at(23 * time.Hour), at(47 * time.Hour)},
		{"FREQ=MINUTELY;INTERVAL=90;BYMINUTE=0,30", 1, 16, at(0), at(1350 * time.Minute)},
		{"FREQ=SECONDLY;INTERVAL=3600;BYSECOND=0", 1, 24, at(0), at(23 * time.Hour)},
		{"FREQ=DAILY;BYDAY=MO,WE,FR;COUNT=6", 30, 6, at(0), at(11 * 24 * time.Hour)},
		{"FREQ=HOURLY;BYDAY=TU;BYHOUR=9,17;COUNT=4", 30, 4, at(23 * time.Hour), at((7*24 + 31) * time.Hour)},
	}
	for _, tc := range tests {
		t.Run(tc.rule, func(t *testing.T) {
			ev := ruleEvent(tc.rule, limitStart)
			to := limitStart.AddDate(0, 0, tc.days)
			if tc.days == 0 {
				to = limitStart.Add(time.Hour)
			}
			got, err := ExpandRecurrence(ev, limitStart.Unix(), to.Unix())
			if err != nil {
				t.Fatalf("ExpandRecurrence: %v", err)
			}
			if len(got) != tc.want {
				t.Fatalf("%d instances, want %d: %v", len(got), tc.want, days(got))
			}
			if d := days(got); d[0] != tc.first || d[len(d)-1] != tc.last {
				t.Errorf("from %s to %s, want from %s to %s", d[0], d[len(d)-1], tc.first, tc.last)
			}
			if _, ok := FindOccurrence(ev, time.Unix(got[len(got)-1].StartTime, 0).UTC().Format("20060102T150405Z")); !ok {
				t.Error("FindOccurrence does not find the last instance")
			}
		})
	}
}

// For a DAILY or finer rule the set applies BYMONTH, BYMONTHDAY, BYYEARDAY,
// BYDAY and COUNT itself (dayFilter). The occurrences must be the ones the
// library makes of the whole rule.
func TestDayPartsOfFineRulesMatchTheLibrary(t *testing.T) {
	tests := []struct {
		rule, zone string
	}{
		{"FREQ=DAILY;BYDAY=MO,WE,FR;COUNT=10", ""},
		{"FREQ=DAILY;BYMONTH=1,6;BYMONTHDAY=1,15,-1;UNTIL=20280101T000000Z", "Europe/Berlin"},
		{"FREQ=DAILY;BYYEARDAY=1,100,-1;COUNT=7", ""},
		{"FREQ=DAILY;INTERVAL=3;BYMONTHDAY=-2,31;COUNT=9", "Europe/Berlin"},
		{"FREQ=DAILY;BYDAY=2MO,-1FR;COUNT=5", ""},
		{"FREQ=DAILY;BYDAY=SA,SU;BYHOUR=8,20;BYSETPOS=-1;COUNT=6", "Europe/Berlin"},
		{"FREQ=DAILY;INTERVAL=3;BYMONTH=2;BYMONTHDAY=29;COUNT=2", ""},
		{"FREQ=HOURLY;BYDAY=TU;BYHOUR=9,17;COUNT=12", "Europe/Berlin"},
		{"FREQ=HOURLY;INTERVAL=5;BYMONTHDAY=13;UNTIL=20270101T000000Z", ""},
		// Sundays in March, across the change to summer time on 2026-03-29.
		{"FREQ=MINUTELY;INTERVAL=45;BYMONTH=3;BYDAY=SU;COUNT=200", "Europe/Berlin"},
		{"FREQ=SECONDLY;INTERVAL=7200;BYYEARDAY=-1;BYHOUR=0,2,4,22;COUNT=8", ""},
	}
	for _, tc := range tests {
		t.Run(tc.rule, func(t *testing.T) {
			loc := time.UTC
			if tc.zone != "" {
				loc = mustZone(t, tc.zone)
			}
			ev := ruleEvent(tc.rule, limitStart)
			ev.Timezone = tc.zone

			opt, err := rrule.StrToROption(tc.rule)
			if err != nil {
				t.Fatal(err)
			}
			opt.Dtstart = limitStart.In(loc)
			whole, err := rrule.NewRRule(*opt)
			if err != nil {
				t.Fatal(err)
			}
			want := whole.All()

			s, err := newRecurrenceSet(ev)
			if err != nil {
				t.Fatalf("newRecurrenceSet: %v", err)
			}
			if s.days == nil {
				t.Fatal("the set left the day parts to the library; the test proves nothing")
			}
			var got []time.Time
			if err := s.walk(time.Time{}, func(occ time.Time) bool {
				got = append(got, occ)
				return true
			}); err != nil {
				t.Fatalf("walk: %v", err)
			}
			if len(got) != len(want) || len(want) == 0 {
				t.Fatalf("%d occurrences, the library makes %d", len(got), len(want))
			}
			for i := range want {
				if !got[i].Equal(want[i]) {
					t.Fatalf("occurrence %d is %v, the library makes %v", i, got[i], want[i])
				}
			}
		})
	}
}

// Series looks up every exception of a stored series. The lookups of one set
// share one walk of the rule: with a walk each, the thousands of EXDATEs here
// would cost thousands of walks to the cap.
func TestSeriesLookupsShareOneWalk(t *testing.T) {
	start := time.Date(2005, 1, 1, 0, 30, 0, 0, time.UTC)
	ev := ruleEvent("FREQ=HOURLY", start)
	for i := range 2000 {
		ev.Exdates = append(ev.Exdates, start.Add(time.Duration(150000+i)*time.Hour).Format("20060102T150405Z"))
	}
	for i := range 1000 {
		ev.Exdates = append(ev.Exdates, start.AddDate(0, 0, 6500+i).Format("20060102"))
	}
	// Two that name no occurrence: one off the rule, one past the cap.
	ev.Exdates = append(ev.Exdates,
		start.Add(150000*time.Hour+time.Minute).Format("20060102T150405Z"),
		start.Add((seriesWalkCap+5)*time.Hour).Format("20060102T150405Z"))

	var cancelled, overridden []string
	found := 0
	within(t, "reading the exceptions", func() {
		sr, ok := OpenSeries(ev)
		if !ok {
			return
		}
		cancelled, overridden = sr.Exceptions()
		for _, rid := range cancelled {
			if plain, effective := sr.Occurrence(rid); plain != nil && effective == nil {
				found++
			}
		}
	})
	// 2,000 instants and 24 occurrences on each of 1,000 days.
	if len(cancelled) != 26000 || len(overridden) != 0 {
		t.Fatalf("%d cancelled, %d overridden; want 26000 and none", len(cancelled), len(overridden))
	}
	if found != len(cancelled) {
		t.Errorf("Occurrence knows %d of the %d cancelled occurrences", found, len(cancelled))
	}
}

// The stored object of a series is copied once for the set, not once for
// each instance: an instance does not carry it, and a megabyte of it used to
// be copied and dropped for every one of them.
func TestExpansionDoesNotCopyTheStoredObjectForEachInstance(t *testing.T) {
	ev := ruleEvent("FREQ=DAILY;COUNT=500", limitStart)
	ev.IcalRaw = bytes.Repeat([]byte("X"), 1<<20)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := ExpandRecurrence(ev, 0, limitStart.AddDate(3, 0, 0).Unix())
	runtime.ReadMemStats(&after)
	if err != nil || len(got) != 500 {
		t.Fatalf("%d instances, %v; want 500", len(got), err)
	}
	if got[0].IcalRaw != nil {
		t.Error("an instance carries ical_raw")
	}
	if spent := after.TotalAlloc - before.TotalAlloc; spent > 64<<20 {
		t.Errorf("the expansion allocated %d MiB for 500 instances of a 1 MiB object", spent>>20)
	}
}

// ListByDateRangeChecked names the series it could not expand, so a caller
// that must not miss an occurrence can tell. ListByDateRange lists the same.
func TestListByDateRangeCheckedNamesRefusedSeries(t *testing.T) {
	es := newEventTestEnv(t)
	var logged bytes.Buffer
	es.SetLogger(slog.New(slog.NewTextHandler(&logged, nil)))

	weekly := ruleEvent("FREQ=WEEKLY;COUNT=3", limitStart)
	weekly.Guid = "weekly"
	refused := ruleEvent("FREQ=HOURLY;INTERVAL=2;BYHOUR=1", limitStart.AddDate(0, 0, -30))
	refused.Guid = "refused"
	unparsed := ruleEvent("FREQ=NOT_A_REAL_FREQUENCY", limitStart)
	unparsed.Guid = "unparsed"
	long := ruleEvent("FREQ=DAILY;BYMONTHDAY="+strings.TrimSuffix(strings.Repeat("1,", 1<<19), ","), limitStart)
	long.Guid = "long"
	for _, ev := range []*bongov1.Event{weekly, refused, unparsed, long} {
		if _, err := es.Create("u1", ev); err != nil {
			t.Fatalf("Create %s: %v", ev.Guid, err)
		}
	}

	from, to := limitStart.Unix(), limitStart.AddDate(0, 0, 21).Unix()
	events, over, err := es.ListByDateRangeChecked("u1", from, to, "")
	if err != nil {
		t.Fatalf("ListByDateRangeChecked: %v", err)
	}
	guids := func(evs []*bongov1.Event) string {
		var out []string
		for _, e := range evs {
			out = append(out, e.Guid)
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	// The refused series is out of range at its base occurrence; the one whose
	// rule does not parse is not over a limit.
	if got := guids(events); got != "long unparsed weekly weekly weekly" {
		t.Errorf("events = %s", got)
	}
	if got := guids(over); got != "long refused" {
		t.Errorf("refused = %s, want long and refused", got)
	}
	plain, err := es.ListByDateRange("u1", from, to, "")
	if err != nil || len(plain) != len(events) {
		t.Errorf("ListByDateRange = %d events, %v; want %d", len(plain), err, len(events))
	}
	// The rule of a refused series is logged up to the length the expander
	// reads, not at the megabyte it is stored with.
	if logged.Len() == 0 || logged.Len() > 16*maxRuleLen {
		t.Errorf("%d bytes logged for four series", logged.Len())
	}
}
