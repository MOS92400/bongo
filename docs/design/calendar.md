# Calendar subscriptions

Moved verbatim from CLAUDE.md on 2026-12-02. CLAUDE.md keeps a one-line index entry
for this note; read the note before changing the code it describes.

Calendar subscriptions add no key. A subscribed calendar is an ordinary `/user/{id}/calendar/{guid}` record
with `Calendar.subscription` set; its events are ordinary event keys under a guid derived from
(calendar, feed UID), `sub-` plus 32 hex, never the UID. The calendar is read-only for everyone, owner and
write grantees included: `calendarAccess` (web) and `resolve` / `inSubscription` (CalDAV) check the event's
STORED calendar. A leader worker (`internal/agent/calsubscriptions.go`) refreshes it; the feed is parsed
whole before any write, and the writes are convergent, not atomic (see that file's comment). Fetching goes
through `internal/netx`, whose dialer refuses non-public addresses on every connection.

# Recurrence limits

The rule of a stored series is whatever its writer sent, and the reminder worker expands every user's series
each minute. `internal/store/recurrence.go` therefore bounds every expansion (the limits and what each is for
are listed at the top of that file), and the walk of a rule goes only through its `cursor`; do not call the
rule library's `Between`, `After` or `Iterator` directly. A series over a limit fails with
`ErrRecurrenceLimit` and is treated like one whose rule does not parse: `ListByDateRange` shows its first
occurrence only. A caller that must not miss an occurrence uses `ListByDateRangeChecked`, as resource booking
does. A series that recurs every minute or second reaches the walk limit after months or days; everyday rules
never do.
