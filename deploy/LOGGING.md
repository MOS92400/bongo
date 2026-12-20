# Logging

Bongo writes structured JSON logs to stdout, so `docker compose logs bongo` (or
`journalctl -u bongo` under systemd) shows them. It also writes a log file
when `telemetry.log.file` is set. The compose template sets it to
`/logs/bongo.jsonl`, which is bind-mounted to `./logs/bongo.jsonl` on the host.
The file is rotated in place by size: `telemetry.log.max_size_mb` (default 50),
with `max_backups`, `max_age_days` and `compress` controlling what is kept.
`deploy/ship-logs.sh` pulls the JSON log file from a server to your machine for
local inspection.

## Log levels

`telemetry.log.level` sets the level for the whole server: `debug`, `info`
(the default), `warn` or `error`. From quietest to most detailed the order is
error, warn, info, debug.

`telemetry.log.components` overrides that level for single components, so you
can turn detail up where you are looking and leave the rest of the log quiet:

```hcl
telemetry {
  log {
    level = "warn"
    components = {
      imap = "debug"
      smtp = "info"
    }
  }
}
```

A component is the prefix of a log message: `imap: login succeeded` comes from
`imap`. A message with no prefix, or from a component not listed, uses
`telemetry.log.level`. A component can be set quieter than the global level as
well as louder, but never quieter than `error`: errors are always logged. An
unknown component or level stops the server from starting, and makes a reload
fail without changing anything.

Both keys apply on a reload (`systemctl reload bongo` or `kill -HUP`), with no
restart. A troubleshooting session looks like this:

1. Run normally at `warn` or `info`.
2. When one feature misbehaves, set it to `info`, reload, and watch. Successful
   IMAP, POP3 and SMTP logins are logged at `info`.
3. If that is not enough, set it to `debug` and reload.
4. Remove the entry and reload when you are done.

The admin log viewer shows the same lines as the log output.

## What one message logs

At `info`, one accepted message writes one line on the accept, pipeline and
delivery path, whatever the number of recipients:

- `smtp: message accepted`, once per DATA (MX and authenticated submission),
  with the sender, `user_id` (empty on MX), `size` (the bytes the client sent
  in DATA, without the `Received` and `Received-SPF` lines the server adds),
  `local_count`,
  `relay_count`, the envelope ids (`envelope_ids`, at most 20), `relay_id`, the
  `blob_hash` and the recipient addresses (at most 20 each). It never carries a
  subject or any content.

Everything else routine on that path is `debug`: `smtp: SPF result`,
`smtp: message enqueued`, `smtp: outbound relay enqueued`,
`groups: skipped members with no live account`,
`dkim: not signing forwarded message`,
`relay: DANE TLSA present, pinning MX certificate`,
`pipeline: message processed`, the scorer lines (`antispam: scored`,
`antispam/rspamd: scored`, `spamassassin: scored`, `dmarc: evaluated`),
`antivirus: scan complete`, `rules: rule matched`, `deliver: mail stored`,
`deliver: copy stored`, `deliver: attachment dedup`,
`deliver: account-level forwarding`, `deliver: forwarded message enqueued`,
`journal: report written`, `queue: processing messages`, `relay: delivered` and
`relay: delivering via smart relay`. To see where each copy of a message went,
set `deliver = "debug"` under `telemetry.log.components`.

Some lines stay at `info` because they change what happens to a message, so an
operator wants them without turning on `debug`. A message that triggers one of
them logs that line as well as the accepted line:

- `pipeline: message quarantined`, `attachment-policy: message quarantined`,
  `attachment-policy: message too large to check, quarantined` and
  `attachment-policy: attachments stripped`;
- `groups: loop detected, not expanding again` (that group's copy is not
  delivered) and `groups: message discarded, every recipient was a looped
  group` (the message is accepted and dropped; this line replaces the accepted
  line);
- `deliver: dropping mail to the no-relay sender address`,
  `deliver: booking request answered, not stored`,
  `deliver: skipping local delivery (forward_keep_copy=false)`,
  `deliver: normal destination skipped (delete rule)` and
  `deliver: skipping already-delivered envelope` (a replay after a crash);
- `deliver: bounce reversed through SRS and enqueued` and `bounce: generating
  DSN` (with `bounce: postmaster copy skipped, ...` when no postmaster account
  is set);
- `deliver: vacation reply sent` (at most once per sender per interval);
- on the outbound queue, `queue: all recipients permanently failed, not
  retrying` and `queue: failure report suppressed by NOTIFY`.

Per session and per event rather than per message, and unchanged: the
successful login line (`smtp: auth succeeded`, once per authenticated
session, outside the per-message count), `queue: message delivered`, the one
`info` line of an outbound message when the remote delivery finishes, possibly
hours later and after retries, `queue: message retry scheduled`, once per failed
attempt, and `fetch: run`, once per remote-account run however many messages it
collects.

The derived-index queue-full warning (`fsm: derived index queue full, user
marked for catch-up`, `warn`, with `depth` and `key`) is logged at most once a
minute. The next line carries `suppressed`, the number of occurrences left out
since the last one. A full queue does not make the apply wait for queue space:
the user is marked, and the indexer re-reads that user's mail from Pebble. The
catch-up logs `fsm: search index caught up from pebble` (`info`, with `user` and
`messages`) when it finishes. If it fails it logs `fsm: search index catch-up
failed; the next start rebuilds the indexes` (`warn`, with `user`, `indexed` and
`error`).

Pipeline stage failures carry the envelope identity fields:

- `pipeline: temporary stage failure, retrying later` (`warn`), once per failed
  attempt rather than once per message, with `stage`, `attempts`,
  `next_attempt_at` (RFC 3339, UTC) and `error`;
- `pipeline: permanent stage failure, moved to error` (`error`), with `stage`,
  `attempts`, `reason=permanent` and `error`;
- `pipeline: temporary stage failure not retried again, moved to error`
  (`error`), with `stage`, `attempts`, `reason=exhausted` and `error`. The limit
  is `pipeline.retry.max_attempts` or `pipeline.retry.max_age`, whichever is
  reached first; the delay between attempts follows `pipeline.retry.initial_backoff`
  and `pipeline.retry.max_backoff`;
- `pipeline: re-queue after temporary failure failed, moved to error` (`error`),
  with `stage`, `error` (the re-queue error) and `cause` (the stage error), when
  the retry could not be scheduled;
- `pipeline: write envelope before error failed` and `pipeline: move to error
  failed` (`error`), when the spool could not record or complete the move.

These lines are logged whatever level is set for the `pipeline` component.

Components: `acme`, `address-verify`, `admin`, `agent`, `antispam`, `antivirus`, `attachment-policy`, `auth`, `backup`, `blob-gc`, `blobsync`, `bounce`, `caldav`, `calendar`, `calendar-grants`, `calendar-share`, `calendar-subscriptions`, `calendars`, `carddav`, `cluster`, `compose`, `control`, `dav`, `dedup`, `deliver`, `disclaimer`, `disk-usage`, `dispatch`, `dkim`, `dmarc`, `dnsbl`, `dry-run`, `export`, `fetch`, `folders`, `forward-verify`, `fsm`, `greylist`, `groups`, `header-backfill`, `i18n`, `imap`, `imaps`, `index`, `journal`, `ldap`, `ldap-directory`, `login`, `logout`, `memberlist`, `mimesafe`, `orphan-gc`, `pebble`, `peer`, `pipeline`, `pop3`, `pop3s`, `preview-backfill`, `quarantine`, `queue`, `raft`, `relay`, `reminders`, `rules`, `rules-migration`, `scan`, `session`, `settings`, `sharedsub-cleanup`, `shutdown`, `smtp`, `spamassassin`, `spool`, `startup`, `storage-layout`, `tasks`, `tasks-migration`, `tls`, `update-check`, `usage-recompute`, `vacation`, `web`.

Shipping logs to a central store is left to you: this repository ships no
collector, no Loki or Grafana job, and no dashboards.

Bongo exposes Prometheus metrics at `/metrics` on the web port (`web.port`),
not on the control listener and not on a separate metrics port. It answers only
clients whose address is loopback, private or link-local, and everyone else
gets 403. With `web.behind_tls_proxy` set and `server.trusted_proxies` empty it
returns 403 to every client. Scrape it from inside the host or private network
and build your own dashboards on it.

If you want log shipping, run a collector such as
[Grafana Alloy](https://grafana.com/docs/alloy/) alongside Bongo and point it at
your own Loki. Reading the Docker socket picks up bongo along with everything
else on the host, so no bongo-specific configuration is needed.

The particular Loki, Grafana and Alloy setup this project was developed against
lives in a separate repository, because it serves several unrelated systems and
had stopped being anything to do with mail.
