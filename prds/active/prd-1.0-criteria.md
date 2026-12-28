# PRD: Bongo 1.0, single node, feature complete

Status: active (Phases S and P imported 2026-12-01). Requested by the operator on 2026-11-29. Defines what 1.0
means and which work stands between v0.17.0 and a 1.0.0 tag. Clustering is
2.0 (section 5).

## 1. Introduction / Overview

Bongo has shipped 17 minor releases. Nothing in the repository says what 1.0
promises, so every release so far has been feature work against a moving
target. The operator's decision (2026-11-29): **1.0 is a single-node server
that is feature complete for a small organisation, stores mail efficiently,
and keeps its config, data and upgrades stable within 1.x.** Multi-node
clustering, the edge role and remote agents move to 2.0.

The parity audit against the original Bongo
(`prds/research/parity-audit-original-bongo.md`, 2026-10-26) ranked 20 missing
features by value. Since then v0.14 to v0.17 have built nearly all of them
(vacation, postmaster routing, iTIP, port 465, calendar sharing, ICS
subscription and publishing, header views, rules with several actions, email
reminders, alias domains, VTODO, `bongo sendmail`, fetch, low-disk guard,
QUOTA and NAMESPACE, shared inboxes, resource calendars, contact groups,
journaling and disclaimers). What remains for features is the v0.18 part of the
v0.17 PRD.

The larger gap is storage. The first VPS load test (2026-11-08,
`prds/active/prd-load-test-v0.15.4.md`, "Search index size") measured **130 to
200 KB on disk per bulk-loaded message against about 16 KB of mail**. The
per-user Bleve index was about 85 KB per message: one account's 50 messages,
about 800 KB of mail, made a 9.8 MB segment. Per-user SQLite WAL files held
about 3.4 MB each while open. On a 38 GB disk that caps a store at about
200,000 to 250,000 messages. The cause found then is still in the code:
`mailIndexMapping` (`internal/store/search.go:597`) uses Bleve's default text
mapping for subject and body, which stores the full text and term vectors as
well as the index. The original Bongo indexed the body with CLucene
`Field::Text(name, Reader)` (`src/agents/store/filters/mail-filter.cpp:31` in
bongo-orig), which is indexed and not stored, and kept message files per user
next to one SQLite `store.db`. Bongo already does better on message bodies
(content-addressed blobs, deduplicated across users); the index and the
per-account fixed cost are where it does worse.

The same run gives the whole-store picture: 75,000 messages (1.25 GB) for 1,500
accounts made a **17 GB data directory, 13.6 times the mail, 16 GB of it the
search index**. It also set the performance limits on a 2 vCPU, 4 GB machine
(cx23), none of them fixed since:

- **Search indexing is the first limit**, at about 16 messages a second
  delivered. At 50 messages a second the indexer queue (4,096 deep,
  `internal/cluster/fsm.go:97`) stayed full, the FSM indexed inline 5,372
  times and search fell minutes behind delivery.
- **Logins are bound by TLS plus bcrypt** at about 16 a second. 15,000 IMAP
  IDLE connections held at 100 KB each and 9.5% CPU, but at 25,000 the ramp
  collapsed into timeouts and reconnects that fed themselves. A reconnect
  wave after a restart would do the same.
- **Startup opens every user database** (1,500 open before any client
  connected; 6,000 of 21,336 open files), which loops on evictions above
  `storage.max_open_user_dbs` (256).
- Six INFO lines per accepted message on the hot path; resident memory once
  reached 3.2 GB with a backlogged pipeline (cause unknown, not repeated).

The operator is not sure how much of the growth comes from many accounts and
wants space and speed looked at together (2026-11-29). Phases S and P
therefore start with measurement (US-S1, US-P1) and set targets from it.

| Phase | Theme | Stories | Release |
|-------|-------|---------|---------|
| D | Backup and export | US-012, US-013 (v0.17 PRD) | v0.18 |
| E | Directory | US-014, US-015 (v0.17 PRD) | v0.18 |
| F | Certificates for users and S/MIME | US-016, US-017 (v0.17 PRD) | v0.18 |
| S | Storage efficiency | US-S1 to US-S6 | v0.19 |
| P | Performance | US-P1 to US-P6 | v0.19 and v0.20 |
| R | Reliability on one node | US-R1 to US-R4 | v0.20 |
| A | Account administration | US-A1 | v0.20 |
| C | Compatibility and stability promises | US-C1 to US-C4 | v0.21 (1.0 release candidate) |
| Q | Release quality | US-Q1 to US-Q4 | v0.21, v0.22 then 1.0.0 |

v0.22.0 is the second release candidate for 1.0: v0.21.0 plus the fixes of Phases
60 to 63. The final load test figures (US-Q1) are taken on it.

Phases D, E and F are specified in `prds/active/prd-administration-v0.17.md`
and are not repeated here; 1.0 needs them done and verified.

### Size key

S: a day or two. M: about a week. L: two weeks or more. As in the v0.17 PRD.

## 2. Goals

- A written, testable definition of 1.0 that every later release is planned
  against.
- Disk use per message close to the mail it holds, and a small fixed cost per
  account, measured and published.
- Delivery, search indexing and logins that keep up with a published load on
  a small machine, with no self-feeding collapse under reconnects.
- Every storage change measured for speed as well as space, and every
  performance change for space, so neither is bought with the other.
- No known way for a single node to lose or silently drop mail.
- Config keys, on-disk data and upgrades stable for all of 1.x, written down.
- Every story of the 1.0 scope verified by `norman verify` with no PARTIAL or
  FAIL left unrecorded.

## 3. User Stories

### Phase S: Storage efficiency

#### US-S1: Measure where the disk goes
**Size:** S.

**Acceptance Criteria:**
- [x] A repeatable measurement (a `make` target or a `scripts/` program, no
      server change) loads a fixed plan into a fresh dev node and reports,
      per component: blobs, Pebble, the per-user SQLite files (with and
      without WAL), the per-user Bleve indexes, the spool and the Raft log.
- [x] It runs at least three shapes: many small accounts (for example 5,000
      accounts with 10 messages each), few large accounts (50 accounts with
      2,000 messages each), and an account with no mail, so the fixed cost
      per account and the cost per message are separated.
- [x] It reports disk per message, disk per account at zero messages, and
      the ratio of disk used to the raw size of the mail.
- [x] It repeats the load-test plan's comparison: the current mapping, body
      `Store` off, and term vectors off, with index size and load rate for
      each.
- [x] Results are written to `docs/storage.md` (new) with the version,
      machine and filesystem. They set the targets of US-S2 to US-S4 (open
      question 1).

#### US-S2: The search index stores no text it does not need
**Size:** M. **Needs:** US-S1.

**Acceptance Criteria:**
- [x] The mail index no longer stores the body or subject text. Search keeps
      returning GUIDs; display keeps reading from Pebble.
- [x] A tag change that re-indexes a message (`IndexMailPreservingBody`, two
      call sites in `internal/web/handlers/mail.go`) takes the body text from
      the blob instead of the index, with one read and one MIME parse.
- [x] Term vectors stay on only for fields where a search path needs phrase
      or position matching; the story records which paths were checked (IMAP
      SEARCH, web search, participants) and the result.
- [x] Contact, event and GAL mappings are reviewed the same way; stored
      fields that a display path reads stay stored.
- [x] Existing indexes are rebuilt to the new mapping once, by the existing
      rebuild path, on the first start of the new version, with progress in
      the log and search answering from the old index until the new one is
      complete (or the PRD records why not).
- [x] Every existing search test passes unchanged, and a test asserts the
      body is not retrievable from the index.
- [x] The US-S1 measurement is rerun and the before and after figures are in
      `docs/storage.md`.

#### US-S3: The fixed cost of an account is small
**Size:** M. **Needs:** US-S1.

**Acceptance Criteria:**
- [x] An account with no mail costs no more than the target set from US-S1
      (open question 1). An empty account has no Bleve index directory or
      SQLite file until it first needs one, or the PRD records why it must.
- [x] The SQLite WAL of a per-user database is checkpointed and truncated
      when the database is closed by the open-database cache
      (`storage.max_open_user_dbs`), and a `journal_size_limit` bounds it
      while open.
- [x] The per-user Bleve index settings (segment merge policy, persister)
      are chosen from US-S1 for many small indexes, and a test pins them.
- [x] Measured with the many-small-accounts shape of US-S1; figures in
      `docs/storage.md`.

#### US-S5: Message bodies are stored compactly
**Size:** M. **Needs:** US-S1.

**Acceptance Criteria:**
- [x] US-S1 reports how much of the blob store is spent on per-file overhead
      (filesystem block rounding for small messages, two-level directory
      fan-out) and how much compression would save on the measured mix.
- [x] If compression saves more than the target set from US-S1 (open
      question 6), blobs are written compressed (zstd or the standard
      library's choice, decided in the story) with the content address still
      the SHA-256 of the raw message, so deduplication, blob sync and the GC
      are unchanged; reads decompress transparently; existing uncompressed
      blobs stay readable and are not rewritten in place.
- [x] Fetching a message over IMAP, POP3 and the web is measured before and
      after; the read cost stays within the US-P1 budget.
- [x] If compression does not pay, the story records the figures and closes
      without a change.

**Outcome (2026-12-03):** compression does not pay under decision 12. It saves
53% to 54% of blob bytes in blocks on the synthetic storage mix, but the large
message fetch p50 is 31% to 77% worse (quick scale, warm cache, a shared
machine, APFS; `docs/storage.md`, "Message bodies are stored compactly"). The
operator kept the code, with `storage.compress_blobs` off by default: turning
it on slows large fetches, and a node that has written compressed blobs cannot
be rolled back to v0.18 or earlier without losing those blobs. The
medium-scale run was not done. So the first and third criteria have their
figures, the second is built but not switched on, and the fourth is met in
spirit with a change that is off by default.

#### US-S6: The file layout holds at scale
**Size:** M to L. **Needs:** US-S1.

Today's layout (2026-11-29): blobs at `data/blobs/{2 hex}/{sha256}` (256
directories, `internal/store/blobstore.go:231`); per-user SQLite at
`data/metadata/users/{user_id}.db` plus `-wal` and `-shm`, all in one directory
(`metadata.go:705`); per-user Bleve at `data/search/users/{user_id}/`, one
subdirectory per user in one directory (`search.go:517`). 100 million blobs
would be about 390,000 files per blob directory, and 1 million users 3
million entries in one metadata directory.

**Acceptance Criteria:**
- [x] US-S1 also reports files and inodes per message and per account, and
      the measured shapes show whether inodes run out before bytes on ext4
      with the default inode ratio.
- [x] The blob GC and `BlobStore.Stats` no longer hold every hash in memory
      or stat every blob per call (`ListBlobs` builds one slice of all hashes,
      `blobstore.go:355`): the GC streams one prefix directory at a time
      against the reference set, and the size total is kept incrementally or
      sampled. A test with more blobs than fit a fixed memory bound pins it.
- [x] Blobs move to a two-level fan-out (`{2 hex}/{2 hex}/{sha256}`, 65,536
      directories) and per-user files to hashed buckets
      (`users/{2 hex of sha256(user_id)}/{user_id}...`), decided against the
      US-S1 figures. Existing paths stay readable; a background pass moves
      them; blob sync, backup, restore and the GC follow both layouts until
      the pass is done.
- [x] Startup and `/admin` warn when free inodes fall below a threshold, as
      the low-disk guard does for bytes, and the low-disk guard counts both.
- [x] `docs/storage.md` gives filesystem guidance: ext4 `mkfs` inode ratio
      and the `large_dir` and `dir_nlink` features, or XFS, with the measured
      files per message.
- [x] A pack-file study (small messages appended to large pack files, as
      Dovecot mdbox and git packfiles do, with compaction after deletes) is
      written up with measured savings in inodes, block rounding and GC time,
      and a recommendation. Building it is a separate decision (open
      question 8).

#### US-S4: Storage stays bounded over time
**Size:** M. **Needs:** US-S2.

**Acceptance Criteria:**
- [x] A soak of the US-S1 plan with deletes, moves and expunges (a mailbox
      that is emptied and refilled) shows disk returning towards the
      steady state: blobs through the GC, Pebble through compaction, Bleve
      through merges, SQLite through `VACUUM` or `auto_vacuum` (decided in
      the story). Met on APFS (quick, 16 rounds; medium, 6): the server now
      publishes Pebble's tables and write-ahead log separately, the climb is
      measured to be the log (bounded by its configuration, at most 6 files),
      and `pebble` and `raft_snapshots` pass when judged on their parts
      (docs/storage.md); ext4 still to come (8.2).
- [x] The Raft log and snapshots on one node are bounded by the configured
      retention, measured. The log stayed between `trailing_logs` and
      `trailing_logs + snapshot_threshold` entries in both runs; a later
      medium run went 2,808 entries above once, one `snapshot_interval`'s
      writes, before the next check truncated it (8.2). Two finished
      snapshots are on disk, as raft keeps (the earlier "one" was a soak
      counting bug, fixed).
- [x] `/admin` (global admins) and `/metrics` show disk used per component,
      so an operator can see which part grows.
- [x] `docs/storage.md` gives sizing guidance: disk per message, per account
      and headroom, from the measured figures.

### Phase P: Performance

Every story in this phase reports its effect on disk as well, and every story
in Phase S its effect on speed, measured by US-P1.

#### US-P1: A performance baseline that any change can be checked against
**Size:** M. **Needs:** US-S1 (shares the harness).

**Acceptance Criteria:**
- [x] One command runs a fixed short benchmark against a local build on a
      seeded store and writes a report: delivered messages a second with the
      index keeping up, search lag, IMAP and DAV login and command latency
      (p50, p99), fetch latency for small and large messages, startup time,
      resident memory, open files, and the US-S1 disk figures.
- [ ] Two runs on the same machine agree within 10% on every gated figure;
      the report says when they do not. A figure is gated when it rests on at
      least 100 samples in both runs and, for a latency, the runs differ by at
      least 0.1 ms (`--gate-min-samples`, `--gate-min-latency-ms`, in `bench`
      and `report-compare`); the rest, including the one-reading start times
      and idle memory, are reported as informational, not gated. Not met: with
      the rule, three of four comparisons on 2026-12-03 agreed on all 60 gated
      figures, but one invocation's runs differed on delivered messages a
      second (12.08 against 14.10) while other work shared the machine (8.2).
      2026-12-28: with the fsync bucket bound and byte totals under 1 MiB no
      longer gated, the two runs of both invocations agreed on a busy machine;
      the invocations differed from each other on three latencies
      (docs/performance.md). Repeat on the final load test's machine (#362)
      before ticking.
- [x] `report-compare` (from the load-test tool) compares two reports and
      flags any figure that is worse by more than 10%.
- [x] Figures for v0.17.0 are recorded as the baseline in `docs/storage.md`
      (or `docs/performance.md`).

#### US-P2: Search indexing keeps up with delivery
**Size:** L. **Needs:** US-P1, US-S2.

**Acceptance Criteria:**
- [x] The FSM never indexes inline because the queue is full: indexing is
      batched per user (one Bleve batch for many messages), and a full queue
      makes the indexer catch up from Pebble later instead of blocking or
      running inside Apply. Search lag is a metric and visible on `/admin`.
- [x] Indexing work is bounded per message (body text capped at a size set
      in the story; attachments are not indexed unless they are text).
      256 KiB (`store.MaxIndexedBodyBytes`), set by the operator on
      2026-12-15; quoted reply text stays indexed (docs/design/search.md).
- [x] On the US-P1 machine, delivery with the index keeping up is at least
      the target set from the baseline: 50 messages a second, 95% searchable
      within 5 seconds, none missing (8.1 decision 16). Met on v0.23.0,
      2026-12-26 (`docs/design/load-test-results-v0.23.0.md`).
- [x] No message is missing from search after the backlog drains (the
      existing probe check), and a crash during a backlog loses no index
      entry for good (the rebuild or catch-up finds it).

**Status at v0.19.2 (2026-12-15):** partly met. Indexing is batched per
user, but a full queue makes Apply wait for a slot (`internal/cluster/fsm.go`)
rather than catching up from Pebble later, and search lag is a backlog gauge
only, not shown on `/admin`. Body text is capped at 256 KiB
(box ticked). Delivery reached about 27 messages/s against about 16 (1.7x, short of
the 2x guess; no target set). The soak found every probe message by search,
but its index backlog never exceeded 5, so no drained-backlog check yet.

**Status (2026-12-16, 57.3):** a full queue no longer holds up Apply: the
user is marked and the indexer re-indexes them from Pebble later (generation
tags drop stale queued work; `docs/design/search.md`, "A full queue:
catch-up from Pebble"). Lag is four metrics and a row on `/admin`. Tests pin
overflow to catch-up to searchable, deletes reconciled, a deleted account
left alone, the shutdown drain, and no clean-shutdown marker after a failed
or unfinished catch-up (a crash rebuilds as before). The delivery target
was set on 2026-12-26 (8.1 decision 16) and met the same day on v0.23.0; the
bench now waits for catch-ups and reports `index_lag_at_end`
(`docs/load-testing.md`).

#### US-P3: Logins do not collapse under a reconnect wave
**Size:** M. **Needs:** US-P1.

**Acceptance Criteria:**
- [x] Concurrent password checks (bcrypt) and TLS handshakes are capped per
      node; an attempt over the cap waits a bounded time and is then refused
      early with the protocol's temporary error, instead of timing out.
- [x] A successful login is cached for a short time per account and
      credential (a keyed hash, never the password, in memory only), so an
      IMAP client opening several connections pays bcrypt once; the cache
      ends on a password change, an app-password revoke, a disabled account
      and the session epoch, and a test pins each.
- [x] The bcrypt cost stays at least `bcrypt.DefaultCost`; the story records
      why it was not lowered. Decided by the operator on 2026-12-15: the cost
      stays at `bcrypt.DefaultCost` (10). Lowering it would weaken every
      stored password against offline cracking, and no deployment runs at the
      scale where login cost limits it yet; capacity under a reconnect wave
      comes from the cap and the login cache above, not from a cheaper hash.
- [x] The load test's 25,000-connection step no longer collapses on the
      same machine: connections either establish or are refused with a
      temporary error, and the open count rises to the cap.

**Status at v0.19.2:** not met. No cap on bcrypt or TLS handshakes; the
login cache covers DAV only (`AuthenticateDAV`), not IMAP; the bcrypt cost
stays at `bcrypt.DefaultCost` (decision recorded above); the 25,000
step peaked at 13,675 connections with timeouts
(`docs/design/load-test-results-v0.19.md`).

**Status (2026-12-16, 57.2):** the caps and the login cache are in (new
`limits` block, `docs/performance.md`; rules in `docs/design/auth.md`). A
saturated node answers busy the same way for every login, unknown users
included, and busy never counts as a failed login. The handshake cap reads
the ClientHello before taking a slot, and one source holds at most a quarter
of the slots.

**Status (2026-12-27, v0.23.0):** met. All 25,000 clients connected in about
4.5 minutes and stayed connected, with no timeouts
(`docs/design/load-test-results-v0.23.0.md`, "Reconnect wave").

#### US-P4: Startup and background work do not open every account
**Size:** S.

**Acceptance Criteria:**
- [x] Find the startup caller that opens every user database (usage
      recompute, header backfill or orphan GC) and make it iterate without
      holding each one open; at most `storage.max_open_user_dbs` are open at
      once at any time, pinned by a test with more accounts than the cap.
- [x] The search index cache (128 open indexes, hard-coded) gets the same
      treatment and a config key or a recorded reason for none.
- [x] Startup time and open files with 1,500 and 10,000 accounts are in the
      US-P1 report.

#### US-P5: Memory stays bounded under backlog
**Size:** M. **Needs:** US-P1.

**Acceptance Criteria:**
- [x] With a backlogged pipeline and indexer, resident memory stays under a
      bound set from US-P1 (the 3.2 GB seen once is the case to explain).
- [x] The cause of any growth is found with the exposed Go runtime metrics
      and a heap profile, and fixed or recorded.
- [x] Bleve and SQLite caches have explicit sizes, documented.

**Status at v0.19.2:** partly met. The rebuild out-of-memory was found and
fixed (#298); the soak's RSS growth is not explained (8.2); no memory bound is
set; only the number of open databases and indexes is capped, not their cache
sizes.

**Status (2026-12-16, 57.4):** SQLite's page cache is explicit (2048 KiB a
connection, 512 MiB at 256 open databases, outside the Go heap); Bleve's
memory is bounded by the 128 open indexes and its mmapped segments are
file-backed. `docs/performance.md` ("Memory under backlog") has a budget
table with each component's formula; Pebble's block cache and memtables are
inside the Go heap in release builds (`CGO_ENABLED=0`), so `GOMEMLIMIT`
covers them. One local profile (18 minutes, spool backed up to its 50,000
cap): the Go heap levelled off at 86 to 96 MiB in use, nothing in it scales
with spool depth, and the non-Go part grew with the SQLite files to 75 MiB.
Not covered: an indexer backlog (the Mac's fsync made the pipeline the
bottleneck), large stores, and the 3.2 GB case. The bound is the operator's,
from the run in `docs/load-testing.md` 7.7a on the Linux load-test machine.

**Status (2026-12-28):** measured on Linux (container, 2 CPUs, 4 GiB) with the
spool at its cap, the index queue full and every user awaiting a catch-up:
peak RSS 432 MiB with 200 accounts, 157 MiB in the setup that once reached
3.2 GB, 377 MiB with 1 MiB messages. The growth is SQLite page caches (2 MiB
for each open database) and messages being parsed for the index; both are
bounded (`docs/performance.md`, "Both queues full, on Linux"). The operator set the
bound for that run at 512 MiB on 2026-12-28, so US-P5 is met. The slow rise in
the 24-hour soak is a separate item, recorded in 8.2.

#### US-P6: The hot path logs and writes only what it needs
**Size:** S.

**Acceptance Criteria:**
- [x] An accepted message logs at most one INFO line; SPF result and
      message enqueued move to DEBUG; the indexer queue-full warning is rate
      limited.
- [x] US-P1 reports the Raft writes and fsyncs per delivered message; any
      write that can be folded into an existing composite command is, or the
      story records why not. Nothing was folded; the reasons are in
      `docs/performance.md` ("Writes that were not folded").

### Phase R: Reliability on one node

#### US-R1: A failing pipeline stage retries instead of parking mail
**Size:** M. **Source:** v0.17 PRD 8.2 ("The pipeline has no
temporary-failure path").

**Acceptance Criteria:**
- [x] A stage can return a temporary failure. The envelope stays in the spool
      and is retried with backoff (bounded attempts and age, both config keys
      with defaults), instead of moving to `error/` at the first error.
- [x] A permanent failure and an exhausted retry still move it to `error/`,
      logged with envelope id and stage, and counted in a metric.
- [x] A scanner outage (ClamAV, rspamd) follows its configured failure policy
      unchanged; the retry path does not soften any fail-closed rule.
- [x] Tests for each outcome, and a crash during a retry loses no envelope.

**Status (2026-12-16, 57.5):** done. `pipeline.Temporary(err)` marks a
failure that nothing committed (blob I/O, envelope write, a delivery write
that never entered the Raft log, the budget ending before the first write);
everything else stays permanent. A retried envelope stays in `incoming/` with
its due time as the file time, so the blob GC and an older binary need no
change; `pipeline.retry` sets 10 attempts, 24 hours, 30 s to 30 min backoff.
The deliver stage records each destination and SRS relay it has written, so
a retry does not repeat them; a crash in the middle of the loop is still
at-least-once. Scanner outages return a verdict, never a temporary error
(`TestScannerOutageKeepsFailurePolicy`). Rules in `docs/design/mail.md`.

#### US-R2: Restore is tested end to end
**Size:** S. **Needs:** US-013.

**Acceptance Criteria:**
- [x] An integration test backs up a node with mail, calendars, contacts,
      grants and settings, restores into an empty data directory, and checks
      every account reads the same over IMAP, CalDAV, CardDAV and the web.
- [x] `docs/` has one restore runbook for a single node, tested by that test.

**Status at v0.19.2:** partly met. `test/integration/restore_test.go` covers
mail over IMAP only, not calendars, contacts, grants, settings, CalDAV,
CardDAV or the web, and not a restore into an empty data directory.
`docs/backup.md` covers per-user restore, not a node runbook.

**Status (2026-12-16, 57.6):** done. `TestNodeRestoreEndToEnd` seeds two
accounts (mail in three folders with flags and a keyword, two calendar
events, a contact, an accepted calendar share, a web-editable setting),
stops the node, archives the data directory with `tar`, deletes it, and
restores into an empty directory on new ports. IMAP, CalDAV, CardDAV and the
web read the same; a second restore without the indexes and marker logs a
rebuild of all 10 mails. Per-user restore stays mail-only by design: the node
copy is the disaster-recovery path. Runbook: `docs/node-restore.md`.

#### US-R3: The open single-node follow-ups are closed or accepted
**Size:** M.

**Acceptance Criteria:**
- [x] Every item in section 8.2 of the v0.17 PRD and of this PRD that applies
      to a single node is fixed or recorded as accepted for 1.0, with the
      reason. Multi-node and agent items move to the 2.0 PRD.
- [x] Known items at the time of writing: `GET /api/gal` has no rate limiter
      (since fixed: 600 calls per user per hour, `GALRequestsPerHour`);
      per-user send limits cover submission and web compose only;
      uuencoded bodies and `message/global` are not inspected by the
      attachment policy; registration-listener connection cap and log rate
      limit.

**Status (2026-12-17, 57.8):** done. Every 8.2 item of both PRDs has a
disposition in section 8.3. Fourteen fixed in 57.8, including a pipeline
panic recover, fsync of spool and blob writes, retry on a recipient lookup
failure, missing index directories detected at start, orphan GC that
follows shutdown, and the server receive time (operator decision). Known
items: the GAL limiter was already fixed; send limits, uuencode and
`message/global` are accepted with reasons; the registration listener moved
to 2.0 theme E.

#### US-R4: Spam reports from mail clients train the filter
**Size:** M. **Source:** operator, 2026-12-04.

Only the web UI's "Mark as spam" and "Not spam" train the per-user Bayes
filter today (`MarkSpam` and `MarkNotSpam` in
`internal/web/handlers/mail.go`). Moving a message into or out of Junk in a
mail client, or setting `$Junk` or `$NotJunk`, trains nothing; IMAP only
advertises the Junk folder (`internal/imap/backend.go`). Most users report
spam from a mail client, so most reports are lost.

**Acceptance Criteria:**
- [x] An IMAP MOVE, or COPY then expunge, of a message into the user's Junk
      folder trains it as spam; out of Junk into any folder other than Trash
      trains it as not spam. Setting `$Junk` or `$NotJunk` with STORE does
      the same.
- [x] Training goes through the same single Bayes command as the web path,
      under the same per-user rate limit, and a message is trained at most
      once per direction: a client that both moves and flags it, or a web
      action followed by a client action, does not count it twice.
- [x] A shared folder, or a message the user cannot read, is never trained
      into anyone's filter; training is always the acting user's own.
- [x] Optional, off by default: with rspamd configured, the same reports are
      sent to its learn endpoints. A failure there is logged and does not
      fail the IMAP command.
- [x] The open message in the web UI has a "Spam" button in its toolbar
      ("Not spam" when the message is in Junk), using the existing
      `POST /mail/{mailbox}/{uid}/spam` and `/not-spam` routes. Today the
      action is only in the list's right-click menu and the bulk toolbar.
- [x] Tests for each path (move, copy and expunge, flags, rate limit,
      double report, shared folder, the message toolbar button), and
      `docs/` says how to report spam from a mail client and the web.

**Status (2026-12-16, 57.7):** done. One `antispam.Reporter` and one limiter
serve the web and IMAP; the FSM's per-message marker gives at-most-once per
direction, checked before a token is spent. COPY into Junk trains on the copy
(the later expunge may never come). `$NotJunk` outside Junk trains only a
message currently trained as spam: Thunderbird and Apple Mail set it on
ordinary incoming mail. Shared folders and cross-owner transfers never train.
rspamd learning is off by default (`antispam.rspamd.learn_*`, file only,
bounded async queue). The open message has a Spam / Not spam toolbar button.
Docs: `docs/reporting-spam.md`.

### Phase A: Account administration

#### US-A1: An admin can set a user's password and keep the one generated
**Size:** S. **Source:** operator, 2026-12-16 (locked out of an account
whose password, set at creation, was not accepted).

Three defects together can lock a user out. The admin's new-user password
field (`admin.templ`) has no `autocomplete="new-password"` and sits under the
email field, so a browser or password manager can fill in a saved password
(often the admin's own) in place of the one intended; it has no confirmation
field and a minimum of 4 characters. A password reset only generates a random
password, and shows it in a `.flash` box that `bongo-pages.js` removes after
5 seconds; it is never stored, so an admin who misses it has lost it. A
password over 72 bytes makes bcrypt fail with a bare 500, on the admin form
and on the user's own password change.

**Acceptance Criteria:**
- [x] The new-user form's password field has `autocomplete="new-password"`
      and a confirmation field. The server refuses a mismatch, fewer than 8
      characters, or more than 72 bytes, with a translated message and the
      form kept, never a bare 500. One validation function serves the admin
      forms and the user's own password change.
- [x] Reset offers a choice: generate a password, or set one the admin types
      (with confirmation, same rules). Both bump the session generation and
      clear client certificates exactly as reset does today. A typed password
      is never logged, echoed back or stored outside the hash.
- [x] A generated password is shown in a panel that is not a flash and does
      not dismiss itself, with a copy button (works without JavaScript by
      selecting the text), until the admin leaves the page. The response stays
      `no-store`.
- [x] Resource and shared-inbox accounts still have no password; directory
      accounts still refuse a reset. Domain admins can set passwords only in
      their domains.
- [x] Tests: mismatch, short and over-long refusals on create and reset;
      a typed reset logs in over the web and IMAP with exactly that password;
      the generated panel carries no flash class; the password never appears
      in logs. New messages exist in every locale.

**Status (2026-12-16):** met. `auth.ValidateNewPassword` (mismatch, under 8
characters, over 72 bytes) serves admin create, admin set-password and the
user's own change; the JSON user API refuses over 72 bytes with a 400. Reset
generates or sets a typed password through one write helper. The generated
password is in a `.password-reveal` panel with a copy button that confirms
the copy, or selects the text where the clipboard API is missing.

### Phase C: Compatibility and stability promises

#### US-C1: The 1.x compatibility policy is written down
**Size:** S.

**Acceptance Criteria:**
- [x] `docs/compatibility.md` states what 1.x keeps stable: config keys
      (never removed or changed in meaning within 1.x; deprecated with a WARN
      for at least one minor release), the on-disk data directory, the Pebble
      key space and protobufs (additive only), the HTTP routes users bookmark,
      the CLI commands and the control listener.
- [x] It states what is not covered: internal Go packages, `/metrics` names
      marked experimental, the web UI's markup.
- [x] It states the supported upgrade path (open question 3) and the support
      window for the previous minor release (security fixes only).

**Status (2026-12-17, 58.1):** done. `docs/compatibility.md`; a doc test in
`internal/depfloor` keeps its sections.

#### US-C2: Upgrades are tested
**Size:** M. **Needs:** US-C1.

**Acceptance Criteria:**
- [x] CI starts the oldest supported release on a seeded data directory, stops
      it, starts the current build on the same directory and checks the
      seeded data over every protocol.
- [x] Every one-time migration (`/system/migrations/*`) runs in that test.
- [x] A downgrade to the previous minor release is either tested or
      documented as unsupported.

**Status (2026-12-17, 58.4):** done. `TestUpgradeFromV017` (CI job `upgrade`,
`make test-upgrade`). All five migration markers predate v0.17.0, so the test
checks they survive the upgrade; see 8.2. Downgrade is documented as
unsupported in `docs/compatibility.md`.

#### US-C3: Config is checked for 1.x
**Size:** S.

**Acceptance Criteria:**
- [x] Every config key has a default, validation, a diff class and a line in
      the reference documentation; a test fails on a key missing any of them.
- [x] Keys that exist only for incomplete roles (edge, agent) are marked
      experimental in the reference and excluded from the 1.x promise.
- [x] `bongo config check` (or the existing validation path) reports
      deprecated keys.

**Status at v0.19.2:** partly met. Diff classes are pinned by
`TestEveryConfigLeafIsClassified`; defaults, validation and a reference line
per key are not checked, and edge and agent keys are not marked experimental.

**Status (2026-12-17, 58.2 and 58.3):** done. `docs/configuration.md` is
generated (`make config-doc`) and its tests check every key; `server.agents`
and `agent_server.*` are experimental; `bongo config check` and a startup WARN
report deprecated keys (the table is empty today).

#### US-C4: bongo-import ships for every client OS
**Size:** S. Added 2026-12-17 (operator, after a local macOS build of
bongo-import worked).

**Acceptance Criteria:**
- [x] "Release binaries" builds bongo-import for Linux, macOS and Windows on
      amd64 and arm64, each in its own zip, all in `SHA256SUMS`. The server
      binary stays Linux only.
- [x] `docs/importing.md` says how to install it on each OS.
- [x] A Homebrew formula for bongo-import (macOS and Linux) is in the
      `bongo-project/homebrew-tap` repository. A script in this repository
      writes it from a release's `SHA256SUMS`, a test checks the output, and
      the release checklist has a step to update the tap.

**Status (2026-12-17, 58.5 and 58.6):** the zips and the formula generator are
done. The formula goes into `bongo-project/homebrew-tap` at the v0.21.0
release (Release Checklist step 4); that box is ticked then.

**Status (2026-12-19):** v0.21.0 is published, but the tap push was refused
(403): the Quartermaster agent for bongo-project has no access to
`bongo-project/homebrew-tap`, which is still empty. The formula is generated.
Open for the operator; until then `brew install bongo-project/tap/bongo-import`
does not work.

**Status (2026-12-20):** the operator granted access and the v0.21.0 formula
is in `bongo-project/homebrew-tap` (ae68674); its four hashes match the
release's `SHA256SUMS`. Done.

### Phase Q: Release quality

#### US-Q1: Load test results are published for 1.0
**Size:** M. **Source:** TASKS 37.16.

**Acceptance Criteria:**
- [ ] The load-test stages run on the 1.0 release candidate on a published
      machine size; results (message rate, connections, disk per message,
      memory) are on bongo-project.org.
- [ ] Results include the before and after of Phases S and P.
- [ ] Results include storage growth per account (Pebble, SQLite, Bleve and
      blobs) at the largest size. Anything that does not scale is planned as a
      layout change with an automatic upgrade (decision 15; 8.2, storage at
      scale).

#### US-Q2: An external security review of the single-node server
**Size:** L (mostly waiting). Decision 10: a community review, asked for
publicly; 1.0 is not blocked on it.

**Acceptance Criteria:**
- [ ] A public call for review is made. A review by someone outside the
      project covers the mail edge, web authentication, sharing and the
      admin pages; findings are fixed or listed in `SECURITY.md`.

**Status (2026-12-20):** the public call is made: issue #345, posted on
Mastodon, Bluesky, Nectvia and LinkedIn. The box is ticked once a review by
someone outside the project is done.

#### US-Q3: Translations are reviewed
**Size:** S (mostly waiting).

**Acceptance Criteria:**
- [x] pt-BR has had its native-speaker review (bongo-project/bongo#268);
      without one it still ships unlabelled (decision 11). Reviewed in #299;
      the beta label went in v0.19.2 (#313).
- [ ] de, es and fr have had a native-speaker pass on strings added since
      their last review.
      Status 2026-12-21: de reviewed by @cduch in #349 (96 strings
      corrected: umlauts, grammar, consistent terms), merged; #338 closed.
      es (#339) and fr (#340) still open.
      Not a condition for 1.0 since 2026-12-28 (decision 17): es and fr ship
      as they are, and the reviews continue with volunteers.

#### US-Q4: 1.0 is verified
**Size:** S.

**Acceptance Criteria:**
- [x] `norman verify` over this PRD and the v0.18 part of the v0.17 PRD gives
      no unrecorded PARTIAL or FAIL; the mutation sweep has run on every
      phase. (60.3, `prds/verification.md`: every PARTIAL fixed in Phase 61
      (#342) or recorded in 8.2; the v0.18 part verified 2026-11-29; sweeps
      for Phases 43 to 58 in `prds/progress.md`)
- [x] `SECURITY.md` "Known limitations" says single node is the supported
      configuration for 1.x and clustering is experimental until 2.0. (60.1)
- [ ] The release follows the release checklist in CLAUDE.md, plus the
      compatibility document published on the website.

**Status at v0.19.2:** `SECURITY.md` says single node is the reviewed
configuration and clustering less tested, but not "supported for 1.x" or
"experimental until 2.0".

## 4. Functional Requirements

FR-S1 to FR-S6, FR-P1 to FR-P6, FR-R1 to FR-R3, FR-C1 to FR-C3 and FR-Q1 to FR-Q4 are the
acceptance criteria of the stories above. In every story: tests first, `-race`,
no network in tests; new config keys with defaults, validation and a diff
class; new strings in every locale; CLAUDE.md guardrails apply.

## 5. Non-Goals (Out of Scope)

To 2.0, `prds/research/prd-2.0-clustering.md`:
- Multi-node clustering as a supported configuration: version-aware nodes,
  background catch-up for blobs missed while a node was down, a production
  multi-node run, removal of the "upgrade every node first" rules.
- The edge role and remote agents (`prds/research/prd-remote-agents.md`),
  including `DepositMessage` and dispatch.
- Sharding users across node groups, and object storage for blobs.

Not decided here (open question 2):
- Mailing lists (`prds/research/prd-mailing-lists.md`).

Not planned:
- A web UI redesign; new protocols (JMAP, ActiveSync).

## 6. Technical Considerations

- **Index rebuild on upgrade (US-S2).** Bleve indexes keep the mapping they
  were created with. The rebuild path from `NewRaftNode` exists; at scale it
  can take hours, so search must keep answering from the old index or the PRD
  records the outage. There are no users yet (memory, 2026-11-02), so the
  first rebuild affects only test and the operator's accounts.
- **Body text for re-indexing.** Reading the blob on a tag change costs one
  read and one parse. A bulk tag change over thousands of messages becomes a
  read per message; measure it in US-S2.
- **Phrase search.** Turning term vectors off breaks phrase queries if any
  path uses them. US-S2 checks before changing.
- **What the original did** (bongo-orig `src/agents/store`). One directory per
  user, `{mail_root}/{username}/`, all users in one flat directory
  (`store.c:57`). In it one SQLite `store.db` (`db.c:94`), one CLucene `index/`
  (`index.cpp:68`) whose body field was indexed and not stored
  (`filters/mail-filter.cpp:31`), and one maildir per folder named by its GUID
  with one file per message under `cur/` (`maildir.c:53`). Files were spread
  only by user and folder; a large INBOX was one large directory. COPY made a
  hard link inside the user's store (`command.c:1594`); there was no
  deduplication across users and no sharding or replication in the store.
  So the original was leaner in its index, not in its file layout: Bongo's
  blob store already beats it on duplicates, and US-S6 has to go further
  than it did on fan-out.
- **Space against speed.** Not storing body text in the index makes a
  re-index read the blob; compressing blobs makes every fetch decompress;
  batching index writes delays search. Each story measures both sides with
  US-P1 before it is accepted.
- **Where Bleve sits.** If US-S1 and US-P1 show Bleve per user cannot meet
  both targets, the alternatives are one shared index per node with a user
  field, or SQLite FTS5 in the per-user database (which removes one file set
  per account). That is a design decision for after the measurements, not
  part of this PRD's stories (open question 7).
- **Per-account fixed cost.** Each account today can have a SQLite database
  with WAL and a Bleve index directory. With thousands of small accounts the
  fixed cost may dominate the per-message cost; US-S1 measures it.

## 7. Success Metrics

- Disk per message within the target set by US-S1 (open question 1; a first
  guess is under 2 times the raw mail size including the index).
- Disk for an account with no mail within the US-S1 target (first guess:
  under 100 KB).
- Delivered messages a second with the index keeping up, and logins a
  second without collapse, at or above the targets set from US-P1 on the
  published machine.
- Zero mail moved to `error/` by a transient stage failure in a load-test
  soak.
- An upgrade from the oldest supported release passes in CI.
- `norman verify` clean for the 1.0 scope.

## 8. Open Questions

1. (Decided 2026-12-03: see 8.1 decision 7.)
2. (Decided 2026-12-03: see 8.1 decision 8.)
3. (Decided 2026-12-03: see 8.1 decision 9.)
4. (Decided 2026-12-03: see 8.1 decision 10.)
5. (Decided 2026-12-03: see 8.1 decision 11.)
6. (Decided 2026-12-03: see 8.1 decision 12.)
7. (Decided 2026-12-03: see 8.1 decision 13.)
8. (Decided 2026-12-03: see 8.1 decision 14.)

### 8.1 Decisions

1. (operator, 2026-11-29) 1.0 is single node and feature complete;
   clustering is 2.0.
2. (operator, 2026-11-29) Storage efficiency is in 1.0 scope; it starts with
   measurement because the size of the problem with many accounts is not yet
   known.
3. (operator, 2026-11-29) Space and performance are optimised together
   (Phase P alongside Phase S); there is a lot to do there.
4. (orchestrator at import, 2026-12-01; the operator may move stories) v0.19
   is Phase S (US-S1 to US-S6) with US-P1, US-P4 and US-P6. US-P2, US-P3 and
   US-P5 go to v0.20 with Phase R: P2 needs US-S2 and is the largest story,
   and P3 and P5 set their bounds from the US-P1 baseline. US-P6 is split:
   the logging half has no dependency, the Raft-writes half needs US-P1.
5. (operator, 2026-12-02) The search index keeps no term vectors, so a quoted
   phrase is served as a match of all its words in any order (US-S2). The
   index falls to 0.07x to 0.11x of its v0.18 size; exact phrase order is not
   worth the 79% of the index that term vectors cost.
6. (operator, 2026-12-02) Blobs use a fixed two-level fan-out
   (`{2 hex}/{2 hex}/{hash}`). Below about 500,000 blobs this costs about one
   extra inode and 4 KiB per blob on ext4, so the "at most 2 inodes a message"
   target is missed for small stores by decision; an adaptive second level
   was not built.
7. (operator, 2026-12-03) The 1.0 storage targets are set from US-S1's
   measured figures, starting from the section 7 guesses, and confirmed on
   the full-scale Linux ext4 run.
8. (operator, 2026-12-03) Mailing lists are not in 1.0; groups and shared
   inboxes cover small organisations. Revisit for 1.x.
9. (operator, 2026-12-03) v0.17.0 and later upgrade straight to 1.0; older
   installs upgrade to v0.17 first.
10. (operator, 2026-12-03) The security review for US-Q2 is a community
    review, asked for publicly; 1.0 is not blocked on an external review.
11. (operator, 2026-12-03) pt-BR ships in 1.0 like the other four
    languages, without a beta label, reviewer or not.
12. (operator, 2026-12-03) Blobs are stored compressed only if, on the
    measured mix, compression saves at least 20% of blob bytes in blocks
    and US-P1 fetch latency (small and large, p50 and p99) is not worse by
    more than 10% (`report-compare`). Otherwise US-S5 records the figures
    and closes without a change.
    Measured (US-S5): it saves 53% to 54% in blocks on the synthetic mix,
    and large fetch p50 is 31% to 77% worse (quick scale, warm cache, shared
    machine, APFS), so it does not pay. The medium-scale run was not done.
    The operator kept the code with `storage.compress_blobs` off by default
    (2026-12-03): turning it on slows large fetches, and a node that wrote
    compressed blobs cannot be rolled back to v0.18 or earlier without
    losing those blobs.
13. (operator, 2026-12-03) If per-user Bleve cannot meet the targets, the
    replacement studied (a separate research PRD) is SQLite FTS5 in the
    per-user database.
14. (operator, 2026-12-03) Pack files for small blobs are left to 2.0, with
    object storage: block rounding is 2.8% of the blob store and the
    two-level layout holds at scale.
15. (operator, 2026-12-20) The 1.x compatibility promise covers upgrades, not
    the storage layout: a 1.x release upgrades the data directory an earlier
    1.x left behind, automatically. The layout inside it, the Pebble key space
    and the protobufs are internal and may change in a minor release if a
    layout does not scale, as long as the upgrade converts the data.
    `docs/compatibility.md` says so. Downgrade stays unsupported.
16. (operator, 2026-12-26) The US-P2 target is 50 messages a second on the
    reference server (2 shared vCPU, 4 GB), with 95% of the mail searchable
    within 5 seconds and none missing from search. It is about three times the
    v0.17.0 figure of 16; the Phase 63 runs held it with about half the CPU.
    The final load test shows whether a release meets it
    (`docs/load-testing.md`, "Delivery with the index keeping up").
17. (operator, 2026-12-28) 1.0 does not wait for the native-speaker reviews
    of es and fr (US-Q3). Both catalogues are complete. Corrections go into
    whichever release follows them. The Spanish review (#339) is to be done
    by a volunteer, not paid for.

### 8.2 Candidates for later

- (US-P4) Backfill passes reopen every account's database once per batch
  (20,000 opens per pass at 10,000 accounts); skip accounts with nothing
  pending. On the v0.23.0 target runs (2026-12-26, 1,500 accounts) resident
  memory rose by about 400 MB and open files by about 2,000 at the 30-minute
  pass, most likely from this; not profiled.
- (v0.23.0 target runs, 2026-12-26; release scope 1.x proposed) A lost DNS reply
  holds up SMTP acceptance for the resolver's 5-second retry, because SPF is
  looked up while the message is accepted. It affects only mail from the domain
  asked for. Options: a short cache of SPF and DMARC answers, or a lookup
  timeout with a second try sooner than the system resolver's.
- (US-P4) Only the mail rebuild borrows; events, contacts and tasks rebuild
  through the foreground wrappers and can promote accounts through the LRU
  (startup only, within the caps).
- (US-S1) Run the full-scale storage report (5,000 x 10, 50 x 2,000) on
  Linux ext4 with at least 72 GiB free; the targets so far come from the
  medium run on APFS.
- (US-S1) govulncheck reports GO-2026-5543 in github.com/Azure/go-ntlmssp
  v0.1.0 (not called); bump to v0.1.1.
- (US-S2) The tag handlers re-index the message themselves, and the FSM
  index worker re-indexes it again from the same blob after the Raft write;
  drop the handler's write.
- (US-S2) The rebuild borrows the per-user SQLite database for a user who has
  only contacts or events, which creates the file US-S3 avoids creating.
- (US-S2) Quick-scale one-at-a-time index ratio is 0.122x, just over the
  0.12x target; medium scale meets it (0.071x and 0.107x).
- (US-S3) The 100 KiB fixed cost per account with mail is met with no
  margin and only on arm64 APFS; measure it on Linux ext4 and amd64.
- (US-S3) A deterministic merge-plan measurement that waits for the scorch
  merger to go idle; the one run here could not separate plans.
- (US-S3) The index drained more slowly after the change in one run;
  unexplained, measure with US-P1.
- (US-P1) The agreement criterion is still not met. On 2026-12-03 the
  minimum-sample rule was added to the agreement check and `report-compare`
  (gated: at least 100 samples in both runs and, for a latency, a difference
  of at least 0.1 ms; the other 55 of 115 figures are reported as
  informational, never dropped). Two `make bench` invocations of main then
  agreed on all 60 gated figures with each other, and the first invocation's
  two runs agreed, but the second's disagreed on delivered messages a second
  and the drain (12.08 against 14.10 a second, 999 messages) while another
  session's tests and a Docker VM shared the machine; docs/performance.md
  "Measured on 2026-12-03 with the minimum-sample rule". The recorded
  baselines were not replaced and v0.17.0 was not rerun. Left: rerun on a
  quiet machine and on Linux ext4. With the rule, the quiet-pass cost figures
  (19 messages a pass), the probe (7 messages) and the load sampler's CPU and
  memory (38 to 44 readings) are no longer gated; raising
  `--bench-cost-messages` to 100 or lengthening the load would gate them
  again, at the cost of run time.
- (US-P6) Several recipients and copy mailboxes in one Raft entry: k entries
  become 1 and about 3k synced writes become about 3, and a retry after a
  partial failure would stop duplicating delivered recipients. An additive
  field on `/__mailbox_deliver__/` would be ignored by an older binary, which
  would then deliver only the first recipient and silently lose the rest, so
  a safe fold needs a new command prefix (upgrade every node first), and it
  changes the deliver stage's retry, delivery reports, the new-mail notice
  and the order against forwarding and resource booking.
- (US-P6) The applied-index watermark is the third synced write per entry.
  Making it unsynced is unsafe (a lost watermark replays the delivery and
  duplicates the message under a new UID); writing it in the FSM's own batch
  removes the sync (3 to 2 per entry) but needs the log index passed to every
  apply path. The largest fsync candidate.
- (US-P6) `RaftStore.StoreLogs` syncs each entry separately; one batch with one
  sync would help under concurrent load, where entries arrive together.
- (US-P6) Durability observation: the pipeline spool and the blob store do
  not fsync at all. Not changed by US-P6.
- (US-S4) Run the soak on Linux ext4 (quick, 16 rounds, and medium); the
  Pebble split and the parts verdict are measured on APFS only.
- (US-S4) The Raft log went to 21,240 entries at the defaults in one soak
  round, above `trailing_logs + snapshot_threshold` (18,432), because the
  threshold is checked every `snapshot_interval` (120 s); the stated bound
  needs one interval's writes added, and the soak's `raft_log` byte verdict
  (an sstable estimate) still fails at the medium scale, so `make soak
  SCALE=medium` exits 5 on it alone. Judge `raft_log` in the soak on the entry
  count instead.
- (US-S4) Repeat the `auto_vacuum` `make bench` comparison on a quiet Linux
  machine before the release: on the busy machine `report-compare` flagged 13
  figures worse than 10% and the runs of each build disagreed with each other.
- (US-S4) An account that is deleted from and then never touched again, whose
  Bleve index is evicted before it merges, was not exercised by the soak.
- (US-S5) Compression decode speed on large messages (a faster decode path or
  a higher size threshold) before the default is reconsidered.
- (US-S5) Measure compression on a real mail corpus and at medium scale; the
  54% is synthetic text, and the bench's own mix saved 16.4%.
- (US-P2) A catch-up re-indexes the user's whole mailbox, not only the
  messages it missed; skip messages whose indexed state already matches.
- (US-P2) The catch-up and the start-up rebuild pass no spam score to the
  index (`spam_score` is mapped but no query uses it yet).
- (US-R2) A clean-shutdown marker left next to missing index directories is
  not detected: the start skips the rebuild and the web lists and search come
  back empty. The runbook says to delete the marker; the start could check
  that `metadata/` and `search/` exist.
- (US-R4) IMAP training runs before the tagged OK: a bulk MOVE into Junk does
  up to 120 sequential Raft applies (5 s timeout each) before the client sees
  OK. Train asynchronously with a bounded queue, or cap reports per command.
- (US-R4) One bulk client action can spend the shared 120/hour budget, which
  then silently skips web Spam / Not spam training for the hour (documented).
- (US-R4) The toolbar Spam button on a virtual mailbox (starred) is tested in
  the template only, not through the handler's resolution to the real folder.
- (US-R2) The node restore test proves password hashes travel (IMAP login),
  not app passwords or TOTP secrets.
- (US-R1) A store error in the recipient resolver or a preferences read
  before the first write still drops or skips the recipient; mark those
  temporary once their callers can tell a missing record from a failed read.
- (US-R1) A poison message that crashes the process is never counted as an
  attempt (attempts are counted on failure, not on start).
- (US-P5) Profile memory with the indexer backed up (needs a gated-indexer
  hook or a Linux machine where the pipeline outpaces the indexer), and on a
  large store; the 3.2 GB case is still unexplained. Done on 2026-12-28 with
  `BONGO_SOAK_INDEX_GATE` (US-P5 status); the 3.2 GB case did not reproduce.
  Left: a large store.
- (US-P3) The verified-credential cache holds a fixed 65,536 entries (about
  10 MiB), not a configurable or derived bound.
- (US-P3) loadgen classes a handshake-cap close on implicit TLS as
  `refused_or_closed`, the same as the connection limit; only the server
  metric `bongo_tls_handshake_refused_total` tells them apart.
- (US-P3) The web re-auth check and the TOTP backup-code compares do not go
  through the password-check cap (both sit behind a session).
- (US-P3) The per-source handshake share (a quarter of the slots) is fixed;
  a deployment behind a TCP load balancer without PROXY protocol gets a
  quarter of the handshake capacity.
- (v0.19 verification) Older bulk action log lines in
  `internal/web/handlers/mail.go` still log folder names; log a count or an id.
- (v0.19 verification) Running a filter on existing mail has no
  `docs/design` note; write one with the run guard, the caps, the action order
  and what an older node answers for `POST /settings/rules/{id}/run` (404).
- (v0.19 verification) The notes for `storage.compress_blobs`,
  `storage.min_free_inodes` and `storage.max_open_search_indexes` do not say
  that an older binary refuses a config file that sets them.
- (v0.19 CI) `TestSplitParamsLinear` (internal/attpolicy) failed twice in CI
  on one timing sample (9.6x for 4x the input); time each size several times
  and compare the best runs.
- (operator 2026-12-04) Web mail search is not intuitive to use. Review it
  with a real mailbox of many thousands of messages (the operator's own,
  imported locally, never on shared machines) and scope the changes from
  what goes wrong: what was typed, what was expected, result order, filters
  and where the search box sits.
- (v0.19 load test) Stopping the server with 616,000 envelopes in
  spool/incoming/ left orphan-gc running past the 30 s shutdown grace, so the
  stores were left open, no clean-shutdown marker was written and the next
  start rebuilt every derived index. The orphan sweep should check its
  context while walking the spool and the blob store.
- (v0.19 load test) Measure the Raft leader's delivery ceiling on one node:
  fixed-rate runs at pipeline.workers 5, 10 and 20 with
  bongo_pipeline_incoming, bongo_raft_apply_seconds and the Pebble fsync
  figures. If more workers do not deliver more, the limit is the commit path
  (see the US-P6 items above).
- (v0.19 load test, 7.6) A full rebuild grows the search index: 2.38 to
  3.55 GB at 75,000 messages (+49%), 4.54 to 11.17 GB at 300,000 (+146%).
  Each user directory keeps several overlapping .zap segments after the
  rebuild. A server near its disk limit can fill the disk after an unclean
  stop. Merge after the rebuild, or write each user's index in one pass.
- (v0.19 load test, 7.6, 7.8) A rebuild keeps every listener closed: 16
  minutes at 10,000 accounts, 61 minutes at 300,000 messages. Open the mail
  listeners first and rebuild in the background, or rebuild per user on
  first use.
- (v0.19 load test, 7.6) 4 KB messages take 8 KB on disk (1.24 GB of raw
  mail in 2.14 GB of blobs at 300,000 messages). See decision 14; record
  the figure in docs/storage.md.
- (v0.19 load test, 7.6) The bulk loader holds a user's search documents
  until the user is done, so memory grows with workers x messages per user:
  16 workers at 300 messages per user ran a 4 GB server out of memory. Bound
  it by bytes, not by user. Test tool only.
- (v0.19 load test, 7.8) The address index migration runs on every start,
  before the web listener, and took 44 s: web, CalDAV, CardDAV and /metrics
  come back about 45 s after mail. Run it once behind a marker, or in the
  background.
- (v0.19 load test, 7.8) At 0 bytes free, 150 IMAP flag changes still went
  through: the storage-low gate does not cover metadata writes (open since
  November). Pebble also logged one background error writing an .sst.
- (v0.19 load test, 7.8) Mail queued while the relay is down waits out its
  own retry timer after the relay returns (about 30 minutes in the test).
  Retry the queue for a destination once a delivery to it succeeds (open
  since November).
- (v0.19 load test, 7.4) Logins are limited to about 16 to 17 a second on 2
  vCPU (TLS handshake and bcrypt). Above that about 12,000 connections wait
  in the kernel's accept queue, clients time out after 30 s and reconnect,
  and the server spends handshakes on dead connections. Limit concurrent
  handshakes and logins, refuse early beyond the limit, and drop connections
  that timed out before handshaking them. The open-connections metric counts
  a connection only once its handshake starts, so it cannot see the queue.
- (v0.19 load test, 7.5) At 10,000 accounts, counting the messages in an
  inbox of 7,000 or more took up to 25 s (a full scan), which probably caused
  most of the 89 "NO" replies to flag changes. Keep a per-mailbox count.
- (v0.19 load test, 7.5) Two CalDAV writes answered 500 with the CPU
  saturated at 10,000 accounts; find which timeout fired.
- (v0.19 load test, 7.7) Over the 24-hour soak, resident memory rose from
  about 390 MB to 1.35 GB and stayed at 1.1 GB after the load stopped, while
  the Go heap stayed at 250 to 300 MB. At a constant 3 messages a second,
  CPU rose from about 91% to 120% (of 200%) as the data grew. Run a longer
  soak to tell cache growth from a leak, and profile where the growing CPU
  goes.
- (v0.19 load test) loadgen probe: it does not reconnect after a server
  restart, and it counts a message that arrives after its timeout as lost.
  Reconnect, and report late and lost separately.
- (v0.19 load test) report-compare: report the fsync bucket-edge figure for
  information only, give byte figures an absolute floor (both done on
  2026-12-28), and measure the
  search index after a final merge; then rerun the US-P1 agreement check on a
  dedicated-vCPU machine (ccx13).
- (v0.19 CI) Flaky tests seen in CI on 14 December 2026, each passing on
  rerun: `TestPebbleMetricsAreOptIn` (internal/store, fsync count 9 to 10),
  `TestUpdateCheckDevRoleStartsNoWorker` (internal/agent, agent not ready in
  30 s), `TestBulkLoadMatchesSMTPStore` (scripts/loadgen, port already in
  use), and `TestSplitParamsLinear` (above).
- (v0.19 CI) `runWiringAgent` (internal/agent/wiring_helpers_test.go) hangs
  until the 20-minute package timeout when the agent exits before it is
  ready: `waitAgentReady` reads the error from `done`, and the cleanup then
  waits on `done` for a value that never comes. Seen with
  `TestRequireAppPasswordsOnRealDAVRoutes`. Do not wait in the cleanup once
  the error was read.

- (operator 2026-12-17) `bongo-import` for macOS: releases ship Linux zips
  only; `bongo-import` cross-compiles for darwin/arm64 cleanly. The operator
  tries a local build first; then a Homebrew formula for the binary (darwin
  zips in the release, a tap). Release scope to be set.

- (Phase 58 review, 2026-12-17) About 85 hand-written entries in
  `documentedDefaults` (`internal/config/reference_test.go`) give the defaults
  of pointer and repeated blocks (`limits`, `pipeline.retry`, `agent_server`,
  `pipeline.stage`). No test compares them with the `Effective*` getters that
  apply the fallbacks, so they can drift. Not blocking 1.0.
- (Phase 58 review, 2026-12-17) `TestUpgradeFromV017` checks that all five
  one-time migration markers exist after the upgrade, but every marker predates
  v0.17.0, so no migration runs during the upgrade and none is tested on
  seeded input. A marker added after v0.17.0 makes
  `TestUpgradeMarkerListIsComplete` fail; that change must also seed the data
  the migration acts on. Accepted.
- (Phase 58, 2026-12-17) Under a load average above about 20 on the
  development machine, `TestBulkLoadRate` falls below its 100 msg/s floor and
  `internal/agent` and `internal/web/handlers` reach the 600 s `go test`
  timeout. All pass when rerun alone. Not seen in CI.

- (60.3 verify, 2026-12-19; `prds/verification.md`) Gaps found by the v0.20
  and v0.21 verification, fixed in Phase 61: `PipelineConfig.Validate` is never
  called (pipeline workers, max_incoming, stage names and backends pass config
  check and serve); no busy-path test for DAV or the LDAP listener; no test
  that attachment text stays out of the search index, and the 256 KiB body
  truncation can cut a UTF-8 rune; `bongo config check` missing from the
  stable command list in `docs/compatibility.md`; `deploy/LOGGING.md` stale
  after US-P2 and US-R1.
- (60.3 verify) The handshake cap (US-P3) covers implicit TLS only, not
  STARTTLS, HTTPS or the LDAP listener; `docs/design/auth.md` says so.
  Accepted for 1.0.
- (60.3 verify) Operator measurements, both done on v0.23.0 (2026-12-26 and
  27): the delivery run with the indexer keeping up (US-P2 c3, TASKS 57.3) and
  the 25,000-connection login step (US-P3 c4, load-testing.md 7.4a).
- (v0.23.0 reconnect test) `bongo_auth_busy_total` does not count logins
  refused by the limit on logins in progress per source address, and those are
  logged only at debug level, so an operator cannot see them. Count them.
- (v0.23.0 reconnect test) Nothing relates `imap.max_connections` to the
  machine's memory: at about 40,000 connections a 4 GB server was stopped by
  the kernel although the configured cap was 65,000. The default is 1,024.
  Consider a startup warning.
- (60.3 verify) If the envelope write fails after delivery and the deferred
  rewrite also fails, the envelope goes to `error/` without its delivery
  progress, so a manual requeue could deliver twice. Needs two disk-write
  failures in a row. Accepted.
- (60.3 verify) Three IMAP log lines carry a folder name
  (`internal/imap/backend.go` around lines 2047, 2242 and 2344). They predate
  US-R3; the web ones are listed under 57.8 follow-ups.
- (CI, 2026-12-19) Flaky tests, each passing on rerun:
  `TestSharedIdleSeesNewMail` (internal/imap, twice in a day) and
  `TestIMAPUIDsDescendingAreFastAndSorted` (internal/fetch, a 5 s timing
  floor under -race; it then failed four runs in a row on 2026-12-20 and was
  replaced by `TestIMAPUIDsDescendingAreSorted` and `TestSortedUIDsIsNotQuadratic`,
  which time the sort alone with a thousandfold margin), and on 2026-12-20
  `TestIMAPBodystructureBombSurvives/tls-listing` (internal/fetch: the forked
  child reported `protocol=false code=protocol_error`, so the error was
  classified as a protocol error but not wrapped as one). Look at the fetch
  tests together. Also on 2026-12-20 `TestShutdownIsIdempotent`
  (internal/agent): the dev agent was not ready within the test's 10 s under
  CI load, and the test's failure path called `Shutdown` while `Run` was still
  setting `httpServer`, which the race detector reported. A test problem:
  wait for `Run` to return (or cancel its context) before `Shutdown` on that
  path.
  On 2026-12-20 also `TestDKIMVerification` (test/integration): it sends one
  message, sleeps a fixed 2 s and then looks for it, and delivery took longer
  on a busy runner. The four still failing are planned as Phase 62.
  Phase 62 (2026-12-21) found two of them were production bugs, not test
  timing. IMAP IDLE subscribed to the notifier after the `+ idling`
  continuation, so mail delivered in between was not pushed until the client
  left IDLE; IDLE now subscribes and then diffs once. Fetch mapped the
  closed-connection error that follows a refused BODYSTRUCTURE to transient
  (about 1 in 72 Linux runs); the reader's recorded refusal now wins.
- (Phase 62 follow-ups, 2026-12-21; release scope 1.0, test-only)
  `divergedIdler` in `internal/imap/notify_e2e_test.go` can no longer set up a
  client view that differs from the store, because IDLE now catches up on
  entry; `TestIdlingClientLearnsOfExpungeInItsOwnNumbering` and
  `TestIdlingClientLearnsOfFlagChange` therefore no longer tell per-session
  numbering from store numbering (the `Notification` type, which has no
  sequence number, still prevents that regression). Find another way to build
  the divergence. `runAgentWithKeys` (admin settings wiring) and
  `runAgentUntilReady` (peer run) keep 20 s and 15 s bounds that were not
  raised for CI as the shutdown tests were. Fixed 2 s or 1 s sleeps that wait
  for delivery remain in test/integration: antispam_test.go (three, the same
  send-then-find pattern as the fixed DKIM test; a small local poll helper
  would serve all four), filters_test.go (three), vacation_test.go,
  imap_test.go and pop3_test.go; antispam_test.go:73, filters_test.go:381 and
  outbound_test.go:262 are not yet classified.
  Fixed on 2026-12-28: `divergedIdler` removes a message through a store with
  no hub after IDLE's diff has run (both tests fail again when the numbering
  comes from the store); the agent helpers wait up to 2 minutes; every sleep
  that waited for a delivery now polls, except the POP3 one, which is gone
  because QUIT answers after the deletion. The short sleeps left in
  filters_test.go and vacation_test.go check that nothing more arrives, so
  they cannot fail on a slow runner.
- (CI, 2026-12-22; release scope 1.0, test-only)
  `TestNotificationForUnknownMessageIsSkipped` (internal/imap) failed once on
  #356, a documentation change; 160 local runs with the race detector passed.
  It delivers a message silently right after `+ idling` and expects the client
  never to hear of it. Since Phase 62 IDLE diffs once after that reply, so on a
  slow runner the message lands before the diff and is correctly reported. The
  test needs to wait until the diff is done before it delivers. Fixed in
  1135b92b (a fence message).
- (CI, 2026-12-21; release scope 1.0, test-only) Port flake in the agent
  tests: `TestShutdownStopsRealWorkersWithoutCtxCancel` failed once on #353
  with "web listen: listen tcp 127.0.0.1:…: bind: address already in use" and
  passed on rerun. `testutil.FreePorts` listens on port 0, closes the
  listeners and returns the numbers, and the agent binds them later, so a test
  in another package running in parallel can take a port in between. Every
  test that calls `isolatePorts` shares this. Options: retry `NewAgent` and
  `Run` once on a bind error with fresh ports, or let the agent take
  listeners on port 0 and report the bound addresses.
  Failed again on 2026-12-26 on #371 (`TestShutdownClosesRedirectListener`), and
  `TestGossipThreeNodes` drew one port twice on `main`. Fixed on 2026-12-26: `testutil.FreePorts`
  draws from 20000 to 32000, below the range the kernel gives to ":0" listeners
  and outgoing connections, and checks TCP and UDP.
- (v0.23.0 target runs, 2026-12-26; test-only, release scope proposed: 1.0) `test/e2e`
  (build tag `e2e`) fails on v0.23.0 and `main`: it asks for HTTPS and the dev server
  answers in HTTP. No CI job or Makefile target runs it, so nobody saw it. Repair it and run it in
  CI, or delete it if `test/integration` covers the same steps.
  Fixed on 2026-12-28: the tests use HTTP, and CI (integration job) and `make test-all`
  run them (`make test-e2e`).
- (operator, 2026-12-20; release scope 1.0, checked in 60.7) Storage at scale:
  the 1.0 load test also reports storage growth per account (Pebble, SQLite,
  Bleve and blobs) at its largest size. Expected to be fine, as earlier load
  tests were. Since decision 15 the layout can change within 1.x with an
  automatic upgrade, so a problem in Pebble or the blob store becomes a layout
  change (for example along the lines of the original Bongo store), and need
  not land before 1.0.
- (60.7 load test, 2026-12-22; release scope 1.0 proposed) The header backfill
  decodes whole messages to read two headers. For each row whose MailMeta has
  no Cc or no List-Id, `headersFromBlob` (`internal/cluster/headerbackfill.go`)
  calls `mimesafe.ReadEnvelope`, which decodes every part and guesses its
  character set. After a bulk load of 75,000 messages the server, with no other
  load, used about 70% of one core on a cx23 (2 shared vCPU); about 80% of that
  was character set detection. The 200 ms pause between batches does not limit
  it much. It affects the time after a bulk load or an index rebuild, not
  normal delivery, which fills the columns itself.
  Two mail ramps on v0.21.0, one run each, the first with the pass running for
  its first five minutes and the second with it already finished: median
  delivery delay 10.0 s against 5.4 s, SMTP p95 491 ms against 442 ms, and
  about 21.0 against 22.4 messages delivered per second in those five minutes.
  Only rows written by an index rebuild or a full-queue catch-up need the pass:
  a load whose queue never filled left none.
  Fixed in 63.4 with `mimesafe.ReadHeaderEnvelope`, which was added
  for the same cost in IMAP `ENVELOPE` and reads only the top-level headers,
  with a test that both give the same Cc and List-Id. A pass that a shutdown
  cancels no longer logs "pass complete".
- (60.7 load test, 2026-12-22; release scope 1.0 proposed) Delivery to a mailbox
  with fewer than about 2,000 to 3,000 messages rewrites its whole search index
  for every batch. Bleve's merge planner counts any segment below
  `FloorSegmentSize` (2,000 documents, scorch's default, which
  `userIndexConfig` keeps) as 2,000, so a smaller index is allowed one segment
  and each new batch is merged with all of it.
  Seen in three mail ramps on v0.21.0 (cx23, 2 shared vCPU): about 22 messages
  per second delivered at about 62 ms of CPU each, below the 25 offered, then
  about 50 per second at about 23 ms. A profiled third ramp gave segment merging
  about 66% of CPU and 97% of allocated objects in the slow phase, and 10 to 15%
  of CPU after it. The ramp delivers to four mailboxes, and the change came at
  about 2,500 messages in each. It did not move with five more idle minutes
  before the ramp, so it is not a timed job. Scorch's own planner, run on a
  growing index, re-merges most of it on every batch up to 2,000 documents, on
  about half of them to 2,500 and almost never after 3,000.
  This is not limited to a bulk load: it applies to every small mailbox. How
  much it costs with real mail is not known; the test text is random words, so
  its indexes are far larger than real ones (about 5 MB for 50 messages).
  Candidate fix, not tried on the server: a lower `FloorSegmentSize`. In the
  planner alone, 100 instead of 2,000 cut the documents rewritten per document
  added from about 350 to about 6 at 2,000 documents (batches of five), for up
  to about 12 segments instead of one or two. Measure disk, open files and
  search time as well. The earlier merge-plan measurements (docs/storage.md,
  `search_pending.go`) did not vary the floor.
  Baseline of 63.1, the same day, on v0.21.0 with word text (about 1.5 MB of
  index per 50-message mailbox) and 31,500 messages at 25, then 50 a second.
  To four mailboxes: 186 of 186 probes seen, median delay 0.5 s, maximum 5.5 s,
  SMTP p95 246 ms. Spread over 1,499 mailboxes: about 11 delivered per second,
  19,816 still waiting about 90 s after the end, median delay 249 s, SMTP p95
  1,573 ms, resident memory 957 MB at most. Merging took 77% of CPU there, and
  with the open index cap raised so that nothing was evicted, 74%.
  Fixed in 63.2 with a floor of 20, not 100: below the floor every batch is still
  merged with the whole index, and on the server 100 was as slow as the default
  for these mailboxes, while 20 delivered about 45 per second at 50 offered.
  Figures and costs: docs/storage.md, "The merge floor of a per-user index".
- (60.7 load test, 2026-12-22; release scope 1.0 proposed) Character set
  guessing takes about half of the server's CPU in normal delivery (47 to 53% of
  the profiles at 25 and 50 messages per second, 8 KB plain text). enmime
  guesses for every text part, also when the part declares its character set,
  and in v1.3.0 `DisableCharacterDetection` only ignores the result: the
  guessing still runs. Delivery parses each message four times (built-in
  antispam, rules, deliver, search content). enmime v2.5.0 skips the guess when
  a character set is declared and that option is set, so moving to it removes
  the cost at its source; sharing one parse between the stages is then not
  needed. The header backfill item above has the same cost. Planned with the two
  items above as Phase 63.
  Fixed in 63.3. Both ramps of 63.1 repeated on `main` at `f17a085d9967` (63.5):
  CPU per delivered message 12 ms against 28 to four mailboxes, and 16 ms against
  about 130 spread over 1,499; the spread ramp kept up with 50 a second at about
  half of the server's CPU, with every probe seen. Merging is about 10% of CPU
  and guessing no longer shows, both under the 15% set for follow-up work. The
  new delivery limit was not reached. Figures:
  `docs/design/load-test-results-phase63.md`.
- (60.7 load test, 2026-12-22; test tooling) The load test report's "Blobs
  grown" and "Blob bytes grown" are not growth. The server sets both gauges
  only at its first blob GC pass, 15 minutes after the start, so the report
  subtracts 0 and shows the total, bulk-loaded blobs included.

- (63.3 review, 2026-12-22; release scope 1.x proposed) `mimesafe.Check` can
  count too few parts: enmime decodes an RFC 2047 word in a `boundary`
  parameter, and `multipartBoundary` considers only the literal value, so the
  parts of such a message are not counted. `FuzzCheck` finds it within seconds,
  and enmime v1 built the same tree. The depth limit still held for nested
  messages, and enmime v2 stops at 10,000 parts, so the cost is bounded. Fix:
  add the decoded boundary as a candidate and commit the input as a fuzz seed.
- (63.3 review, 2026-12-22; release scope 1.x proposed) A `text/plain` or
  `text/html` part inside a multipart that carries a `boundary` parameter is
  text to enmime v2; v1 opened it as a multipart. The attachment policy's own
  walker never looked inside such a part and relied on the parser cross-check,
  so a blocked file hidden there is no longer caught. Bongo does not offer the
  file as an attachment and a reader that follows the standard shows it as text,
  so the exposure is small. Decide whether the policy looks inside such parts,
  and pin the answer with a test.
- (v0.23.0 work, 2026-12-25; fixed in v0.23.0) Mail to a domain
  that has an address record but no MX record is never delivered. RFC 5321
  section 5.1 makes the domain itself its mail server then, and the comment of
  `lookupMXHosts` (`internal/smtp/relay.go`) says so, but `net.LookupMX` answers
  "no such host" instead of an empty list, so the message is retried until it
  bounces. Fix: treat `DNSError.IsNotFound` as an implicit MX. With DANE on and
  a signed domain the implicit MX already works.
- (v0.23.0 work, 2026-12-25; fixed in v0.23.0) `bongo-import
  directory` cannot upload contacts or calendars. `webLogin`
  (`cmd/bongo-import/directory.go`) posts the address as `username` while the
  login form reads `email`, and the uploads carry no CSRF token, which every
  role but `dev` requires. The failed login answers 200, so the tool goes on
  and can report files as imported that were not. Fix: send `email`, check that
  a session was issued, send the token, and test against a running server.

### 8.3 US-R3 dispositions (2026-12-17)

Every item in 8.2 of this PRD and of `prd-administration-v0.17.md` was checked
against the code at 242af947. Multi-node and agent items moved to
`prds/research/prd-2.0-clustering.md` (themes B and E). Items are named by
their opening words.

**Fixed in 57.8:**

| Item | Fix |
|---|---|
| (US-R1) A poison message that crashes the process | A stage panic is recovered; the envelope goes to `error/` and the worker keeps running. |
| (US-P6) Durability observation: the pipeline spool and the blob store | Spool envelopes and blobs are fsynced, file and directory, before the write is reported done. |
| (US-R1) A store error in the recipient resolver | A read failure is a temporary failure and is retried; an unknown recipient is skipped as before. |
| (US-R2) A clean-shutdown marker left next to missing index directories | The start rebuilds when `metadata/` or `search/` is missing, whatever the marker says. |
| (v0.19 load test) Stopping the server with 616,000 envelopes | Orphan GC follows the shutdown context; a cancelled pass deletes nothing. |
| (US-S2) The rebuild borrows the per-user SQLite database | SQLite is borrowed on the first mail record only. |
| (US-S4) The Raft log went to 21,240 entries | The soak judges `raft_log` by entries. |
| (v0.19 verification) Older bulk action log lines | Bulk action logs carry no folder names. |
| (v0.19 verification) Running a filter on existing mail | Design note written. |
| (v0.19 verification) The notes for `storage.compress_blobs` | Mixed-version lines added. |
| v0.17: Compose autocomplete offers disabled accounts (Directory book item, second half) | Disabled accounts are skipped. |
| v0.17: `GET /calendar/export` answers 500 | An empty calendar exports as 200 with an empty VCALENDAR. |
| v0.17: `TestSamplerScrapesAtTheInterval`, `TestIMAPFullRoundTrip` | No longer timing-dependent. |
| v0.17: The stored receive time of a message | Operator decision 2026-12-17: delivered mail stores the server's receive time. APPEND with a date and `bongo-import` keep the given date; mail fetched from a remote account keeps its Date header unless it is later than the fetch. |

**Already fixed before 57.8:** (US-P4) only the mail rebuild borrows;
(US-S1) GO-2026-5543, go-ntlmssp at v0.1.1; (v0.19 CI) `TestSplitParamsLinear`,
the 14 December flakes and `runWiringAgent` (2b4ff2f2); (v0.19 load test, 7.4)
the login rate, by US-P3; v0.17: the pipeline temporary-failure path (US-R1),
greylisting (#47), certificate reload without restart (#102), live
anti-spam and anti-virus settings (#49, #98), per-user send limits (#105),
contact and calendar export (#109), the "DESIGN ONLY" note, both
`TestPebbleMetricsAreOptIn` entries, `TestFetchPageWiredWithTester`, and the
`GET /api/gal` rate limiter (600 per user per hour, `GALRequestsPerHour`).

**Accepted for 1.0:**

| Item | Reason |
|---|---|
| (US-P4) Backfill passes reopen every account's database | Each pass runs every 30 minutes; an account with no database is not opened, and opens stay within the LRU caps. |
| (US-S2) The tag handlers re-index the message themselves | The second write is the same document, costs one blob read, and makes the tag searchable when the request returns. |
| (US-S2) Quick-scale one-at-a-time index ratio is 0.122x | The medium scale meets the 0.12x target; the quick scale is 2% over on a sample too small to gate. |
| (US-S3) A deterministic merge-plan measurement | A measurement method, not a defect; merge settings stay as shipped. |
| (US-P6) Several recipients and copy mailboxes in one Raft entry | Throughput only; a safe fold needs a new command and changes the deliver retry, so it waits for the measured delivery ceiling. |
| (US-P6) The applied-index watermark is the third synced write | Throughput only; correct as is. |
| (US-P6) `RaftStore.StoreLogs` syncs each entry separately | Throughput only; revisit if the delivery-ceiling measurement shows the commit path is the limit. |
| (US-S4) An account that is deleted from and then never touched again | The space is reclaimed when the index next opens and merges. |
| (US-S5) Compression decode speed on large messages | Compression is opt-in; the default is reconsidered after 1.0. |
| (US-P2) A catch-up re-indexes the user's whole mailbox | A catch-up runs only after the queue overflowed for that user; correct, only slower. |
| (US-P2) The catch-up and the start-up rebuild pass no spam score | No query uses `spam_score` yet. |
| (US-R4) IMAP training runs before the tagged OK | Bounded by the 120 per hour budget and stops at the first failure; only the acting client waits. |
| (US-R4) One bulk client action can spend the shared 120/hour budget | Documented; the shared budget is deliberate so a client cannot double it. |
| (US-R4) The toolbar Spam button on a virtual mailbox | The handler refuses virtual mailbox names, so a wrong link fails with 404 and cannot train another message. |
| (US-R2) The node restore test proves password hashes travel | A node restore copies Pebble whole; app passwords and TOTP secrets are profile keys like the hash. |
| (US-R1) ... or a preferences read (second half) | A preferences read error only skips forwarding; the mail is still delivered locally. |
| (US-P3) The verified-credential cache holds a fixed 65,536 entries | About 10 MiB, small for a single node. |
| (US-P3) loadgen classes a handshake-cap close | Test tool only; `bongo_tls_handshake_refused_total` tells them apart. |
| (US-P3) The web re-auth check and the TOTP backup-code compares | Both run inside an authenticated session, so they cannot be part of a reconnect wave. |
| (US-P3) The per-source handshake share is fixed | Production faces the internet directly; behind a TCP load balancer use PROXY protocol. |
| (v0.19 load test, 7.6) A full rebuild grows the search index | Only after an unclean stop; the storage-low gate refuses new mail before the disk fills. |
| (v0.19 load test, 7.6, 7.8) A rebuild keeps every listener closed | Only after an unclean stop; serving incomplete indexes would hide mail. The orphan GC fix removes the common cause. |
| (v0.19 load test, 7.6) The bulk loader holds a user's search documents | Test tool only. |
| (v0.19 load test, 7.8) The address index migration runs on every start | Startup only; the idempotent pass also restores records revoked just before it. |
| (v0.19 load test, 7.8) At 0 bytes free, 150 IMAP flag changes | The gate refuses writes that add content; flag changes, moves and deletes stay allowed so users can free space. |
| (v0.19 load test, 7.8) Mail queued while the relay is down | Delivered within one retry interval (at most 30 minutes) after the relay returns, the usual MTA behaviour. |
| (v0.19 load test, 7.5) At 10,000 accounts, counting the messages | Slow only with the CPU saturated; a maintained count touches every mailbox command (size L). |
| (v0.19 load test) loadgen probe does not reconnect | Test tool only. |
| v0.17: Account export state (memory half) | Contacts, events and tasks are small inline records; mail is streamed. |
| v0.17: `auth.ldap.auto_provision` timing | Documented; only with auto-provisioning on, and the login limiter bounds probing. |
| v0.17: S/MIME trust store | Intermediates must allow e-mail protection; a separate e-mail root store is a later feature. |
| v0.17: Distribution groups not in the CardDAV Directory book | Feature gap; groups expand in compose and at RCPT. |
| v0.17: Backups read on the running node (memory half) | One map entry per message, bounded by the result limit. |
| v0.17: The web Directory book has no per-user budget | Bounded by the per-domain cache (60 s, one fill at a time). |
| v0.17: Client-certificate login after turning off 2FA | The user registered the certificates and re-authenticates to turn 2FA off; password changes and admin resets clear them. |
| v0.17: Restore brings back mail and tag definitions only | Documented; a whole-node restore (`docs/node-restore.md`) covers the rest. |
| v0.17: `ldap_directory.port` 0 and -1 | Documented, deliberate. |
| v0.17: `TestACMEIssuesAndServesEveryListener` timed out once | One timeout on an overloaded runner; not seen since. |
| v0.17: Per-user send limits cover submission and web compose only | Generated mail uses the compose limiters, local forwards draw on the author's budget, and forwards and vacation replies keep their own hourly caps. |
| v0.17: Uuencoded bodies and `message/global` | Documented; both are rare and the scanners still see the raw message. |
| v0.17: `/admin/version` | Domain admins see build info only; the update-check status is global-admin only. |

**Moved to 2.0** (`prd-2.0-clustering.md`): v0.17 account export state is
node-local (theme B); v0.17 backups read on a follower that can lag (theme B);
v0.17 `DepositMessage` trusts caller flags (theme E); the registration
listener's connection cap and log rate limit (theme E, `agent_server`).

**Open for the operator** (measurements on the load-test VMs or a decision):
(US-S1) full-scale storage report; (US-S3) 100 KiB per account on Linux and the
index drain speed; (US-P1) agreement criterion; (US-S4) Linux soak and the
`auto_vacuum` comparison; (US-S5) compression on a real corpus; (US-P5) memory
with the indexer backed up; operator review of web search; the delivery
ceiling; (7.6) 4 KB messages take 8 KB on disk, which contradicts decision 14's
2.8% block rounding, so confirm before decision 14 stands; (7.5) the two CalDAV
500s; (7.7) the 24-hour memory rise; report-compare fsync figure; the v0.17
native-speaker check (US-Q3); the infra repo's "behind Traefik" comment
(InfraWork). These stay open and do not block US-R3.

**Items added to 8.2 after the triage** (60.3, 2026-12-19):

| Item | Disposition |
|---|---|
| (operator 2026-12-17) `bongo-import` for macOS | Done by US-C4 in v0.21.0 (darwin zips); only the tap push is open, see US-C4. |
| (Phase 58 review) About 85 hand-written entries in `documentedDefaults` | Accepted for 1.0. |
| (Phase 58 review) `TestUpgradeFromV017` checks markers that all predate v0.17.0 | Accepted (as recorded). |
| (Phase 58) Load average above about 20 | Accepted: a development machine limit, not seen in CI. |
| (60.3 verify) items above | Phase 61, or accepted as stated. |

**New follow-ups found by 57.8** (not blocking 1.0):
- Thirteen single-message web log lines in `internal/web/handlers/mail.go`
  still carry a folder name (auto-mark-seen, mbox import, flag, move,
  archive, tags, delete, spam). 57.8 removed them from the bulk path only.
- Measure the new spool and blob fsyncs on Linux ext4 (the bench in
  `docs/storage.md` is darwin only), and consider skipping the directory sync
  for the intermediate `processing/` writes, which replay idempotently.
- The offline bulk loader turns the per-blob flush off
  (`BlobStore.SetDurable(false)`); an interrupted or power-cut load is
  reloaded, which the bulk marker already forces.
