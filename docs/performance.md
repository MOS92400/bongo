# Performance: startup and open files

This page records what the server holds open at startup and during background
work, how that was measured, and how to size the open-file limit. It is the
report the v0.19 criteria call the "US-P1 report" for the startup and open-file
part; when US-P1 lands with its own report, this page stays the reference for
those figures and the report links here.

## What was and was not true

The per-user SQLite databases and per-user search indexes were already held in
least-recently-used caches with a cap, so the number open at once was bounded
before this change. Measured on the old code, the peak was exactly the cap
(256 databases, 128 search indexes) and never higher. This change did not fix an
unbounded count. What it fixed:

- **Background walks flushed the hot set.** The header backfill, the preview
  backfill and the derived-index rebuild visit every account. Each visit moved
  the account to the front of the cache and evicted the oldest entry, so one
  pass replaced everything live traffic had warmed, and then held the cap's worth
  of descriptors (about 1,300 at the default cap) for as long as the pass ran.
- **A held database could be closed under its user.** `OpenUser` returned a bare
  pointer. Another request opening a database at the cap could evict and close
  it while the first request still used it. A test on the old code
  (cap 2, hold one database, open two more, query the held one) fails with
  `sql: database is closed`.
- **The search index cache had no key.** Its cap of 128 was fixed in code.

Now every use of a database or index holds a reference. Eviction skips entries in
use, and an open at the cap with every entry in use waits for a release, so the
cap is a true limit. Background walks borrow a database per batch (backfills) or
per account (rebuild) without promoting it, and the last release closes a
database the walk had to open. Shutdown closes everything and does not wait for
references, so a leaked reference cannot hang it.

The leader's per-account sweeps (orphan users, orphan mail, ghost trees, aged
send-log, vacation, reminder and device-link keys, orphan grants, the usage
recompute) and the two reconcile functions that run before Raft starts read
only Pebble and `system.db`. A test counts opens during each and asserts none.

Not changed: `WithIdleTimeout` sets an idle time that nothing reads (observed,
left alone), and the SQLite connection pool size is unchanged.

Open-file cost of a backfill pass is now tiny, but it is not free in time: a
pass opens each account's database once per batch instead of finding it cached,
and the search rebuild opens each index once. The figures below show what that
cost on this machine.

## Descriptors per open database and index

`go run ./scripts/startupbench -fdprobe 100` opens 100 user databases and 100
search indexes, uses each once (a write and a read), and counts `/dev/fd`:

| Item | Descriptors each |
|------|------------------|
| User SQLite database, after one write and one read | 3.00 (db, `-wal`, `-shm`) |
| User SQLite database, after four concurrent reads | 6.25 to 6.93 (the pool keeps extra connections, each with its own descriptors) |
| Search index, one document and one search | 2.00 |
| Search index, six documents and one search | 2.07 |

So the old comment "about three file descriptors" was right for a quiet
database and low by about a factor of two under concurrent use. A search index
holds fewer than a database on this machine at these sizes.

Larger indexes keep more segment files open: one descriptor per segment plus one
for `root.bolt`. Since the merge floor of per-user indexes is 20 documents
(docs/storage.md), measured with `loadgen merge-floor --batch 1` once the index
had settled (same machine, macOS 27.3, Go 1.27.5):

| Messages in the index | 500 | 2,000 | 5,000 |
|---|---|---|---|
| Descriptors, merge floor 20 | 10 | 20 | 22 |
| Descriptors, scorch's default floor of 2,000 | 2 | 2 | 3 |

A merge in progress holds a few more for a moment (not measured). Above 5,000
messages nothing was measured; scorch's planner would allow about 29 at 20,000
messages, 34 at 100,000 and 44 at a million (computed from `CalcBudget`).

**Sizing `RLIMIT_NOFILE`.** Take the two caps and multiply by the worst case,
then add the listeners, connections and Pebble:

    open files > 7 x max_open_user_dbs + 45 x max_open_search_indexes
                 + connections + Pebble (a few hundred) + 256 spare

With the defaults (256 and 128) that is about 8,200 plus connections. The 45 is
the planner's allowance for a million-message mailbox; where mailboxes stay under
about 5,000 messages, 25 is enough (about 5,600). Raising
`storage.max_open_search_indexes` is only worth it when
`bongo_search_index_evictions_total` climbs steadily.

## Method

Machine: Apple Mac15,8 (MacBook Pro, M3 Max, 16 cores, 64 GiB), macOS 27.2.1
(build 26B131), APFS, Go 1.27.4 darwin/arm64, base commit `2dfa725` (v0.18.0)
plus this change. Raise `ulimit -n` first (the runs used 65,536).

Linux ext4 figures are still to come. On macOS `fsync` is `F_FULLFSYNC`, which is
slow, and the rebuild times below are dominated by it; do not read them as
Linux numbers. Each figure is one run. Run-to-run spread on this machine was
large (the 1,500-account seed took 17 and 33 minutes in two runs, the rebuild 11
to 17 minutes), so use the descriptor counts, which did not vary, and treat the
times as indicative only.

Commands:

    go build -o startupbench ./scripts/startupbench
    ./startupbench -accounts 1500 -msgs 3 -dir DIR -keep -observe 1s -phases ""   # seed
    ./startupbench -accounts 1500 -dir DIR -reuse -keep -observe 30s              # measure
    ./startupbench -accounts 10000 -msgs 0 -dir DIR -keep -observe 1s -phases ""
    ./startupbench -accounts 10000 -dir DIR -reuse -keep -observe 30s

The harness builds the data directory through the real agent (single node, server
role, accounts through `auth.CreateUser`, messages through `store.DeliverMail`;
bcrypt at minimum cost while seeding only), then starts the agent over it three
ways: a clean restart (marker present), a full rebuild (marker removed), and one
header plus preview backfill pass with the batch pause set to zero over rows
marked pending. Descriptors are sampled every 50 ms. Open counts are the
managers' own counters.

"Before" is v0.18.0 with only counters and the pause setter added, built from
`git archive` of the base commit. "After" is this change. Both ran on the same
seeded directory for 10,000 accounts; for 1,500 accounts "before" ran on a
directory seeded by the first batch and "after" on one seeded again from the same
generator (the first "after" run, before one reopen was removed from the
backfill, took 16m40s for the rebuild and 9m58s for the pass; the figures below
are the final code).

## Results

### 1,500 accounts, 3 messages each (4,500 messages), default caps (256, 128)

| Phase | Version | Ready after | Peak descriptors | SQLite opens, peak open | Search opens, peak open |
|-------|---------|-------------|------------------|-------------------------|-------------------------|
| Clean restart | before | 2.8 s | 1,306 | 1,500, 256 | 0 |
| Clean restart | after | 2.3 s | 40 | 738, 2 | 0 |
| Full rebuild | before | 10 m 52 s | 1,060 | 1,813, 256 | 1,500, 128 |
| Full rebuild | after | 11 m 49 s | 41 | 3,452, 2 | 1,500, 1 |
| One backfill pass | before | 6 m 19 s | 786 | 3,000, 256 | |
| One backfill pass | after | 12.0 s | 23 | 3,000, 1 | |

Baseline before start was 6 descriptors (23 for the standalone pass). The clean
restart's open counts include the start-of-run header and preview backfill
passes, which walk every account.

### 10,000 accounts, no seeded mail (a few hundred hold a welcome message), default caps

Seeding took 18 min 54 s. The accounts carry no mail so the rebuild and pass
time is account walking, not message indexing.

| Phase | Version | Ready after | Peak descriptors | SQLite opens, peak open |
|-------|---------|-------------|------------------|-------------------------|
| Clean restart | before | 2.7 s | 626 | 181, 181 |
| Clean restart | after | 1.8 s | 40 | 6,816, 2 |
| Full rebuild | before | 8 m 21 s | 1,166 | 383, 256 |
| Full rebuild | after | 5 m 54 s | 41 | 972, 2 |
| One backfill pass | before | 5 m 21 s | 784 | 20,000, 256 |
| One backfill pass | after | 4 m 25 s | 26 | 20,000, 1 |

Reading these:

- Peak descriptors during startup and background passes fall from 600 to 1,300
  to about 40, independent of account count, and the peak open count of
  databases falls from the cap to 1 or 2 (search indexes from 128 to 1).
- Ready time on a clean restart did not get worse and was not meaningfully
  better. Time to ready after a full rebuild is dominated by writing the search
  and SQLite indexes; the 1,500-account figures differ by about 1 minute either
  way and the 10,000-account no-mail figure improved, all within the run-to-run
  spread seen on this machine. No claim is made that the rebuild is faster.
- The cost is opens: the same walk now opens more databases (backfill: once per
  batch per account, 20,000 for 10,000 accounts across both passes; the old code
  opened the same number but kept 256 open). Opening runs the schema statements,
  so the clean restart does more work in the background after it is ready.
  A later change could skip accounts with nothing pending without opening them.

## Login caps and the verified-credential cache

A reconnect wave is limited by CPU: a login is a TLS handshake plus a bcrypt
comparison, about 16 to 17 a second per vCPU (`docs/design/load-test-results-v0.19.md`).
Past that rate, connections queue behind the CPU, clients time out and retry,
and the open count falls. Bongo caps the two costs per node so that a login
either proceeds or is refused at once, with a temporary error the client retries.

| What | Key (block `limits`) | Default | Over the cap |
|---|---|---|---|
| Concurrent password checks (bcrypt) | `auth_concurrency` | `GOMAXPROCS` | After `auth_wait` (3s): IMAP `NO [UNAVAILABLE]`, POP3 `-ERR [SYS/TEMP]`, SMTP submission `454 4.7.0`, CalDAV/CardDAV and web login `503`, LDAP directory bind `busy (51)`. Not a failed login: no lockout counter moves. |
| Concurrent implicit-TLS handshakes (IMAPS 993, POP3S 995, SMTP submissions 465) | `tls_handshake_concurrency` | 2 x `GOMAXPROCS` | After `tls_handshake_wait` (3s) the connection is closed with no bytes sent (nothing can be said before the handshake) and counted in `bongo_tls_handshake_refused_total`. |

`auth_wait` and `tls_handshake_wait` are Go durations above 0 and at most 30s;
`auth_concurrency` and `tls_handshake_concurrency` are 1 to 4096, and 0 derives
the default. All four are restart class. STARTTLS handshakes (IMAP 143, POP3
STLS, SMTP 587) are not capped, and SMTP port 25 has neither cap. The metrics
are `bongo_auth_busy_total` and `bongo_tls_handshake_refused_total{protocol}`.
An older binary stops at startup on the `limits` block: upgrade every node
first.

One source address may hold at most a quarter of the handshake slots (at
least one); this share is fixed. Behind a TCP load balancer without PROXY
protocol, or a large NAT, every client shares one address and gets a quarter
of the handshake capacity. A client that sends no ClientHello within 5
seconds holds no slot.

A successful IMAP, POP3 or SMTP login is also cached for 5 minutes per account
and credential, as DAV already was (`docs/design/auth.md`, "Verified-credential
cache"), so a client that opens several connections pays bcrypt once. A cache
hit takes no password-check slot. The cache is memory only, keyed by an HMAC of
the credential, ends on a password change, an app password revoke, a disabled
account and a change of `require_app_passwords`, and holds up to 65,536 entries.

Measured on v0.23.0 with 2 shared vCPU and 4 GB: 25,000 clients that connected
within one minute were all logged in after about 4.5 minutes, with no timeouts. With
the login cache filled it took about 1.5 minutes. 25,000 idle connections used up to
2.4 GB (`docs/design/load-test-results-v0.23.0.md`, "Reconnect wave"). Keep
`imap.max_connections` at a number the memory can hold: about 40,000 connections
were too many for 4 GB.

## Known follow-ups

- Backfill passes reopen every account's database once per batch, whether or
  not it has anything pending: at 10,000 accounts that is 6,816 opens after a
  clean restart and 20,000 for one backfill pass. Skipping accounts with
  nothing pending, without opening them, is the fix.
- Only the mail rebuild (`rebuildMail`) borrows handles. Events, contacts and
  tasks rebuild through the foreground wrappers, so they can still promote
  accounts through the LRU and evict ones in use. This happens at startup only
  and stays within the caps.
- `DeleteUser` (user databases and search indexes) now holds the manager
  mutex while it removes the account's files. The hold is short and
  intentional: it stops a concurrent request from reopening the database or
  index between the close and the removal.

## Not changed or not measured

- Linux ext4: still to come.
- One run per cell; no confidence interval.
- The two caches are node-local. Nothing here is written to Raft or Pebble, no
  key or proto field was added, and mixed-version clusters are unaffected.
- `storage.max_open_search_indexes` is new (default 128, range 1 to 4096,
  restart class). The default keeps today's behaviour. It exists so an operator
  who raises `storage.max_open_user_dbs` for many active accounts can budget the
  descriptors of both caches together and raise the search cap when its eviction
  counter climbs.

## Search indexing keeps up with delivery (US-P2)

Indexing is batched per user (one Bleve batch for many messages) and a message's
indexed body is capped at 256 KiB (`store.MaxIndexedBodyBytes`). A full indexer
queue no longer slows delivery: the apply never waits for it and never indexes
inline; it marks the user, and the indexer re-indexes that user from Pebble
later (`docs/design/search.md`, "A full queue: catch-up from Pebble"). Search
lag is `bongo_search_index_backlog`, `bongo_search_index_oldest_pending_seconds`,
`bongo_search_index_catchup_users` and `bongo_search_index_catchups_total`, and
the `/admin` dashboard shows it to a global admin.
A catch-up re-indexes the user's whole mailbox, not only the missed messages,
so on a large mailbox it can hold the indexer for minutes.

The target for 1.0 is 50 messages a second delivered on 2 shared vCPU and 4 GB,
with 95% of the mail searchable within 5 seconds and none missing. v0.23.0 meets it
(`docs/design/load-test-results-v0.23.0.md`). How it is measured is in
`docs/load-testing.md` ("Delivery with the index keeping up").

## Memory under backlog (US-P5)

Status: measured on Linux with both queues full (see "Both queues full, on
Linux" below): peak resident memory was 432 MiB. The bound for that run is
512 MiB (set on 2026-12-28). This section lists what is bounded, by what, and what could
explain the one unexplained observation.

### Profiling tools (nothing new was added)

`telemetry.pprof` mounts `net/http/pprof` on the loopback control router only
(`internal/agent/pprof.go`; `TestNoServerServesDefaultServeMux` guards the
public side). The Go collector is registered, so `go_memstats_*` and
`process_resident_memory_bytes` are on `/metrics`. Split RSS into Go heap
(`go_memstats_heap_inuse_bytes`), non-Go anonymous memory (anon RSS minus the memory Go
retains, `go_memstats_sys_bytes` minus `go_memstats_heap_released_bytes`) and file-backed memory. A heap profile alone cannot
explain RSS, because two holders are invisible to it: the SQLite page cache
(the modernc driver allocates through its own libc emulation, outside the Go
heap) and mmapped Bleve zap segments and bbolt files (file-backed, reclaimable
by the kernel). Record the OS of every figure: macOS RSS is not comparable
with Linux anon and file figures.

### Memory budget

Worst cases at the default caps. "Bound" is what the code enforces; the last
column is a formula, not a measurement.

| Component | Bound | Worst case at defaults |
|---|---|---|
| Pebble block cache | `storage.pebble.cache_size` (256MB) | 256 MiB, **inside the Go heap** in release binaries and the image: both are built with `CGO_ENABLED=0`, and Pebble v1.1.5 then allocates cache values with `make` (`internal/cache/value_normal.go`). It is counted in `go_memstats_heap_inuse_bytes` and `GOMEMLIMIT` covers it. Only a cgo build puts it in C memory outside the Go heap |
| Pebble memtables | Pebble v1.1.5 defaults, not set by Bongo: `MemTableSize` 4 MiB x `MemTableStopWritesThreshold` 2 | 8 MiB, inside the Go heap in a `CGO_ENABLED=0` build (`internal/manual.New` is `make` without cgo); the local profile shows 8 MB there |
| SQLite page caches | `storage.max_open_user_dbs` (256) x 1 connection (`SetMaxOpenConns(1)`) x `sqliteCacheSizeKiB` (2048 KiB, explicit `PRAGMA cache_size`) | 512 MiB, outside the Go heap and outside `go_memstats_sys_bytes`: modernc's libc `malloc` takes anonymous `mmap` pages through `modernc.org/memory`. A cache only fills to the size of its database, so small mailboxes stay well below 2 MiB each. `system.db` adds one more cache |
| Bleve indexes | `storage.max_open_search_indexes` (128) x per-index cost; unpersisted scorch segments stay in memory while the single persister worker lags (`NumPersisterWorkers` 1) | per-index anon cost not yet measured; zap and bbolt mmap is file-backed and counted separately |
| Indexer queue | `indexQueueDepth` 4096 commands; a full queue marks the user for catch-up from Pebble instead of blocking Apply (catch-up state is per user) | 4096 x size of one `RaftCommand`; composite deliver and append commands carry `MailMeta` and a blob reference, not message bodies. The largest payload is not yet measured |
| Pipeline | `pipeline.workers` (5) x one message in flight each | 5 x `smtp.max_message_size` (25MB) = 125 MiB if a worker holds a whole message; the spool is a directory, not memory. Checked: `spool.List`, which reads every envelope, has one caller, the error-purge path (`internal/pipeline/errorpurge.go`), and none on the incoming path. Whether a stage holds more than one copy of a message per worker is unconfirmed and not profiled |
| Verified-credential cache | `verifiedCacheMax` 65,536 entries x about 150 bytes (`docs/design/auth.md`) | about 10 MiB |
| Go GC headroom | no `GOMEMLIMIT`: the heap can reach about twice the live heap before a cycle ends | up to 2x the live Go heap |

Total anonymous worst case at defaults, adding the rows with a figure: about
256 + 512 + 125 + 10 MiB, plus the Go live heap times two, plus the unmeasured
Bleve and queue rows. Set `GOMEMLIMIT` (a soft limit on the Go heap) in the
systemd unit or the compose `environment` as the operator's tool when the
machine has a hard limit. In a release build it covers the Pebble block cache
and memtables, so set it above 256 MiB plus the live heap or the GC will run
continuously; it does not cover the SQLite cache, so leave room for that too. No config key was added: the SQLite cache is a constant because 2 MiB per
open database fits every deployment, and `max_open_user_dbs` already scales it.

What changed in this task: the SQLite page cache size was SQLite's default
(2 MiB, implicit). It is now explicit in `internal/store/metadata.go` as 2048 KiB, and
`TestSQLiteCachePragmas` reads it back so a driver or default change cannot
move the budget unnoticed. SQLite's own default is 2000 KiB, so the value is
about 2% larger and close to the old one; throughput is not expected to change
and was not measured. `mmap_size(0)` is also written out, but it is already the
default, so it documents the choice and guards nothing; a smaller value was not chosen without a throughput
measurement, because the index worker is single. Existing files are unaffected
(`page_size` and `auto_vacuum` were not touched). No scorch option was added:
`MemoryPressurePauseThreshold` and the persister nap options would be tuning
without a measurement, and changing them reaches existing indexes.

Older binaries: nothing here is written to Raft or Pebble and no config key
exists, so mixed-version clusters are unaffected.

### The 3.2 GB observation

One dry run (no memory limit, 20 accounts, pipeline backlogged after 22,000
messages) reached 3.2 GB resident and was not repeated. It predates the
rebuild fix (#298) and the indexer change (a full queue no longer blocks
Apply). These are candidates ranked by evidence, not a settled cause:

1. Go GC headroom with no memory limit, on top of a live heap that grew with
   the backlog. Consistent with RSS well above live data; it needs a repeat
   with `go_memstats_heap_inuse_bytes` beside RSS to confirm.
2. The indexer blocking Apply with a deep backlog and unpersisted scorch
   segments held in memory while the persister lagged. The first part is fixed
   by 57.3; the second is bounded only by the rate of the persister.
3. mmapped Bleve segments and bbolt files counted in RSS. These are
   file-backed and reclaimable, so they inflate RSS without being a leak.
4. Pebble memtables in addition to the block cache. Ruled out as a large
   holder: they are 8 MiB at the defaults (see the budget table).

Not an explanation: the SQLite and Bleve open-handle caps. With 20 accounts
`max_open_user_dbs` (256) and `max_open_search_indexes` (128) were never
reached, so the 512 MiB SQLite worst case could not have been in play.
Repeating the run with the step in section 7.7a will say which candidate held
the memory.

### Local profile (2026-12-16, development machine)

Setup: one `bongo serve` (server role, loopback only, `telemetry.pprof` and
Prometheus on) on an Apple silicon Mac, 16 cores, 64 GiB, macOS. The binary
was built like a release (`CGO_ENABLED=0 go build -trimpath`) from the
`feat/memory-bounds` working tree. Configuration as `loadgen bench` writes it,
except `pipeline.workers = 32`: with the default 5 the pipeline drained at the
same rate, about 25 messages a second, so the setting changed nothing measured.
200 accounts were created with `loadgen seed`, then `loadgen smtp` offered 100
messages a second (16 KiB bodies, 64 connections) to all 200 for 14 minutes,
followed by 4 minutes of drain. The spool already held 4,904 messages at the
start. 60,870 messages were accepted; 23,129 were deferred with 4xx once the
spool reached `pipeline.max_incoming` (50,000) at about 10 minutes. Samples
every 2 minutes; heap profiles (`inuse_space`) at 0, 6, 14 and 18 minutes.

All figures are macOS and MiB. RSS is `ps -o rss`, which on macOS includes
shared text pages; footprint is the `vmmap -summary` physical footprint.
Go retained is `go_memstats_sys_bytes` minus `go_memstats_heap_released_bytes`.
Non-Go anonymous memory is the dirty size of the `Untagged` `vmmap` region
(where both the Go heap and modernc's `mmap` pages live) minus Go retained.
File-backed is the resident `mapped file` region (Bleve and bbolt `mmap`).

| Minute | Spool waiting | RSS | Footprint | Go heap in use | Go retained | Non-Go anon | File-backed |
|---|---|---|---|---|---|---|---|
| 0 | 4,904 | 212 | 132 | 60 | 96 | 23 | 21 |
| 2 | 14,761 | 234 | 178 | 75 | 114 | 48 | 21 |
| 4 | 24,729 | 225 | 179 | 75 | 114 | 39 | 22 |
| 6 | 35,036 | 237 | 185 | 71 | 122 | 43 | 22 |
| 8 | 45,548 | 247 | 190 | 95 | 134 | 38 | 22 |
| 10 | 50,039 | 267 | 199 | 92 | 134 | 50 | 23 |
| 12 | 50,005 | 261 | 209 | 90 | 143 | 49 | 23 |
| 14 (load ends) | 49,360 | 277 | 206 | 90 | 131 | 59 | 23 |
| 16 | 46,268 | 277 | 220 | 96 | 143 | 61 | 24 |
| 18 | 42,829 | 306 | 225 | 86 | 134 | 75 | 24 |

Search indexer: `bongo_search_index_backlog` was 986 (oldest 50 seconds) at
minute 0 and 0 in every later sample; `bongo_search_index_catchup_users` and
`bongo_search_index_catchups_total` stayed 0. `bongo_search_indexes_open`
stayed at its cap of 128, so indexes were evicted and reopened throughout.

Top of the heap profile at minute 14 (62 MB sampled in use):

| In use | Holder |
|---|---|
| 13.2 MB | `enmime.parseTextOnlyBody`, under `FSM.indexChunk` -> `store.MailIndexContent`: messages parsed for the index chunk in progress |
| 12.5 MB (cumulative) | Bleve scorch `mergerLoop` -> zap `mergeSegmentBases`: a segment merge in progress (vellum builder, registry) |
| 8 MB | Pebble `internal/manual.New`: the two memtables |
| 6.5 MB | go-i18n message catalogue, fixed after start |
| 2 to 6.5 MB | Pebble `cache.newValue`: the block cache (6.5 MB at minute 18) |
| 0.5 MB | `SpoolStore.scanIncoming`: the 1,024-name dequeue batch |

Compared with minute 0, the profile at minute 14 grew by 25.6 MB, all of it in the
in-flight index parse and the Bleve merge buffers. Nothing in the heap scales
with the spool depth.

Conclusion: under a pipeline backlog of 50,000 messages the Go heap
plateaued: 86 to 96 MiB in use from minute 8 on, and 131 to 143 MiB
retained from the OS (GC headroom about 1.5x, not 2x). Non-Go anonymous
memory grew from 23 to 75 MiB and kept growing after the load stopped while
delivery continued. Its growth follows the per-user SQLite files (201
databases, 21 MiB at minute 12 and 29 MiB, or 78 MiB with WAL and shared-memory
files, at minute 18), which is consistent with the page caches filling up to
each database's size. That attribution was not measured directly, and no
cache reached its 2 MiB cap, because no database exceeded 0.15 MiB.
File-backed memory stayed near 24 MiB. No unbounded holder was found.

What this run did not cover: the indexer was never backed up past 986
commands, because on this machine the pipeline is the bottleneck (a CPU
profile shows it waiting in `fcntl` and `fsync` syscalls, macOS full-sync
writes), so the 4,096-command queue, catch-up and a lagging scorch persister
(candidate 2) were not exercised. The store was small (Pebble 25 MiB, so
the block cache held 6.5 of its 256 MiB), so neither the block cache nor the
SQLite caches reached their caps, and the run lasted 18 minutes, not 30.
The 3.2 GB observation was not reproduced and its cause is not shown by this
run. Candidate 4 is ruled out by size. Candidate 1 alone would need a live heap far
above the 90 MiB seen here.

### Both queues full, on Linux (2026-12-28)

Setup: a `soakhooks` build of main after v0.23.0 (linux/arm64,
`CGO_ENABLED=0`), default configuration with IMAP and POP3 off, in a
container limited to 2 CPUs and 4 GiB without swap, on the Docker virtual
machine of an Apple silicon Mac that other work shared. The index worker was
held with `BONGO_SOAK_INDEX_GATE` while `loadgen smtp` delivered, then
released (`docs/load-testing.md` 7.7a). Samples about every 5 seconds from
`/proc/1/smaps_rollup` and `/metrics`. One run of each case; MiB.

| | 200 accounts, 16 KiB | 20 accounts, 16 KiB | 20 accounts, 1 MiB |
|---|---|---|---|
| Offered | 400/s for 300 s | 300/s for 74 s | 40/s for 120 s |
| Accepted (the rest deferred with 4xx or not sent) | 78,232 | 22,044 | 4,799 |
| Peak spool waiting | 50,027 (the cap) | 16,220 | 30 |
| Peak index queue | 4,097 (full) | 4,097 (full) | 4,097 (full) |
| Peak users awaiting a catch-up | 200 | 21 | 20 |
| Peak RSS while the indexer was held | 160 | 88 | 134 |
| Peak RSS while it caught up | **432** | 157 | 377 |
| Peak anonymous | 343 | 108 | 344 |
| Peak Go heap in use | 140 | 64 | 227 |
| Peak non-Go anonymous | 176 | 41 | 50 |
| RSS 20 s after the drain | 356 | 145 | 114 |

- A backlog itself costs little: with the spool at its cap, the index queue
  full and every user marked, RSS stayed level for over three minutes. The
  queue holds metadata, and a marked user costs one map entry.
- The peak comes while the indexer works. With small messages most of the
  growth is SQLite page caches: in the 20-account run the non-Go part
  levelled off at 41 MiB for 21 open databases, the 2 MiB cap for each. In
  the 200-account run it was still growing, towards at most 402 MiB, when
  the mail ran out.
- With 1 MiB messages the peak is the Go heap: bodies being read and parsed
  for the index. It fell back as soon as the queue drained.
- The 3.2 GB case (20 accounts, 22,000 messages) was repeated in the second
  column and peaked at 157 MiB. Its cause was not observed directly. It
  predates the rebuild fix (#298) and the catch-up that replaced indexing in
  the apply; what remains does not reproduce it.

Not covered: mailboxes larger than about 1,100 messages, client
connections during the backlog, more accounts than the 256 open databases and
128 open indexes allow, and amd64. The v0.23.0 delivery runs, with 1,500
accounts and almost no backlog, reached 1,294 MB RSS on two shared vCPUs, so 512 MiB
is a bound for this run and not a sizing figure.

## Baseline benchmark

`loadgen bench` is the fixed short benchmark that any change can be checked
against. It runs a bongo binary as a child process (it never links server
code, so the same command measures v0.17.0 and a new build), on a seeded store,
and writes a JSON report with a Markdown summary beside it.

```sh
make bench [BONGO=bin/bongo] [OUT=bench-report.json] [RUNS=2] [LABEL=dev]
make bench-compare A=baseline.json B=candidate.json
```

`make bench` builds `bin/bongo` first when `BONGO` is not given. The same thing
without make:

```sh
go run ./scripts/loadgen bench --target-allow 127.0.0.1 --test-domain bongo.test \
  --bench-bongo-bin ./bongo --bench-dir /var/tmp/bongo-bench \
  --bench-label v0.19.0 --bench-runs 2 --bench-out bench-report.json
```

`--bench-dir` must be empty or absent and outside any git repository; it holds
the seeded mail, a generated self-signed certificate and a 0600 session secret
(the secret reaches the server through its environment, never its arguments)
and is removed afterwards unless `--bench-keep` is given or the run failed.

### What a run does

1. Writes a single-node server-role config on loopback with only keys that
   v0.17.0 and later builds both accept (a test pins the key list), on ports
   picked once. A single node stores its own Raft address, so every run restarts
   on the same ports.
2. Seeds once with the existing seed code (default 20 accounts x 25 messages in
   the default size mix, 500 messages over SMTP), appends one 4 KiB and one 1
   MiB message to a dedicated account for the fetch pass, waits for the server
   to deliver and index everything, stops it cleanly and keeps the bytes.
3. For each run, from a fresh copy of those bytes: clean start timed from exec
   to `/metrics` and the IMAP greeting both answering, an idle wait, then SMTP
   offered at 100 messages a second for 10 s (above what any build here
   delivers, so the run measures the server) with IMAP clients, DAV clients, the
   delivery probe and a 2 s `/metrics` sampler beside it. The clients and the
   probe start 3 s earlier and end with the SMTP load. Then a wait until the
   server has delivered and indexed what it accepted, the fetch pass, a clean
   stop and a walk of the data directory, and a second start with the
   `derived-indexes.clean` marker removed (the rebuild start) for idle readings.

### What each figure means

| Figure | How it is computed |
|---|---|
| Delivered messages a second, index keeping up | Messages the SMTP generator got accepted, over the time from the first send until the pipeline spool (every file under `spool/` except `quarantine/` and `error/`), `bongo_queue_depth` and `bongo_search_index_backlog` were all empty on four looks 250 ms apart. The backlog gauge alone is not enough: when the indexer queue is full the server does not queue the message and does not index it inline; it marks the user for a catch-up from Pebble, so `bongo_search_index_catchup_users` (also required to be empty) shows the work the backlog gauge no longer counts. The report also carries `index_lag_at_end`, the three search lag gauges read right after the drain wait. |
| Drain | The part of that window after the last message was accepted. |
| Search lag, delivery delay | The delivery probe: one message every 2 s to its own account, timed until visible over IMAP and until found by SEARCH. Under this burst the lag is the index backlog. |
| IMAP login and command latency, DAV latency | The `clients` summary (p50, p95, p99), from a log-linear histogram with about 6% resolution (log2 buckets, which read up to 2x high and moved in steps of 2x, before v0.19). DAV uses Basic auth with a password check on every request, so its login is the first authenticated request of each DAV client (`dav_login`); the other DAV operations are its commands. |
| Fetch small, large | After the settle wait (5 s), 10 discarded warm-ups and then 5 blocks of 200 `UID FETCH BODY.PEEK[]` of the 4 KiB and the 1 MiB message on one connection; p50 and p99 are the median of the 5 blocks' exact p50 and p99, so one block disturbed by the server's background work does not set the figure. Before v0.19 it was one block of 200, straight after the drain. |
| Startup, clean and rebuild | Time from exec to ready (above). The rebuild start re-indexes all mail before it listens, so it grows with the store. |
| Resident memory, open files | During the load from the sampler (avg and max), and idle after each start, from `process_resident_memory_bytes` and `process_open_fds`. If the server did not expose them the benchmark reads the process from the operating system and the report names the source. |
| Raft writes, FSM applies, WAL fsyncs per message | Growth of `bongo_raft_apply_seconds_count`, `bongo_raft_fsm_apply_seconds_count` and `bongo_pebble_wal_fsync_seconds_count` between a scrape before the SMTP load and one after the drain (one process lifetime), over accepted messages. The window also holds the probe's and the clients' writes. A counter that went backwards, or no accepted message, gives "not measured" with the reason, never a number. |
| Disk | A walk of the benchmark's own data directory after the clean stop (the US-S1 classifier): allocated and apparent bytes, files, bytes per message, the ratio to the raw seeded bytes, and each component. It includes the fixed cost of an empty node; docs/storage.md separates that out and has the shape study. The benchmark does not call `loadgen storage`, which measures the tree it was built from, not the binary under test. |

The report's `figures` are the median of the runs (the mean when there are two);
`runs` holds each run.

### Agreement between runs

After the runs, every figure that report-compare gates is compared between each
pair of runs with the report-compare rule (within `--bench-threshold` percent,
10 by default; 0 against 0 agrees, 0 against anything else does not, a figure
one run lacks does not). The report lists every figure that disagrees under
`agreement.disagree`, sets `runs_agree`, and the summary says "runs do not
agree on: ...". The command then exits 5. Nothing is tuned to make runs agree.
Other work on the machine makes runs disagree; run the benchmark when the
machine is quiet, and read an agreeing run as evidence, not a disagreeing one
as a verdict.

Since 2026-12-03 a figure is gated only when it rests on at least
`--gate-min-samples` samples in both runs (default 100) and, for a latency,
when the two runs are at least `--gate-min-latency-ms` apart (default 0.1 ms).
`report-compare` applies the same rule with the same flags. Every figure
carries its count in the report: a percentile its samples, throughput,
delivery, Raft and disk figures their messages (`raft.messages` is new), CPU,
memory and open files during the load the sampler's samples, and the start
times and idle readings 1 (`startup.count` and `idle.count`, new), because
each run starts the server once of each kind. The figures below either limit
are listed under `agreement.informational`, and in the Markdown summary under
"Figures not gated (informational)", with the reason and whether the runs were
within the threshold anyway; they never set exit 5. `--gate-min-samples 1`
gates the single-reading figures again. With the default plan these are 55 of
115 figures: the client operations (1 to 60 samples a run), the delivery probe
(7), the quiet-pass cost figures (19 messages a pass of 20 sent), CPU, memory, open
files and the worst 2-second WAL fsync p99 during the load (38 to 44 sampler
readings), the start times and the idle readings. The Raft, delivery, SMTP,
fetch, WAL fsync percentile and disk figures stay gated.

Since 2026-12-28 the WAL fsync p99 is not gated either, because it is a
histogram's bucket bound, and a total in bytes must differ by at least 1 MiB
(`--gate-skip-bucket-edges`, `--gate-min-bytes`; `docs/load-testing.md`).

The SMTP p99 under the overload burst stays gated: it rests on 999 samples a
run (about 10 above the p99), so the rule has no grounds to exclude it, and in
the reruns below it agreed (118.8 against 122.9 ms and 110.6 against 114.7 ms).

#### Measured on 2026-12-28, main after v0.23.0

Two `make bench` invocations of two runs each, main `065600529bb2`, on the same
Apple M3 Max. The machine was not quiet: another session's virtual machine
used one to nine cores throughout, and the one-minute load average was 3 to 13.

| | First invocation | Second invocation | Between the two |
|---|---|---|---|
| Gated figures that disagree, rule of 2026-12-03 | 1 | 0 | 5 |
| The same reports with the rule of 2026-12-28 | 0 | 0 | 3 |

Delivered messages a second were 12.35, 11.70, 12.00 and 12.20 in the four
runs, and the two invocations' means were 0.7% apart. The figures the new rule no longer
gates are the WAL fsync p99 (27.5 or 51.2 ms, neighbouring buckets) and the
address-list index (77,824 or 143,360 bytes). The three that still differ
between the invocations are the 1 MiB fetch p50 (0.80 and 0.98 ms) and p99
(1.84 and 2.66 ms) and the SMTP p99 (868 and 967 ms), all slower in the second.

The two runs of each invocation agree, which is what the criterion asks. Two
invocations some minutes apart do not agree on a shared machine, so compare
two builds only on a quiet one. The first invocation's "0" follows from its
report: the fsync p99 was the only figure it named.

#### Measured on 2026-12-03 with the minimum-sample rule

Commands, from this worktree (main `742959d4` with the uncommitted v0.19
verify-gap changes, which touch the web search and filter handlers and the
Pebble metrics, not the delivery path), on the Apple M3 Max (16 CPUs, macOS
27.2.1, APFS, Go 1.27.4):

```sh
go build -ldflags "-X github.com/bongo-project/bongo/internal/version.Version=dev \
  -X github.com/bongo-project/bongo/internal/version.Commit=742959d481bd" -o BIN ./cmd/bongo
TMPDIR=SCRATCH make bench BONGO=BIN LABEL=main-742959d4 OUT=SCRATCH/bench-main-a.json
TMPDIR=SCRATCH make bench BONGO=BIN LABEL=main-742959d4 OUT=SCRATCH/bench-main-b.json
loadgen report-compare --target-allow 127.0.0.1 --test-domain bongo.test \
  --report-compare-baseline bench-main-a.json --report-compare-candidate bench-main-b.json
```

Before and after each invocation `top` showed the Docker virtual machine at
about one core throughout; during the second invocation another session's Go
test binary (84% of a core, not ours to stop) and a background indexer (66%
to 84%) also ran, and the one-minute load average reached 9.4.

| | First invocation | Second invocation | Between the two |
|---|---|---|---|
| Gated figures that disagree | 0 of 60 (exit 0) | 2 of 60 (exit 5) | 0 of 60 (exit 0) |
| Informational figures outside 10% | 16 of 55 | 22 of 55 | 14 of 55 |

The second invocation's runs disagreed on delivered messages a second (12.08
against 14.10, 16.7%) and on the drain (72.6 against 60.8 s), both from 999
accepted messages, so both stay gated; its first run is the slow one and ran
while the other session's tests were busy. The other runs gave 13.44, 14.04
and 14.10 messages a second. Gated figures in the four runs, for reference:
fetch 1 MiB p50 0.766 to 0.848 ms and p99 1.514 to 1.572 ms, fetch 4 KiB p50
0.091 to 0.101 ms, SMTP p99 110.6 to 122.9 ms. Informational: the 4 KiB fetch
p99 (0.210 to 0.311 ms, under the latency floor), clean start 1,590 to 1,959
ms, rebuild start 57.6 to 65.4 s.

The agreement criterion is therefore **still not met**: three of the four
comparisons agree on every gated figure, one does not, and on a shared machine
that cannot be told apart from the server. The recorded baselines below were
not replaced, and v0.17.0 was not rerun (it was to be rerun only if main
agreed). Reports: kept outside the repository.

#### Measured on 2026-12-03: the runs still do not agree

Two changes to the harness removed sources of disagreement that were in the
harness, not the server:

- The clients' latencies came from a log2 histogram: a percentile was the upper
  edge of a power-of-two bucket and jumped by 2x when the samples sat near an
  edge (IMAP header fetch p50 16.4 against 8.2 ms in two runs of one build). They now use the
  log-linear histogram of the SMTP figures, about 6% resolution
  (`TestClientOpQuantileResolution`).
- The fetch pass ran straight after the drain, while the server was still
  flushing and merging, and its p99 of 200 samples was the second-largest
  sample (9.9 against 2.5 ms for the 1 MiB fetch p99 in two runs of one build). It
  now settles first and takes 5 blocks of 200, each figure the median of the
  blocks' (`TestBlockPercentileFigures`).

Then `make bench BONGO=... LABEL=...` (two runs each, the defaults) was run on
the same machine (Apple M3 Max, 16 CPUs, macOS 27.2.1, APFS, Go 1.27.4) with no
other test, benchmark or Bongo process running, but with a Docker virtual
machine using 90% to 175% of a core throughout (sampled with `top` before and
after each run; it is not ours to stop). Gated figures that disagreed between
the two runs of one invocation, and between two invocations with
`report-compare` (default gate, the second against the first):

| Build | Harness | Within each invocation | Between the two invocations |
|---|---|---|---|
| main `742959d4` | clients histogram fixed, old fetch pass | 10 and 23 | 14 of 115 |
| main `742959d4` | both changes | 13 and 18 | 10 of 115 |
| v0.17.0 `517e6b56` | both changes | 21 and 16 | 13 of 111 |

For comparison, the recorded runs below disagreed on 28 (main) and 38
(v0.17.0) figures. The agreement criterion is still **not met**. What remains,
over the four runs with both changes:

- **Percentiles from a handful of samples.** In the 13 seconds of load the
  clients make 1 whole-message fetch, 5 DAV PUTs and logins, 30 IMAP logins,
  header fetches and REPORTs and 60 PROPFINDs; the probe sends 7 messages. A
  p95 or p99 of 5 or 30 samples is the largest sample, and a p50 of 1 is that
  sample. These are most of the disagreements (DAV PUT p95 and p99 in all four
  runs, the whole-message fetch in three).
- **Sub-millisecond fetches.** The 4 KiB fetch p50 was 0.129 against 0.093 ms
  in the two runs of one invocation, with 1,000 samples each: a difference
  between server processes (which cores the scheduler gave them), not sampling.
- **One sample per run**: the clean start (1,228 to 2,142 ms for main) and the
  idle memory after the rebuild start (1.46 to 3.21 GB for main, 3.18 to 4.99
  for v0.17.0: it depends on when the Go runtime returns the rebuild's heap to
  the system).
- **The SMTP p99 and the worst 2-second WAL fsync p99** under the overload
  burst (SMTP p99 119 to 139 ms for main, 139 to 188 for v0.17.0; fsync 27.5
  against 51.2 ms, two adjacent histogram buckets).

The next steps, not taken here: a longer load or more clients so that each
gated percentile rests on enough samples (or gate a percentile only when
enough samples lie above it, which changes what `report-compare` gates and is a
decision for the story), several clean starts per run, and the rerun on a
quiet Linux machine. The operator then chose the minimum-sample rule; its
rerun is above. Until then the table below remains an indication, not a
baseline, and it was not replaced. Reports: kept outside the repository.

### Checking a change against a baseline

`report-compare` reads two reports (a load-test report or a benchmark report)
and `--report-compare-gate regression` fails (exit 5) only on a figure worse by
more than the threshold, a figure one report lacks, or a higher error rate.
Each figure carries a direction (lower is better for latency, memory, open
files, disk and per-message counts; higher for throughput); a figure with no
direction counts as worse. The default gate, `agree`, is unchanged: any
difference outside the threshold, better or worse, exits 5. Both gates
apply the minimum-sample rule above (`--gate-min-samples`,
`--gate-min-latency-ms`) and print the figures it does not gate in their own
table, "not gated (informational)".

### v0.17.0 against main

Both builds were measured with the same loadgen, the same plan (20 accounts x
25 messages, seed 1, 500 messages) and the same load, two runs each, one after
the other on one machine.

| | v0.17.0 | main |
|---|---|---|
| Commit | 517e6b56 | f571545f3968 |
| Machine | Apple M3 Max, 16 CPUs, macOS 27.2.1 | same |
| File system | APFS | APFS |
| Built with | Go 1.27.4 (`go build ./cmd/bongo` in a detached worktree of the tag) | same |

**Read this before the numbers.** The machine was shared with other heavy work
for the whole measurement: the load average was about 5 before the main runs
started and about 90 while the v0.17.0 runs finished. The runs of both builds disagree with
each other (28 gated figures for main, 38 for v0.17.0), so every latency and
throughput figure below is a rough indication, not a baseline to hold a change
to. The Raft write, FSM apply, fsync per message and disk figures agree between runs
of both builds; startup and idle memory and open files do not always. Linux ext4 figures are still to come, and
the benchmark must be rerun on a quiet machine, and on the Linux machine the
US-P2 target is set on, before a target is derived from it.

Figures are the mean of two runs. The command for each was
`loadgen bench --target-allow 127.0.0.1 --test-domain bongo.test --bench-bongo-bin BIN --bench-dir DIR --bench-label VERSION`
with the defaults; report files were kept outside the repository.

| Figure | v0.17.0 | main |
|---|---|---|
| Delivered messages a second, index keeping up (999 accepted) | 5.18 | 6.30 |
| Drain after the last message (s) | 183.9 | 149.5 |
| Search lag p50 / p99 (ms) | 61,499 / 170,915 | 58,983 / 136,767 |
| IMAP login p50 / p99 (ms) | 131 / 228 | 109 / 109 |
| IMAP FETCH headers p50 / p99 (ms) | 24.6 / 105.8 | 16.4 / 43.1 |
| DAV login p50 / p99 (ms) | 64.8 / 86.6 | 63.7 / 64.4 |
| DAV PROPFIND p50 / p99 (ms) | 65.5 / 275.3 | 65.5 / 157.5 |
| Fetch 4 KiB p50 / p99 (ms) | 0.303 / 11.74 | 0.344 / 5.51 |
| Fetch 1 MiB p50 / p99 (ms) | 2.02 / 50.6 | 1.65 / 17.6 |
| Startup, clean (ms) | 1,904 | 1,854 |
| Startup, rebuild (ms) | 195,338 | 211,416 |
| Resident memory during load, avg / max (MB) | 526 / 704 | 523 / 707 |
| Resident memory, idle after clean start (MB) | 70.2 | 68.0 |
| Resident memory, idle after rebuild start (MB) | 1,488 | 2,047 |
| Open files, idle after clean start | 111 | 32 |
| Open files, idle after rebuild start | 131 | 35 |
| Raft writes, FSM applies per message | 1.009, 1.009 | 1.009, 1.009 |
| WAL fsyncs per message | 3.02 | 3.02 |
| Disk, allocated bytes per message (whole node) | 1,069,297 | 1,035,635 |
| Disk, allocated over raw seeded bytes | 15.1 | 14.6 |
| Disk files | 3,119 | 3,117 |

Disk by component (allocated, main): Bleve per-user indexes 416 MiB, blobs 75
MiB, per-user SQLite 3.1 MiB, Pebble 1.5 MiB, Bleve GAL 0.26 MiB. The search
index, not the mail, is most of the disk (docs/storage.md has the shape study).
The idle memory after the rebuild start (1.5 to 2 GB for 500 messages that
include 1 MiB ones) and the rebuild start itself (over three minutes) are the
figures to watch in the storage and indexing stories; the memory difference
between the two builds is inside the noise of these runs.

report-compare of the two reports (`--report-compare-gate regression`,
baseline v0.17.0, candidate main; exit 5 because of the 10 figures marked worse):

```
101 measured results, 43 outside the 10% threshold or missing (10 worse, 33 better)
10 regressions (worse, missing or a higher error rate)
```

The 15 error counts of the two reports are compared by rate (errors over
attempts, from the attempt counts of the same report); both builds had no
errors except one unsent message in each, so no error rate differs.

Follow-up (to be scheduled in the 1.0 criteria PRD, not a task row): rerun this
baseline on a quiet machine, and on Linux ext4, until the two runs of each build
agree; until then this table is not a reference to hold a change to.

Among the headline figures it marks better: delivered a second (+21.7%), the
IMAP login and DAV login p99, fetch p99 for both sizes, and idle open files
(111 and 131 against 32 and 35, the effect of the bounded caches above). It
marks worse: idle memory after the rebuild start (+37.5%), fetch small p50
(+13.5%, 0.30 against 0.34 ms), the IMAP whole-message fetch percentiles of the
clients, server CPU and the WAL fsync percentiles (the last three move with the
load on the machine). With the runs disagreeing as described, none of
these differences should be read as a measured change between the builds.

Limits of this baseline: two runs per build; one machine; the rebuild-start and
the load figures vary run to run on a loaded machine; the plan is small so that
a run takes about ten minutes (the rebuild start dominates); POP3 is not
exercised; Linux ext4 figures are still to come.

## Raft writes and fsyncs per delivered message

The benchmark's mixed figure (above) divides the growth of the Raft counters
over a load that also holds the probe's and the IMAP and DAV clients' writes,
at about 6 to 10 messages a second, with single-recipient mail only. It cannot
say what one message costs. `loadgen bench` therefore runs a quiet delivery
cost pass on each run, after the rebuild start and the disk walk (so its
messages change no other figure): `--bench-cost-messages` messages (default 20)
sent one at a time, 2 a second, with one recipient, then again with
`--bench-cost-recipients` distinct recipients on each (default 4). The counters
are read before and after each pass and divided by the messages the generator
got accepted; the report has them under `raft_cost.single` and `raft_cost.multi`
and `report-compare` gates every one (lower is better). The pass is sequential
on purpose: concurrent load lets Pebble's WAL group commit merge fsyncs of
different messages, so a busy server shows fewer fsyncs per message than a
quiet one.

What is counted, with no tracing in production:

| Figure | Source |
|---|---|
| Raft writes | growth of `bongo_raft_apply_seconds_count` (one per `ApplyCommand`) |
| FSM applies | growth of `bongo_raft_fsm_apply_seconds_count` |
| WAL fsyncs | growth of `bongo_pebble_wal_fsync_seconds_count` (Pebble's own WAL fsync histogram) |
| `UserIndex.IndexMail` SQLite commits | `bongo_index_sqlite_commits_total`, one per committed `UserIndex.IndexMail` transaction; the delivery's header and preview writes are not counted |
| Search index Index calls | `bongo_index_bleve_batches_total`, one per successful per-user Bleve `Index` call for a mail |

The last two are not fsync counts, and neither is the whole cost of its engine.
The SQLite figure counts `UserIndex.IndexMail` only: the FSM indexer also runs
`SetMailHeaders` (its own transaction) and `SetMailPreview` (an autocommit
`UPDATE`) for every delivered mail, so a delivery makes further SQLite commits
that this figure leaves out. Per-user SQLite ran in WAL mode without a
`synchronous` pragma when these figures were taken, so SQLite's default (FULL)
synced the WAL on every one of those commits. It now runs `synchronous=NORMAL`
(see docs/storage.md, "The WAL"). The search figure counts `Index` calls: scorch introduces each
into memory and persists asynchronously, so several calls can share one bbolt
commit, and its merger adds commits of its own. No fsync count of either engine
was measured, so the WAL fsync figure undercounts the fsyncs a delivery
causes. The pipeline spool and the blob store do not fsync at all (recorded as
a durability observation in the PRD; the blob store is not changed here).

### Figures

Build 47077a1b (the base, main at the time) and the same commit with the
counters added, `loadgen` built from the changed tree for both, so the base
reports the index figures as "not exposed". Apple M3 Max, 16 CPUs, macOS
27.2.1, APFS, Go 1.27.4. On macOS Pebble's WAL sync is `F_FULLFSYNC`; Linux
ext4 figures are still to come and the fsync figures are only comparable
between runs on the same system. Two runs each, 19 messages in each pass (the
generator sends at a fixed rate, so the count varies by one), both runs
identical on every quiet-pass figure:

```sh
go build -o bongo ./cmd/bongo && go build -o loadgen ./scripts/loadgen
./loadgen bench --target-allow 127.0.0.1 --test-domain bongo.test \
  --bench-bongo-bin ./bongo --bench-dir DIR --bench-label LABEL \
  --bench-runs 2 --bench-out report.json
```

| Per delivered message | Mixed load, base | Mixed load, with counters | Quiet, 1 recipient | Quiet, 4 recipients | Quiet, per recipient |
|---|---|---|---|---|---|
| Raft writes (log entries) | 1.009 | 1.010 | 1 | 4 | 1 |
| FSM applies | 1.009 | 1.010 | 1 | 4 | 1 |
| WAL fsyncs | 3.025 | 3.029 | 3 | 12 | 3 |
| `UserIndex.IndexMail` SQLite commits | not exposed | not measured in the mixed window | 1 | 4 | 1 |
| Search index Index calls | not exposed | not measured in the mixed window | 1 | 4 | 1 |

The machine was shared with other heavy work for the whole measurement (load
average 6 to 26). The latency and throughput figures of the two builds in these
runs differ by more than the gate allows in both directions and are noise, not
a result of the change, which adds two atomic increments per delivered message
and touches no other path; the Raft, FSM and fsync figures agree between the
builds and between runs.

Reading the figures: a plain delivery is one `/__mailbox_deliver__/` Raft entry
per recipient, and each entry costs three synced Pebble writes: the log entry
(`RaftStore.StoreLogs`), the FSM's batch (mail meta, mailbox meta and mailbox
message in one `commitSyncBatch`) and the applied-index watermark
(`FSM.setAppliedIndex`). That is where 3 per entry comes from, and why a
message to 4 recipients costs 12. A forward without a kept copy writes nothing,
each copy-rule mailbox adds one entry, and a vacation reply adds one (the
`vacation/sent` record); `TestRaftWritesPerDelivery` pins these counts by
command prefix, so a write added to the delivery path fails a test and not only
a benchmark.

### Writes that were not folded into a composite command, and why

Nothing was folded in this change. Each candidate, with what it would need:

- **Several recipients and copy mailboxes in one entry.** The largest saving:
  k entries become 1 and about 3k synced writes become about 3, and a retry
  after a partial failure would stop duplicating the recipients already
  delivered. `/__mailbox_deliver__/` carries a JSON `{Meta, Flags}` payload; an
  additive field holding the extra deliveries would be ignored by an older
  binary, which would then apply only the first delivery and silently lose the
  rest. That is worse than the usual failure of an unknown command (a literal
  key), so a safe fold needs a new command prefix, which is not folding into an
  existing command. It also changes the per-command retry in the deliver stage,
  the per-recipient delivery reports, the single new-mail notice the notifier
  and indexer take from the command result, and its order against forward
  decisions and resource booking. Candidate for a later release, with the
  full mixed-version rule (upgrade every node first).
- **The vacation `sent` marker.** It is written after the reply is queued;
  moving it into the delivery command would record "sent" before sending.
- **Calendar reply and schedule inbox writes.** Conditional on iMIP mail, rare,
  and in other stores and keys.
- **The applied-index watermark** (the third sync per entry). Making it
  unsynced is unsafe: a crash that loses the watermark replays the delivery
  entry on the next start and duplicates the message under a new UID. Writing it
  in the FSM's own batch removes the sync (3 to 2 per entry) but needs the log
  index passed to every apply path. The largest fsync candidate.
- **`StoreLogs` syncing each entry separately.** One batch with one sync would
  help under concurrent load, where entries arrive together. Not changed here.
