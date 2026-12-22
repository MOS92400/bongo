# Load test results: v0.19 series

The second run of the load test (`docs/load-testing.md`), 2026-12-04 to
2026-12-14, on the same kind of server as the first series
(`docs/design/load-test-results.md`) and with its stages, so the server figures
compare. The load generator had a different CPU (section 1). It counts delivered mail, not only mail accepted by SMTP.
Defects and candidates found are listed in PRD section 8.2
(`prds/active/prd-1.0-criteria.md`, items marked "v0.19 load test"); this
document refers to them rather than repeating the detail.

**Status.** Each stage ran once, on shared vCPUs, so a comparison with the
first series is indicative. The stages ran on development builds of v0.19.1,
up to commit `bbb036b2`; the v0.19.1 tag adds Go 1.27.5, dependency updates and
a translation review, and no change to the code measured. Antivirus was off,
antispam on.

## 1. Setup

| | |
|---|---|
| Server | Hetzner cx23: 2 shared vCPU (x86), 4 GB RAM, no swap, 38 GB local disk |
| Load generator | Hetzner cpx32: 4 shared vCPU (AMD), 8 GB RAM, on a private network. The first series used a cx33 (4 shared vCPU, 8 GB) |
| Config | `deploy/loadtest.example.hcl`: antispam on, antivirus off, outbound mail to a test sink; pprof off for measured runs |
| Test domain | `bongo.test` |

Traffic model, as in the first series: 50% of accounts hold an IMAP IDLE
connection, 5% run an IMAP fetch and flag cycle every 30 s, 2% use CalDAV and
CardDAV every 60 s, 1% use POP3 every 60 s. A probe sends a message every 5 s
and measures delivery and search delay.

## 2. Results by stage

### 2.1 Ramp, mail only (7.1)

SMTP ramp to 50 messages/s, 1,500 accounts.

| | First series | v0.19, before batching | v0.19 (#300) |
|---|---|---|---|
| Accepted by SMTP | 27,923, no errors | 31,499, no errors | 31,499, no errors |
| Search index writes | about 1 per message | 12,499 | 782 (about 33 messages each) |
| Delivered and indexed | about 16/s | about 16/s | about 27/s |
| Backlog cleared after sending stopped | | 20 min | 5.6 min |
| Server CPU / iowait | 97% / 5-8% | 73% / 15% | 82% / 8% |
| Memory (RSS) | 540-740 MB | 150-225 MB | 170-345 MB |

The limit moved from search indexing to the delivery step: at 50 messages/s
offered, about 25/s were stored.

### 2.2 Ramp, mixed traffic (7.3)

750 IDLE, 75 active IMAP, 30 DAV, 15 POP3 clients; SMTP ramp 5 to 25
messages/s.

| | First series | v0.19 (#300) | v0.19 (#301) |
|---|---|---|---|
| Client operations | 34,345, no errors | 35,758, no errors | 36,182, no errors |
| IDLE reconnects | 0 | 0 | 0 |
| Accepted | about 16/s | 17.4/s | 17.4/s |
| Index backlog at end | | 16,473 | 116 |
| Backlog cleared | 202 s (sending stopped earlier) | 22 min | about 8 min |

With #300 alone, a full index queue made delivery index inline, one segment
per message, and delivery fell to about 14/s. #301 makes delivery wait for
queue space instead. CPU profiles of this stage led to #303 (ENVELOPE from the
header), #304 (incremental IDLE), #305 (DAV credential cache), #306 (SQLite
`synchronous=NORMAL`) and #307 (per-user batching).

### 2.3 Connections (7.4)

| | First series 15k | v0.19 15k | v0.19 20k | First series 25k | v0.19 25k |
|---|---|---|---|---|---|
| Logins offered per second | about 16 | 16.7 | 16.7 | about 21 | about 21 |
| Connections held | 15,000 | 15,000 | 20,000 | peak 14,628 | peak 13,675 |
| Errors | 0 | 0 | 0 | timeouts | 485,074 timeouts |
| Login p50 / p99 | 131 ms / 1 s | 102 ms / 0.98 s | 102 ms / 0.92 s | | 15 s / 30 s |
| RSS | 2,010 MB | 1.65-2.07 GB | 2.2-2.47 GB | | about 2.2 GB |
| Open files | 21,336 | 15,144 | 20,150 | | up to 18,780 |

About 100 KB per held connection, almost no CPU once logged in. The limit is
new logins (TLS handshake and bcrypt), about 16 to 17 a second; above it the
accept queue overflows and clients time out (PRD 8.2).

### 2.4 Account scale (7.5)

The 7.3 mix scaled to each account count, SMTP at 5 messages/s.

| Accounts | Clients | Operations (first / v0.19) | Errors | IMAP login p50 (first / v0.19) | v0.19 login p99 | CPU busy (first / v0.19) |
|---|---|---|---|---|---|---|
| 1,500 | 870 | 24,002 / 31,614 | 0 / 0 | 0.5 s / 106 ms | 0.41 s | 92% / about 50% |
| 3,000 | 1,740 | 46,855 / 65,032 | 0 / 0 | 0.26 s / 123 ms | 0.46 s | 84% / about 50% |
| 6,000 | 3,480 | 87,124 / 125,139 | 6 / 0 | 16.8 s / 156 ms | 1.5 s | 100% / about 83% |
| 10,000 | 5,800 | not run / 210,141 | - / 92 | - / 4.7 s | 13.6 s | - / 100% |

At 10,000 accounts the CPU was saturated: 92 errors (89 flag changes answered
NO, 1 timeout, 2 CalDAV 500s), probe delays of about 2 minutes. Every accepted
message was delivered: the probe inbox held exactly what was sent. Peak RSS
891 MB. The practical limit for this mix on 2 vCPU is about 6,000 accounts.

### 2.5 Storage scale (7.6)

Bulk-loaded 4 KB messages in 1,000 accounts.

| | 75,000 messages | 300,000 messages |
|---|---|---|
| Bulk load | 18.6 min, about 104/s | 2 h 39 min, about 32/s |
| Loader peak memory | 772 MB | 1.09 GB (4 workers) |
| Data on disk | 3.16 GB (search 2.38 GB, blobs 0.65 GB) | 7.07 GB (search 4.54 GB, blobs 2.14 GB) |
| Start, IMAP / web | 3 s / 5 s | 4 s / 12 s |
| Blob GC pass | 2.1 s | 6.9 s |
| Raft snapshot | 0.27 s (15 MB) | 0.85 s (60 MB) |
| Backup (tar + zstd) | 41 s, 0.95 GB | 162 s, 3.57 GB |
| Full index rebuild | 14.5 min, search 2.38 to 3.55 GB | 61 min, search 4.54 to 11.17 GB |

The first series measured 4.3 GB on disk and a 146 s backup for its mix of
about 70 KB messages. A rebuild grows the search index by 49% to 146%, and
4 KB messages take 8 KB blocks (PRD 8.2). 750,000 messages was not run: at these rates it needs about 30 GB at load
and 40 GB after a rebuild, against 25 GB free. The bulk loader at 16 workers ran the server out of memory at 300
messages per user; 4 workers held.

### 2.6 Soak (7.7)

24 hours on 1,500 accounts: 750 IDLE, 75 active IMAP, 30 DAV, 15 POP3 clients,
probe every 5 s, SMTP to 200 mailboxes at 10/s for 1 h, 5/s for 8 h and 3/s
for 15 h.

| Measure | Result |
|---|---|
| SMTP | 341,997 accepted, 0 rejected, deferred, timed out or connection errors (1 unsent per phase at the boundary) |
| Stored | 359,277 accepted (SMTP and probe) and 359,277 index commits |
| SMTP latency p50 / p99 / max | 10/s: 33 / 377 / 667 ms; 5/s: 20 / 475 / 5,150 ms; 3/s: 11 / 426 / 5,020 ms |
| Clients | 1,344,488 operations, 0 errors, 750 IDLE held, 0 reconnects |
| Probe | 17,280 sent, all seen and found by search; delay p50 0.69 s, p99 1.0 s, flat over the 24 h; search lag p50 1.1 s |
| Queue and index backlog | queue 0 throughout, index backlog at most 5 |
| Server log | 0 ERROR, 9 WARN (slow stage, slow index update) |
| Memory | Go heap 250-300 MB throughout; RSS 390 MB to 1.35 GB, 1.1 GB after the load stopped; 2.1 GB available at the end |
| CPU | at a constant 3/s, from about 91% to 120% of 200% as the data grew |

The first series' soak degraded after about 3 hours at 5 messages/s. The RSS
and CPU trends are in PRD 8.2.

### 2.7 Failure cases (7.8)

| Case | First series | v0.19 |
|---|---|---|
| Clean stop under load | 5.0 s | 1.1 s |
| SMTP, IMAP, POP3 accept again | 2.8 s | 4.0 s |
| Web, CalDAV, CardDAV, /metrics accept again | 42.9 s | 49 s (address migration 44 s) |
| Free space at 800 MB, then 0, 15 min | deferred in the window, 0 lost | 2,700 deferred, 3,599 accepted outside it, 0 lost; 240 probe messages all arrived |
| Relay down 30 min | 2,250 sent, all arrived once, drained in 16 min | 2,550 sent, all arrived once, drained in 16 min; inbound 15,299 SMTP and 1,020 probe messages all stored, 114,096 client operations, 0 errors |
| Full index rebuild, 10,000 accounts | 68 min, listeners closed | 16 min, listeners closed |

Restart: all 750 IDLE clients reconnected, no errors logged; the probe has no
reconnect and stopped at the restart (its 181 messages all arrived). Disk full:
"storage low" and "storage recovered" were logged within 4 s; 20 DAV PUTs
answered 5xx; 150 IMAP flag changes went through at 0 bytes free; Pebble
logged one background error. Relay: outside the outage, delivery p50 2.5 s and
max 4.8 s; mail queued in the outage waited its own retry (about 30 minutes).

## 3. Fixes made during the series

All in v0.19.1.

| PR | Problem |
|---|---|
| #297 | The spool read and stat-ed every queued file for each delivery; at 616,000 queued messages delivery all but stopped. SMTP now also defers when the spool holds `pipeline.max_incoming` messages |
| #298 | A search index rebuild after an unclean stop ran the 4 GB server out of memory (zapx sized each segment buffer for 100 more documents) |
| #300 | The live indexer wrote one Bleve segment per message, limiting delivery to about 16/s |
| #301 | With the index queue full, delivery indexed inline and slowed to about 14/s |
| #303 | FETCH ENVELOPE parsed the whole message; charset guessing was about 25% of CPU |
| #304 | Each IDLE session re-read its whole mailbox on every new message |
| #305 | CalDAV and CardDAV ran bcrypt on every request |
| #306 | The index worker spent about a third of its time in SQLite fsyncs |
| #307 | Bleve segment merging was 27-43% of CPU at moderate rates |

## 4. Users per node

For the traffic model above on 2 shared vCPU and 4 GB: about 6,000 accounts
(3,480 connected clients) with no errors and logins under 1.5 s at p99. The
limit is CPU spent on new logins. Memory is not the limit at this size.

## 5. Next run

- Two runs of each headline stage, within 10%, before a figure is published as
  final.
- Antivirus on, and a machine with more vCPUs, to see how the limits move.
- A soak longer than 24 hours, for the memory trend.
