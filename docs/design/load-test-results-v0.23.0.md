# Load test results on v0.23.0: the 1.0 delivery target and the reconnect wave

The reconnect wave of 2026-12-27 is in its own section at the end.

2026-12-26. Two 30-minute runs of the 1.0 delivery target on the published v0.23.0
binary. The target and its conditions are in `docs/load-testing.md` ("Delivery with
the index keeping up"): 50 messages a second on 2 shared vCPU and 4 GB, 95% of the
mail found by search within 5 seconds, no message missing from search.

**Result: met in both runs.** The limit itself was not reached and not measured. No
IMAP, POP3 or DAV load ran beside the mail, and antivirus was off.

## Setup

| | |
|---|---|
| Server | Hetzner cx23: 2 shared vCPU, 4 GB, local disk, ext4 |
| Generator | Hetzner ccx13: 2 dedicated vCPU, 8 GB; loadgen from the v0.23.0 tag |
| Data | 1,500 mailboxes of 50 messages, seed 1, `--body-text words`, sizes 2 KB:40, 8 KB:35, 32 KB:20, 128 KB:5; the same settled copy restored before each run |
| Load | 8 KB messages at a fixed 50 a second for 30 minutes to 1,499 mailboxes in turn, plus a probe message every 5 seconds: 90,359 messages |
| Config | the same file as the Phase 63 runs; 512 open search indexes, 2,048 open user databases, antispam on |

## Results

| | Run 1 | Run 2 |
|---|---|---|
| Accepted from the load, SMTP errors | 89,999, 0 | 89,999, 0 |
| Accept to found by search p50 / p95 / p99 / maximum, seconds | 0.4 / 1.7 / 3.3 / 6.6 | 0.4 / 1.6 / 3.5 / 6.6 |
| Delivery delay p50 / p95 / p99, seconds | 0.2 / 0.9 / 1.9 | 0.3 / 0.9 / 2.5 |
| Probe messages found by search | 360 of 360 | 360 of 360 |
| Search index backlog, maximum | 11 | 8 |
| Messages waiting for delivery, maximum | 238 | 51 |
| Both backlogs empty after the load ended | within 15 s | within 15 s |
| Messages stored / found in the search indexes / missing | 165,359 / 165,359 / 0 | 165,359 / 165,359 / 0 |
| SMTP p50 / p95 / p99, ms | 11 / 57 / 123 | 11 / 57 / 123 |
| CPU, cores, average / maximum | 0.7 / 1.1 | 0.7 / 1.1 |
| Resident memory, average / maximum | 833 MB / 1,294 MB | 827 MB / 1,288 MB |

The generator offers 90,000 messages. The one that falls due as the clock stops is
not sent and is reported as unsent. The stored count is the 75,000 loaded messages plus every accepted one.
The missing count compares message ids per user between Pebble and the search indexes
of the stopped server; it does not rely on totals.

v0.17.0 delivered about 16 messages a second on this kind of server and v0.19 about
27.

## Pauses of 5 seconds

Each run had four moments of 5.0 to 5.1 seconds in which no message was accepted. The
slowest searches in the table are probably the same moments. A third run of 10 minutes with a capture of
the DNS traffic had two such pauses. Both began at a TXT query for `bongo.test` that the
provider's resolver never answered; the system's resolver (systemd-resolved) asked again
after 5 seconds. Bongo looks up the sender domain's SPF record while it accepts a
message. All test mail comes from one domain, so every message waited for the same
answer. In real traffic a lost reply holds up only mail from that domain.

## Memory

Resident memory rose from about 880 MB to 1,280 MB about 30 minutes after each start,
with about 2,000 more open files. Both runs show it at the same moment. The two
backfill jobs (headers and previews) run every 30 minutes and visit every account's
database; the likely cause is a second open connection, with its own cache, for each
database. That was not profiled. The extra connections are limited per database, so this
should level off, but runs of 30 minutes cannot show it.

## Reconnect wave (25,000 connections)

2026-12-27, the same two machines and the same v0.23.0 binary. The step is
`docs/load-testing.md` section 7.4a: 25,000 IMAP IDLE clients connect and log in
within one minute, and a client that is refused tries again with a growing pause.

**Result: passed.** All 25,000 clients were connected about 4.5 minutes after the start
and stayed connected until the end of the 15-minute run. No client timed out. In v0.19 the
same number of clients, spread over 20 minutes, peaked at 13,675 connections with
485,074 timeouts.

Setup: 5,000 accounts with 5 messages of 2 KB each, four source addresses, and no
`limits` block, so the defaults for 2 vCPU applied (2 password checks and 4 TLS
handshakes at once, each with a wait of 3 seconds). No mail was sent during the runs.

| | Main wave | Empty login cache | Filled login cache |
|---|---|---|---|
| Duration | 15 min | 3 min | 3 min, straight after the one before |
| Most connections held | 25,000 | 6,546 (still rising at the end) | 25,000 |
| Time until all were connected | about 4.5 min | not reached in 3 min | about 1.5 min |
| Timeouts | 0 | 0 | 0 |
| Closed by the TLS handshake cap | 178,998 | 166,009 | 35,258 |
| Login refused with "try again" | 76,766 | 62,532 | 7,366 |
| Successful login p50 / p99 | 0.69 s / 5.8 s | 2.8 s / 6.0 s | 2 ms / 5.0 s |
| Resident memory, maximum | 2.4 GB | 0.9 GB | 2.3 GB |

The first two waves both started with an empty login cache. The third shows what
the cache saves: accounts that had logged in within the last 5 minutes skip the
password check. In the main wave each account had five clients, so the cache
helped there too once an account's first login had succeeded. 25,000 separate accounts
would take longer.

The server's count of refused handshakes matches the clients' count exactly in all
three waves. `bongo_auth_busy_total` stayed at 0: the node-wide password-check cap was
never reached. The "try again" answers came from the limit on logins in progress from
one address (`internal/authlimit`, a wait of 5 seconds), which is reached easily with
25,000 clients behind four addresses. Real clients come from many addresses and
would meet the node-wide cap instead. That case was not measured.

**Memory is the next limit.** 25,000 idle connections took up to 2.4 GB of the 4 GB. An
earlier attempt was invalid, because a second wave was started by mistake while the first
one was held; there the kernel stopped the server for lack of memory at about 40,000
connections and 3.3 GB. The test config allows 65,000 connections per listener, which is
more than 4 GB can hold. The default is 1,024.
