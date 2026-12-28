# Load testing runbook

This is the runbook for a Bongo load test run by hand on rented machines. It
covers the machines and disks, the test domain and certificate, the server
config, the pre-flight checks, loading data, each stage of the test, the
report, and removing everything afterwards.

The load generator is `scripts/loadgen`. Every command below names a real
subcommand and real flags; `go run ./scripts/loadgen <subcommand> --help`
prints the full text for each.

## 1. What the test is for

The test finds how many accounts, messages, connections and bytes one Bongo
node handles, and what breaks first. The requirements, the stage plan and the
decisions behind this runbook are in
[`prds/active/prd-load-test-v0.15.4.md`](../prds/active/prd-load-test-v0.15.4.md).

It is not:

- a test of a cluster. It runs one node. Multi-node testing needs its own plan.
- a test of the web UI. The generator produces no browser traffic.
- a test of production, or with production data. The tool refuses production
  names, and the machines hold only generated data on a reserved domain.
- part of CI.
- a fix for what it finds. The limits are measured and reported; fixing them is
  separate work.

A run describes the release it ran against. Only a final run on a tagged
release is published, and only when two runs agree within 10%. Runs on an
untagged build are preliminary: they show what breaks first, and their numbers
are not headline figures.

### Running from the bundle

`make loadtest-bundle VERSION=vX.Y.Z` builds
`dist/bongo-loadtest-vX.Y.Z-linux-amd64.zip` (`ARCH=arm64` for arm64). It holds
the release binary from that tag's published zip, checked against its
`SHA256SUMS`, `loadgen` built from the same tag, this runbook, and the scripts in
`scripts/loadtest-bundle/`:

- `server/setup.sh` installs the server with the config of section 4.
- `server/bulk-load.sh` and `server/egress-check.sh` wrap sections 6 and 5.
- `generator/run.sh` runs the pre-flight and stages 7.1, 7.3, 7.4 and 7.7. It
  records server and generator `vmstat` and `iostat` next to the samples,
  writes the reports, and packs the results without state files, the session
  secret or the server config.

The bundle needs no Go toolchain and no checkout, so a tester without either
can run it. It holds no secret: the session secret and the account passwords
are generated on the VMs.

## 2. Machines

A run uses two machines in the same region: the server and the generator.

Runs follow these rules (PRD section 6.1.1):

1. Start on a small shared-vCPU machine, then repeat on one or two larger
   sizes. If the limit does not move when CPU and memory double, it is not CPU
   or memory. Report results per machine size.
2. The headline numbers come from shared-vCPU VMs, because most installations
   run on a VM or in a container (decision 17). Shared CPU varies with other
   tenants, so repeat the run until two agree within 10%. A run on dedicated
   hardware is the last test of the series and is reported separately.
3. Use local disk for the account, message rate and connection stages. It is
   the best case and what a one-server installation most likely runs.
4. Use a mounted volume for the storage scale stage. Load it once, keep a
   copy of the loaded data (section 6), and move the volume between machine
   sizes. Use the same volume type for every size, so the only change between
   runs is CPU and memory.
5. Restore the loaded data before every run. Each run adds mail, so two runs
   compare only from the same starting data.
6. Make one comparison run on the same machine with each disk type (local and
   volume).
7. Put the generator in the same region as the server, on a dedicated-CPU
   machine, with its open-file and local port limits raised and several source
   addresses for the connection stage. The report shows generator CPU and
   backlog; a saturated generator invalidates the run.

Record these for every machine. `report` takes the machine type, disk type,
file system and seed from a metadata file (section 8).

| Item | Server | Generator |
|---|---|---|
| Provider | | |
| Plan | | |
| vCPU (dedicated or shared) | | |
| RAM | | |
| Disk type (local NVMe, local SSD, network volume) | | |
| Disk size | | |
| File system (ext4, xfs) | | |
| Region | | |

Expected cost of the run, for the operator to fill in before it starts:

| Item | Cost |
|---|---|
| Server, per hour and for the planned hours | |
| Generator, per hour and for the planned hours | |
| Volume, and space for the copy of the loaded data, per month and for the planned days | |
| Traffic | |
| Total | |

## 3. The test domain

The test domain is `bongo.test` (decision 14). The `.test` top-level domain is
reserved for testing by RFC 6761, never resolves, and cannot receive real mail.
The server hosts the domain itself, and no DNS record is created anywhere.

No public CA issues a certificate for `.test`, so the server uses a
self-signed one and the generator connects to the server by IP address with
the insecure-TLS flags. `-addext` needs OpenSSL 1.1.1 or later. On the server:

```sh
sudo install -d -m 0755 /etc/bongo/certs
cd /etc/bongo/certs
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=mail.bongo.test \
  -addext "subjectAltName=DNS:bongo.test,DNS:mail.bongo.test" \
  -keyout key.pem -out cert.pem
sudo chmod 600 key.pem
```

The key file must be readable by the user the server runs as. For the compose
template that is uid 10001 (`sudo chown 10001 key.pem`).

The generator flags that accept this certificate are named per subcommand:

| Subcommand | Flags |
|---|---|
| `clients` | `--clients-insecure-tls`, `--clients-imap-tls`, `--clients-pop3-tls` |
| `probe` | `--probe-insecure-tls`, `--probe-imap-tls` |
| `sample` | `--sample-insecure-tls` |
| `seed` | `--imap-insecure-tls`, `--imap-tls` |

The `smtp` subcommand has no TLS flag. It sends plain SMTP to port 25.

The tool never accepts a production name. `bongo.test` is not on its
production list, and `--test-domain bongo.test` is accepted.

## 4. Server config

`deploy/loadtest.example.hcl` is a complete test config. Copy it to the server
as `/etc/bongo/bongo.hcl` and edit the sink address. What it sets and why:

| Key | Value | Reason |
|---|---|---|
| `server.role` | `server` | Full stack, single node. |
| `smtp.hostname` | `mail.bongo.test` | At start the leader hosts the registered domain of this name, so the server hosts `bongo.test`. Bongo has no hosted-domain key. |
| `cluster.tls`, `smtp.tls`, `web.tls` | the self-signed pair | IMAP and POP3 read `cluster.tls`. |
| `smtp.relay.enabled`, `smtp.relay.host` | the sink's `IP:PORT` | Outbound mail goes to the sink, never to the internet. |
| `smtp.limits.messages_per_minute` | `0` | The default admits 60 a minute per source IP, which caps the ramp at one message a second from one address. |
| `smtp.limits.max_connections`, `max_connections_per_ip` | 20000 | The default per-IP cap is 50. |
| `imap.max_connections`, `max_connections_per_ip` | 65000 | `max_connections` counts per listener (plain and TLS apart). |
| `pop3.max_connections`, `max_connections_per_ip` | 20000 | Same. |
| `limits` | not set | The login caps derive from the machine's CPU count (`docs/performance.md`). Set `auth_concurrency` and `tls_handshake_concurrency` only to test other values; record them in the report. |
| `storage.max_open_user_dbs` | 2048 | The default of 256 causes repeated closing and opening of user databases. |
| `storage.max_open_search_indexes` | 512 | The default of 128 closes and reopens search indexes once more accounts than that are active. Size the open-file limit for both caches (`docs/performance.md`). |
| `storage.blob_gc` | `"on"` | Unset means off, and the collector never runs: `bongo_blobs`, `bongo_blob_bytes` and `bongo_blob_gc_*` would stay at zero for the whole test. Production runs `"on"`. |
| `antivirus.clamav.enabled` | `true` | Scanning stays on. Needs clamd installed and running. |
| `antispam` | no `dnsbl` block | No live blocklist lookups. The built-in scorer always runs. |
| `telemetry.pprof` | `false` | Profiling changes timing, so published runs have it off. |

Notes:

- Supply `web.session_secret` as `BONGO_WEB_SESSION_SECRET` in the server's
  environment (`openssl rand -base64 32`). It is not in the file.
- The relay, the connection limits and the other keys above are read at
  startup. Restart the server after every config change; only a few keys
  reload on SIGHUP ([`config-reload.md`](config-reload.md)).
- Switching DNSBL off does not mean the server makes no DNS queries. SPF, DMARC
  and reverse-DNS checks for `bongo.test` still go to the resolver and the
  root servers, and return NXDOMAIN.
- `smtp.limits.flood_threshold` limits outbound messages per sender per hour
  (default 50). It matters only for a stage that sends outbound mail through
  the sink.
- The IMAP, POP3 and DAV login limiters count failures only, so they need no
  change. A wrong password does lock a source address out (section 7).
- The generator's mail comes from `loadgen@bongo.test` to a hosted account,
  without authentication. The server may score it down, or refuse it, because
  of SPF, DMARC or the antispam scorer. Check one delivered message (headers
  and folder) before the first ramp. `smtp.trusted_networks` skips origin
  checks (SPF, DKIM, DMARC) for a listed source address, but not content
  filtering; use it only if the check shows the mail is refused for that
  reason, and record that you did.
- **Memory.** The compose template (`deploy/docker-compose.yml`) limits the
  bongo container with `mem_limit: 2g`. A config file cannot raise it. Raise
  it in the compose file to the machine's RAM less what the operating system
  and clamd need, or run the binary directly. Raise the open-file limit of the
  server process too (`ulimits` in compose, `LimitNOFILE` in systemd).
  Each open user database holds about three file descriptors. The first dry
  run (no memory limit, 20 accounts) reached a resident size of 3.2 GB after
  22,000 messages while the delivery pipeline was backlogged. It predates the
  indexer fixes (a full queue then blocked Apply) and was never repeated, so it
  is an unexplained observation, not a measured bound. The candidates are in
  docs/performance.md ("Memory under backlog"); the figure to set the limit
  from is the one the "Peak RSS under backlog" step in section 7.7 records.
  Until that step has run, size the limit from the memory budget table there.
- Run clamd on the server and check that its socket exists at the configured
  path before the first run. With `on_failure = "quarantine"` a stopped clamd
  quarantines mail rather than delivering it unscanned.

Build the load tool on both machines (Go is the only requirement):

```sh
go build -o loadgen ./scripts/loadgen
```

The bulk loader and `egress-check` run on the server, so the binary goes
there too.

## 5. Pre-flight

Do all of this before any load. Each check has a pass condition.

**The sink.** The sink listens on an IP address on the generator (a private
address if both machines share a network). Start it on the generator and set
`smtp.relay.host` on the server to the same `IP:PORT`:

```sh
./loadgen sink --target-allow 10.0.0.2:2525 --test-domain bongo.test \
  --sink-listen 10.0.0.2:2525 --sink-summary sink-summary.json
```

The sink accepts recipients in `bongo.test` and its subdomains. The server
delivers recipients on a domain it hosts locally, so outbound test mail must
use a domain the server does not host, such as `out.bongo.test`.
`scripts/loadgen/sink.example.hcl` shows the relay block alone.

**Egress.** On the server, check that the sink is reachable and that the server
cannot reach the internet on port 25. Supply two probe addresses on port 25,
one IPv4 and one IPv6, of hosts on the internet that you are allowed to
connect to. The addresses below are documentation placeholders; replace them.

```sh
./loadgen egress-check --target-allow '10.0.0.2:2525,192.0.2.25:25,[2001:db8::25]:25' \
  --test-domain bongo.test --egress-sink 10.0.0.2:2525 \
  --egress-probe 192.0.2.25:25 --egress-probe '[2001:db8::25]:25'
```

A pass prints `ok   sink ...: connected` and `ok   probe ...: blocked (...)`
for each probe, and exits 0. Any `FAIL` line, or exit 1, means the server could
deliver direct to MX or cannot reach the sink: stop and fix the firewall or the
relay setting. The check covers TCP port 25 only; it does not test HTTPS or
DNS egress. Many providers block outbound port 25 by default; confirm it with
this check rather than assuming.

**Inbound ports.** From the generator, check that the server answers on its
mail and web ports. Outbound port 25 from the server must reach only the sink,
which the egress check above proves.

```sh
nc -vz $SERVER 25 143 993 110 995 8443
```

**Metrics.** `/metrics` is on the web listener, behind a check that answers
only loopback, private and link-local clients. Never expose it publicly. Reach
it through an SSH tunnel from the generator (the web port is 8443 in the test
config):

```sh
ssh -N -L 9443:127.0.0.1:8443 user@$SERVER
curl -ks https://127.0.0.1:9443/metrics | head
```

If `web.behind_tls_proxy` or `web.plain_http` is set while `server.trusted_proxies` is empty,
`/metrics` answers 403 to everyone. The test config sets neither.

The seed subcommand needs a second tunnel to the control listener, which binds
loopback only and must never be exposed:

```sh
ssh -N -L 8081:127.0.0.1:8081 user@$SERVER
```

**Time.** The control request that creates accounts is signed with a timestamp,
and the server rejects a request more than 90 seconds off its own clock. Check
both machines:

```sh
timedatectl show -p NTPSynchronized
chronyc tracking
```

**Generator limits.** A connection test holds tens of thousands of sockets.
Raise these before it:

```sh
ulimit -n 200000
sudo sysctl -w net.ipv4.ip_local_port_range="1024 65535"
sudo sysctl -w net.ipv4.tcp_tw_reuse=1
```

- `ulimit -n` is per shell. For a service use `LimitNOFILE` in the unit. The
  system caps `fs.nr_open` and `fs.file-max` apply on top.
- The default `net.ipv4.ip_local_port_range` of 32768-60999 leaves about 28000
  ports per source address and destination. Widen the range, or add source
  addresses and pass them with `--source-addr`.
- Add the source addresses to the generator's interface and use only addresses
  assigned to it. They must be in the same family as the target. For example:

```sh
sudo ip addr add 10.0.0.11/24 dev eth0
sudo ip addr add 10.0.0.12/24 dev eth0
sudo ip addr add 10.0.0.13/24 dev eth0
```

Check the setup without sending anything:

```sh
./loadgen check --target-allow $SERVER:25 --test-domain bongo.test \
  --target $SERVER:25 --from loadgen@bongo.test --rcpt u000000@bongo.test
```

## 6. Loading data

Accounts are named `u000000@bongo.test`, `u000001@bongo.test` and so on. The
same `--seed` and plan flags give the same users, messages and sizes.

**Small sets through SMTP.** `seed` creates accounts through the control
listener and delivers the messages through SMTP, so the data goes through the
real delivery path. It needs the SSH tunnel to the control listener from
section 5 and the server's session secret in a file on the generator (mode
0600). The test domain must already be hosted on the server: start the server
once before seeding.

```sh
install -m 0600 /dev/null session-secret
# paste the value of BONGO_WEB_SESSION_SECRET into session-secret
./loadgen seed --target-allow 127.0.0.1:8081,$SERVER:25 --test-domain bongo.test \
  --control-addr 127.0.0.1:8081 --smtp-addr $SERVER:25 \
  --session-secret-file session-secret --state-file seed.state \
  --users 10000 --messages-per-user 50 --seed 1 --concurrency 8
```

An interrupted seed resumes when run again with the same flags. The state file
holds every test account's password: it stays out of reports and out of the
repository, and the later stages read it with `--clients-state-file` and
`--probe-state-file`.

For folders other than INBOX, add `--folder-mix`, `--imap-addr` and
`--imap-insecure-tls` (and `--imap-tls` if the port is not 993 or 143). Mail
added by IMAP APPEND bypasses attachment deduplication.

**Large sets with the bulk loader.** SMTP seeding is too slow for millions of
messages. `bulk` writes the server's data directory directly:

- The server must be stopped, and the directory absent or empty. A directory
  that holds Raft state, a snapshot or any data is refused; it must never be an
  existing store.
- Single node only. Never add a node to a bulk-loaded store.
- Run it on the server, with the same plan flags as `seed`.
- `--bulk-hostname` must equal `smtp.hostname` (`mail.bongo.test`).
- There is no resume. If a load is interrupted the directory holds
  `bulkload.incomplete`: delete the directory and run again.

```sh
sudo systemctl stop bongo        # or: docker compose stop bongo
./loadgen bulk --target-allow 127.0.0.1 --test-domain bongo.test \
  --bulk-data-dir /var/lib/bongo/data --bulk-hostname mail.bongo.test \
  --state-file $PWD/bulk.state --bulk-summary-file bulk-summary.json \
  --users 100000 --messages-per-user 50 --seed 1 --bulk-workers 16
sudo chown -R 10001 /var/lib/bongo/data
sudo systemctl start bongo
```

`bulk` requires `--state-file` (and `--bulk-data-dir`) as absolute paths and
refuses a state file that already exists; `seed` accepts a relative one.

`--body-text` (on `seed`, `bulk` and `storage`) sets the text of the bodies.
`random` is the default and the original: letters and spaces, so nearly every
word is unique. `words` draws synthetic words with a Zipf spread, which gives a
search index and a compression ratio nearer to real mail; use it when disk
size or compression is being measured. It is part of the plan, so a state file
made with one is refused by the other.

Copy `bulk.state` to the generator (mode 0600) and use it as the state file.
On the first start the leader hosts `bongo.test` from `smtp.hostname`.

To check that a bulk-loaded store matches one filled through SMTP, stop both
servers and compare their data directories:

```sh
./loadgen bulk --target-allow 127.0.0.1 --test-domain bongo.test \
  --bulk-check-a /srv/smtp-filled --bulk-check-b /srv/bulk-filled
```

The rate of the loader was measured at about 320 to 340 messages a second end
to end, on an Apple M3 Max laptop with APFS. That is a laptop figure; it says
nothing about a rented machine. Measure on the machine:

```sh
go test -bench BulkLoad ./scripts/loadgen/
```

Plan the load time from your own figure.

**Copy of the loaded data.** When the data is loaded and the server is stopped,
make a compressed copy of the data directory. Name it with the seed, user count
and message count, and restore it before every run (section 9). Keep it outside
the data directory, on a disk with room for it; on the same disk it takes space
the storage and disk-full stages then do not have. For example (needs `zstd`):

```sh
sudo systemctl stop bongo
sudo tar --zstd --numeric-owner -cpf /root/loaded-SEED-USERS-MESSAGES.tar.zst \
  -C /var/lib/bongo/data .
sudo zstd -t /root/loaded-SEED-USERS-MESSAGES.tar.zst
```

Some providers can snapshot a volume, which does the same job. Hetzner Cloud
cannot: its snapshots cover a server's local disk, not an attached volume.

## 7. The stages

Run the stages in this order (PRD section 6.1). Times are estimates, to be
corrected after the first run. For every stage, start these first and leave them
running until the stage ends:

- the sink (section 5), unless it is already running,
- the SSH tunnel to `/metrics`,
- the sampler, one per stage, with its own output files:

```sh
./loadgen sample --target-allow 127.0.0.1:9443 --test-domain bongo.test \
  --sample-url https://127.0.0.1:9443/metrics --sample-insecure-tls \
  --sample-out ramp-mail-samples.jsonl --sample-raw ramp-mail-raw.txt
```

The sampler refuses output files that hold data, so a second run in the same
directory cannot overwrite the first. Give each stage new file names, or
`--sample-append` to continue one run.

While any stage runs, watch `/metrics` (through the tunnel) for:

| Metric | What it shows |
|---|---|
| `bongo_queue_depth`, `bongo_queue_oldest_pending_seconds` | Outbound queue backlog. |
| `bongo_pipeline_incoming` | Accepted mail waiting for local delivery. A rising value means delivery is slower than acceptance; at `pipeline.max_incoming` SMTP defers with 451. Count delivered mail by this, not by SMTP replies. |
| `bongo_search_index_backlog`, `bongo_search_index_oldest_pending_seconds`, `bongo_search_index_catchup_users` | Search indexing falling behind: commands queued, age of the oldest work not done, and users waiting for a catch-up from Pebble. The `/admin` dashboard shows them too. |
| `bongo_raft_commit_lag_entries`, `bongo_raft_apply_seconds` | Write path pressure. |
| `bongo_pebble_wal_fsync_seconds`, `bongo_pebble_write_stalls_total`, `bongo_pebble_compaction_debt_bytes` | Disk sync and compaction. |
| `bongo_protocol_connections` | Open connections by protocol. |
| `bongo_user_dbs_open`, `bongo_user_db_evictions_total` | User database cache pressure. |
| `bongo_blob_bytes`, `bongo_blobs` | Disk growth. Set only by a blob GC pass, so 0 before the first (see below). |
| `bongo_disk_bytes{component=...}` | Disk used by each component, in allocated bytes: `pebble`, `raft_log`, `raft_snapshots`, `blobs`, `sqlite`, `search` and `spool`. The components do not overlap (the Raft log lives inside the data Pebble and is taken out of `pebble`). `raft_log` is an estimate of sstable bytes only. `blobs` is the blob store's own counters, as stored on disk, and is absent until they are seeded. |
| `bongo_pebble_disk_bytes{part=...}`, `bongo_pebble_wal_files{state=...}`, `bongo_pebble_flushes_total` | Pebble's own disk figure split into `tables` (live sstables), `tables_obsolete` (awaiting deletion), `wal` (live write-ahead logs, physical size), `wal_obsolete` (closed logs kept for reuse or awaiting deletion) and `other` (manifest, options, compaction output in progress), the live and obsolete log file counts, and the memtable flushes since start (a flush moves the log's contents into a table). The parts add up to the whole data Pebble, Raft log included (so to `pebble` plus `raft_log` above, read a moment apart). Read from Pebble's in-memory counters at scrape time, like the other `bongo_pebble_*` series; nothing is walked. |
| `bongo_disk_usage_sampled_timestamp_seconds` | Unix time of the sample behind `bongo_disk_bytes`; 0 before the first. |
| `bongo_raft_log_entries` | Entries in this node's Raft log, from the same sample. |
| `bongo_smtp_messages_total` | Messages accepted. |
| `bongo_blob_gc_pass_seconds`, `bongo_raft_snapshot_seconds` | Background job times. |
| `process_resident_memory_bytes`, `go_goroutines` | Server memory and goroutines. |

`bongo_disk_bytes`, `bongo_disk_usage_sampled_timestamp_seconds` and
`bongo_raft_log_entries` are set by a background sampler on every node, about 30
seconds after start and then every 10 minutes (a constant, not a config key).
A scrape reads the last sample and never walks a directory, so scraping often
does not cost disk reads; the same snapshot feeds the per-component table on
`/admin`.

Some of these move only on a timer. `bongo_blobs`, `bongo_blob_bytes`,
`bongo_blob_gc_referenced_blobs` and `bongo_blob_gc_pass_seconds` are written
by the blob garbage collector's pass, which runs every 15 minutes (a constant,
not a config key) and first 15 minutes after the server starts. A stage shorter
than that, or a scrape taken before the first tick, shows them at zero: that is
not a broken metric. The report's "Blob bytes grown" and "Blobs grown" need two
passes inside the sampled window, so roughly 30 minutes of sampling from a fresh
start (section 8). `bongo_blob_gc_deleted_total` stays at zero for at least
the first hour, because a blob is deleted only when it is older than an hour
and unreferenced on two passes in a row. `bongo_raft_snapshot_seconds` and
`bongo_raft_snapshot_bytes` move only after `cluster.raft.snapshot_threshold`
entries (default 8192) and at most once per `snapshot_interval`.
`bongo_pebble_write_stalls_total` and `bongo_pebble_write_stall_seconds_total`
count only the times Pebble made writers wait because flushes or compactions
fell behind. They stayed at zero through 22,000 messages in the dry run, and
zero under light load is the normal reading, not a broken metric: a rise is
the finding. `bongo_pebble_compactions_total` moved after a few thousand
messages.
`bongo_search_index_backlog` counts the commands waiting in the indexer's queue
of 4096 and cannot read above that. Once the queue is full the state machine
neither waits nor indexes inline: it marks the user for a catch-up from Pebble
(the log says `derived index queue full, user marked for catch-up`). A flat 4095
therefore means "at least this far behind", and the work beyond it shows in
`bongo_search_index_catchup_users` (users waiting) and
`bongo_search_index_oldest_pending_seconds` (age of the oldest work not done).
Judge "the index kept up" on all three being zero, not on the backlog alone.

Also watch the machines themselves: CPU, memory, disk latency (`iostat -x 5`)
and free space on both.

Every `smtp`, `clients`, `probe`, `sink` and `sample` process writes a JSON
summary on exit, including SIGINT and SIGTERM. Stop a run with Ctrl-C and wait
for the summary file. Keep every one.

### 7.1 Ramp, mail only

Purpose: find the message rate limit. About 2 to 4 hours.

The probe measures delivery delay and search lag beside the ramp. Give it an
account that no other process uses (the last one). It sends one message each
`--probe-interval`, and that load is part of the test.

```sh
./loadgen probe --target-allow $SERVER:25,$SERVER:993 --test-domain bongo.test \
  --target $SERVER:25 --from loadgen@bongo.test \
  --probe-state-file seed.state --probe-account 9999 \
  --probe-imap-addr $SERVER:993 --probe-insecure-tls \
  --probe-duration 4h --probe-interval 5s --probe-size 8192 \
  --probe-summary ramp-mail-probe.json
```

```sh
./loadgen smtp --target-allow $SERVER:25 --test-domain bongo.test \
  --target $SERVER:25 --from loadgen@bongo.test \
  --rcpt u000000@bongo.test,u000001@bongo.test,u000002@bongo.test,u000003@bongo.test \
  --ramp 25:25:10m:600 --smtp-duration 4h --smtp-workers 64 --smtp-size 8192 \
  --smtp-summary ramp-mail-smtp.json
```

`--ramp start:step:interval:max` raises the rate by `step` every `interval`
until `max`. `--rate` holds a fixed rate instead; the two are exclusive. Add
`--source-addr` if one address runs out of ports or the generator saturates.

`--rcpts-per-message K` (default 1) puts K distinct recipients on every
message: K addresses in a row from the `--rcpt` list, starting at the message's
position in it and wrapping round. The run is refused when K is above the
number of distinct `--rcpt` addresses. Each recipient is one delivery in the
server, so K measures the cost of a message to a group, and it multiplies the
mailbox writes of a given message rate by K.

Stop condition: stop when the server stops keeping up. That is when accepted
messages fall below the offered rate, SMTP latency climbs steeply,
`bongo_search_index_backlog` or the queue grows without bound, the error rate
rises, or the probe counts messages lost. The summary marks a run invalid when
the generator saturated (exit 3); that run does not measure the server.

The probe's "lost" means "not seen within the probe timeout", not "never
delivered". When the delivery pipeline falls behind, accepted mail waits in the
queue and shows up minutes later. In the dry run 25 of 48 probe messages were
counted lost while the server was 11,000 messages behind, and every accepted
message was in the mailboxes once the backlog drained. Before calling mail
lost, wait for the backlog to clear (the count of `deliver: mail stored` log
lines reaching `bongo_smtp_messages_total`) and count the messages over IMAP.

Files: `ramp-mail-smtp.json`, `ramp-mail-probe.json`,
`ramp-mail-samples.jsonl`, `ramp-mail-raw.txt`, `sink-summary.json`.

#### Delivery with the index keeping up (US-P2)

The target for 1.0, set by the operator on 2026-12-26: on the reference server
(2 shared vCPU, 4 GB, ext4) the server delivers **50 messages a second with the
search index keeping up**, 95% of the mail can be found by search within 5
seconds of being accepted, and no message is missing from search. v0.17.0
delivered about 16 a second on the same kind of server.

Status: met on v0.23.0 on 2026-12-26, in two runs of 30 minutes: 95% found by
search within 1.7 seconds, none missing, at about 0.7 of the 2 CPU cores
(`docs/design/load-test-results-v0.23.0.md`). The final load test repeats it on
the last release before 1.0.

With the bundle it is `./generator/run.sh target`. That is 7.1 with these
differences:

- the data of the Phase 63 runs: 1,500 mailboxes of 50 messages, seed 1,
  `--body-text words`, antispam on, antivirus off;
- recipients: every mailbox in turn except the probe's, not four, because
  opening many search indexes is the harder case;
- a fixed `--rate 50` for 30 minutes (`--smtp-duration 30m`) in place of the
  ramp, 8 KB messages, with the probe beside it.

The target is met when all of these hold:

- every offered message was accepted without an error, and the generator did not
  saturate;
- `bongo_search_index_backlog`, `bongo_search_index_catchup_users` and the
  messages waiting for delivery do not grow from the fifth minute to the last,
  and all three reach zero within a minute of the end;
- the probe's time from accepted to found by search is at most 5 seconds at p95,
  and its lost count is zero;
- after the backlog is gone, the count of messages in the mailboxes and in the
  search indexes both equal the count accepted.

`loadgen bench` (docs/performance.md, "Baseline benchmark") reports the same kind
of figures, `delivery.delivered_per_second` and `delivery.index_lag_at_end`, from
a short burst on one machine. It is for comparing two builds and does not show
that the target is met.

### 7.2 Ramp, scanning off

Purpose: show how much of the limit is scanning work that remote agents could
take. About 2 to 4 hours. Stop the server, set `antivirus.clamav.enabled =
false` in its config, start it, and repeat 7.1 with new file names
(`ramp-noscan-*`). The built-in spam scorer cannot be turned off; this run
removes the virus scan only. Restore the loaded data first (section 9), and set
the key back afterwards.

### 7.3 Ramp, mixed traffic

Purpose: find the limit with clients connected. About 2 to 4 hours. Start the
clients first and the ramp after them. The clients read the accounts from the
seed state file, so they must match the data on the server.

```sh
./loadgen clients --target-allow $SERVER:993,$SERVER:995,$SERVER:8443 \
  --test-domain bongo.test --clients-state-file seed.state \
  --clients-imap-addr $SERVER:993 --clients-pop3-addr $SERVER:995 \
  --clients-dav-addr $SERVER:8443 --clients-insecure-tls \
  --imap-idle 5000 --imap-active 500 --dav 200 --pop3 100 \
  --clients-duration 5h --clients-ramp 10m \
  --clients-summary mixed-clients.json
```

Then run the `probe` and `smtp` commands of 7.1 with `mixed-` file names. The
active share of accounts is stated with the result. The first value to try is
10% of accounts active at once.

Server limits matter here: the per-IP caps in the test config must exceed the
client count, or the extra clients show as `refused_or_closed`. A POP3 source
address is blocked after 5 failed logins in 15 minutes, which stops every POP3
client behind that address (the run exits 6): check the state file matches the
server before starting.

Stop condition: as 7.1, plus client errors by class in the clients summary,
and IMAP, POP3 or DAV latency climbing.

### 7.4 Connection test

Purpose: find the limit on open IMAP connections. About 2 hours. This needs the
source addresses added in section 5 and the raised per-IP and total caps on
the server. Each source address supplies about 28000 ports per destination
with the default port range.

```sh
./loadgen clients --target-allow $SERVER:993 --test-domain bongo.test \
  --clients-state-file seed.state --clients-imap-addr $SERVER:993 \
  --clients-insecure-tls --imap-idle 60000 --clients-ramp 30m \
  --source-addr 10.0.0.11,10.0.0.12,10.0.0.13 \
  --clients-duration 2h --clients-summary conn-clients.json
```

Raise `--imap-idle` in steps across runs. The `clients` summary counts
connections per source address. Stop when connections are refused or closed
by the server, memory or file descriptors on the server run out, or
`bongo_protocol_connections` stops following the offered count.

### 7.4a Reconnect wave step (25,000 connections)

Purpose: check that a reconnect wave no longer collapses the server. In the
v0.19 run the 25,000-connection step failed: logins are bound by the TLS
handshake and bcrypt (about 16 a second per vCPU), connections timed out and
the open count peaked at 13,675. With the login caps (`limits`, see
`docs/performance.md`) every connection should either establish or be refused
at once, and the open count should rise to the cap. **Passed on v0.23.0**
(2026-12-27): all 25,000 clients connected in about 4.5 minutes, with no timeouts
(`docs/design/load-test-results-v0.23.0.md`, "Reconnect wave").

Server config: leave the `limits` block out (the defaults derive from the
machine) or set it, then restart. Keep `imap.max_connections` and
`max_connections_per_ip` as in section 4.

```sh
./loadgen clients --target-allow $SERVER:993 --test-domain bongo.test \
  --clients-state-file seed.state --clients-imap-addr $SERVER:993 \
  --clients-insecure-tls --imap-idle 25000 --clients-ramp 1m \
  --source-addr 10.0.0.11,10.0.0.12,10.0.0.13 \
  --clients-duration 15m --clients-summary wave-clients.json
```

A ramp of one minute is the wave: all 25,000 clients connect and log in at
once, over a few thousand accounts (clients take accounts in turn, so seed at
least a few thousand). Reading the result:

- In the `clients` summary, `temporarily_refused` counts the server saying
  "busy, try again" on purpose (IMAP `NO [UNAVAILABLE]`, POP3 `-ERR [SYS/TEMP]`,
  DAV 503). `timeout` counts clients that never got an answer, which is what the
  v0.19 collapse looked like. A pass has few or no timeouts.
- A connection the server closed during the TLS handshake (the handshake cap)
  shows as `refused_or_closed`: the client cannot tell it from the connection
  limit. Confirm on the server that `bongo_tls_handshake_refused_total` rose by
  about that count.
- On the server, `bongo_protocol_connections{protocol="imap"}` should climb to
  the offered count or to the cap and stay there, and `bongo_auth_busy_total`
  shows how many logins the node-wide password-check cap turned away. It does
  not count logins refused by the limit per source address, which with a few
  source addresses are most or all of `temporarily_refused`. A second `clients` run of the same
  accounts should show a much lower `imap_login` p50, because the
  verified-credential cache skips bcrypt for 5 minutes.
- One source address may hold only a quarter of the handshake slots. With
  three `--source-addr` values loadgen can use at most three quarters of them,
  so some handshake refusals come from the share, not the cap. Use at least
  four source addresses, or read the refusals with this in mind.
- SMTP submission logins refused with `454 4.7.0` appear as `deferred4xx` in
  `loadgen smtp`, not as a class of their own.

Record the open count, the three error classes above and `imap_login` p50 and
p99 in the report, with the vCPU count, and mark it against the 13,675 peak of
v0.19.

### 7.5 Account scale

Purpose: raise the account count past the target at a fixed active share until
something breaks. About 4 to 8 hours. Load a larger account set (section 6),
then run the 7.3 commands with `--imap-idle`, `--imap-active`, `--dav` and
`--pop3` scaled to the same share of the accounts. Watch `bongo_user_dbs_open`
and `bongo_user_db_evictions_total` against `storage.max_open_user_dbs`, and
the memory of the server. Open search indexes have their own cap,
`storage.max_open_search_indexes` (default 128): `bongo_search_indexes_open`
stops at the cap and `bongo_search_index_evictions_total` starts to rise once
more accounts than that are active. Stop when latency or errors leave the
range of the previous step.

### 7.6 Storage scale

Purpose: raise the message count in steps of 10 times. 1 to 3 days. At each
step load the data (section 6, the bulk loader), copy it, start the server and
record: disk used, the unique blob count and deduplication share, index size on
disk (`du` of the data directory), and the background job times
(`bongo_blob_gc_pass_seconds`, `bongo_raft_snapshot_seconds`, index rebuild and
backup time). Keep the sampler running across the idle period to see them.
Report the largest size actually tested; a pool larger than the disk rented is
not claimed.

To see where the disk goes by component (blobs, Pebble, the per-user SQLite
files, the Bleve indexes, the Raft log), per message and per account, run the
`storage` command. It loads scratch directories with the bulk loader and needs
no server. The method, the figures and the targets are in
[`docs/storage.md`](storage.md).

```sh
./loadgen storage --target-allow 127.0.0.1 --test-domain bongo.test \
  --storage-scale full --storage-out storage-report.json \
  --storage-summary storage-summary.txt
```

To compare values of the search index's merge floor (merge bytes, segments,
disk, search latency and open files of one index), run `merge-floor`. It also
needs no server; the figures are in [`docs/storage.md`](storage.md).

```sh
./loadgen merge-floor --target-allow 127.0.0.1 --test-domain bongo.test \
  --floors 100,2000 --sizes 500,2000 --batch 5
```

### 7.7 Soak

Purpose: run at 70 to 80% of the limit for 24 to 72 hours. Blob garbage
collection, Pebble compaction, Raft snapshots and disk growth show their effect
only over time. Start the `sample`, `probe`, `clients` and `smtp` commands of
7.3 with `--rate` set to 70 to 80% of the rate found, and durations of
`72h`. The `--rate 150` below is an example; use 70 to 80% of the limit found
in 7.1 and 7.3. Watch disk growth and free space, memory, and the background job
metrics. Stop when the time ends, or when disk space, memory or latency leave
their ranges.

```sh
./loadgen smtp --target-allow $SERVER:25 --test-domain bongo.test \
  --target $SERVER:25 --from loadgen@bongo.test \
  --rcpt u000000@bongo.test,u000001@bongo.test --rate 150 \
  --smtp-duration 72h --smtp-summary soak-smtp.json
```

### 7.7a Peak RSS under backlog

Memory must stay under a bound while the delivery spool and the search indexer
are both behind. Results from 2026-12-28 and the proposed bound (512 MiB) are in
`docs/performance.md` ("Both queues full, on Linux").

1. Set `telemetry.pprof = true` and `telemetry.prometheus.enabled = true` for
   this run only. pprof is served on the loopback control listener, never the
   public router.
2. Back the pipeline up. There is no switch that defers mail: with
   `on_failure = "quarantine"` (the default) or `"accept"` a stopped clamd
   does not back up the spool. Either point `antivirus.clamav.socket` at a
   test socket that accepts the connection and then never answers (the scan
   then holds each worker), or run the ramp stage above the rate the pipeline
   processes (`bongo_pipeline_incoming` rising). To back the indexer up, use a
   server built with the `soakhooks` tag and started with
   `BONGO_SOAK_INDEX_GATE=/path/to/file`: while that file exists the index
   worker waits, so `bongo_search_index_backlog` rises to 4,096 and then
   `bongo_search_index_catchup_users` rises. Remove the file to let it catch
   up, and always before stopping the server, because a shutdown waits for the
   worker. The peak is during the catch-up, so keep sampling until both are 0.
3. Hold the backlog until resident memory is level. Every few seconds record:
   - `ps -o rss= -p <pid>`, and on Linux the anon and file split from
     `/proc/<pid>/smaps_rollup` (`Rss`, `Pss_Anon`, `Pss_File`). On macOS use
     `vmmap -summary`; say which OS each figure comes from.
   - `go_memstats_heap_inuse_bytes`, `go_memstats_sys_bytes`,
     `process_resident_memory_bytes`, `bongo_search_index_backlog` and
     `bongo_search_index_catchup_users`.
   - Every 10 minutes `curl -s http://127.0.0.1:<control>/debug/pprof/heap -o heap-N.pb.gz`,
     then `go tool pprof -sample_index=inuse_space -base heap-1.pb.gz heap-N.pb.gz`.
4. Read it as three parts: Go heap (`go_memstats_heap_inuse_bytes`), non-Go
   anonymous memory (anon RSS minus the memory Go retains,
   `go_memstats_sys_bytes` minus `go_memstats_heap_released_bytes`: the SQLite
   page caches) and file-backed memory (mmapped Bleve segments and bbolt files, which
   the kernel can reclaim). A heap profile alone cannot explain RSS.
5. Report peak RSS, peak anonymous RSS and the three parts.

### 7.8 Failure

Purpose: restart under load, near-full disk and queue backlog. 1 to 2 hours.
Run the 7.3 load at a steady rate. Then, one at a time, with the sampler
running and restoring the loaded data between them:

1. Restart the server (`systemctl restart bongo`). Record how long it takes to
   accept connections and whether any mail is lost (the probe counts it).
2. Fill the disk until `bongo_storage_low` is set, and see what the server
   refuses.
3. Stop the sink and let the outbound queue grow; start it again.

Stop each case when the server has recovered or when it is clear that it will
not.

## 8. The report

`report` reads the files the other subcommands wrote and sends nothing. Write a
metadata file first (a string or a number is accepted for each key):

```json
{"version": "v0.15.4", "machine_type": "provider plan, 4 vCPU dedicated, 16 GB",
 "disk_type": "local NVMe", "file_system": "ext4", "seed": 1}
```

```sh
./loadgen report --target-allow $SERVER --test-domain bongo.test \
  --report-meta meta.json \
  --report-smtp ramp-mail-smtp.json --report-probe ramp-mail-probe.json \
  --report-sink sink-summary.json \
  --report-samples ramp-mail-samples.jsonl --report-raw ramp-mail-raw.txt \
  --report-bongo-config /etc/bongo/bongo.hcl --report-out ramp-mail-report
```

Add `--report-clients` for a stage with clients, and `--report-smtp` once per
generator when several share the load. `--report-machine`, `--report-disk`,
`--report-filesystem`, `--report-version` and `--report-seed` override the
metadata file. The report writes `ramp-mail-report.json` and
`ramp-mail-report.md`. An input you do not give becomes a "not measured"
section, never zeros. The config file is recorded as a SHA-256 only, never as
a copy.

"Blob bytes grown" and "Blobs grown" (JSON `server.blob_bytes_growth` and
`server.blobs_growth`) run from the first to the last blob GC pass seen in the
samples, not over the whole stage, and are negative when the store shrank. Both
come from the same two scrapes. A scrape counts once
`bongo_blob_gc_pass_seconds` has an observation, or both gauges are above zero,
so the zeros a server shows before its first pass are not the baseline, and a
store that really is empty after a pass is one. Without two passes (or with the
gauges not exposed) the report prints `not measured (reason)`, the JSON omits
both numbers and `server.blob_growth_not_measured` holds the reason. A samples
file from an earlier `loadgen` has no pass count: there a gauge at zero counts as
not set, and growth is measured only when the gauges changed or a restart
separates the two readings.

A report written by an earlier `loadgen` may hold the whole store, bulk-loaded
mail included, as growth. Run `report` again on its samples file before
comparing it. A new report of a stage too short for two passes omits both
figures, so comparing it with a report that has them shows them as `missing`
(and exits 5 where they are gated, see below). Two reports that both lack them
have no row for them.

Compare two runs, for example the same stage before and after a change, or
on two disk types:

```sh
./loadgen report-compare --target-allow $SERVER --test-domain bongo.test \
  --report-compare-baseline run1-report.json \
  --report-compare-candidate run2-report.json \
  --report-compare-threshold 10
```

It warns when the machine type, disk type, file system or seed differ, since a
difference may then be the hardware.

By default any figure outside the threshold, better or worse, exits 5, so two
runs of one setup must agree. To check a build against a baseline add
`--report-compare-gate regression`: the table then marks each figure worse or
better by the direction it improves in, and only a worse figure, a missing one
or a higher error rate exits 5.

A figure is gated only when it rests on enough samples and, for a latency,
when the difference is large enough to be more than process noise:

- `--gate-min-samples` (default 100): the count the figure rests on must be at
  least this in both reports. The count is the one the report holds beside the
  figure: a percentile's samples (`smtp_latency.count`, `clients.ops.*.count`,
  `fetch.*.count`, the probe's `count`), the accepted messages of throughput,
  delivery and per-message figures, the stored messages of the disk figures,
  `server.samples` for CPU, memory and open files during the load, and
  `server.wal_fsync_count` for the WAL fsync percentiles. A benchmark's start
  times and idle memory and open files are one reading per run
  (`startup.count` and `idle.count` are 1), so they are never gated unless
  you pass `--gate-min-samples 1`.
- `--gate-min-latency-ms` (default 0.1): a latency figure (a key ending in
  `_ms`) outside the threshold must also differ by at least this many
  milliseconds. A 4 KiB fetch of 0.129 against 0.093 ms is which cores the
  scheduler gave each process, not the server.
- `--gate-min-bytes` (default 1 MiB): the same floor for a total in bytes (a
  key ending in `_bytes`). Sizes per message have no floor.
- `--gate-skip-bucket-edges` (default true): the WAL fsync p99 is the upper
  bound of a histogram bucket, so it moves by a whole bucket (27.5 to 51.2 ms)
  or not at all, and is not gated. A report that lost the figure still fails.

Every other measured figure is printed after the gated table, under
`not gated (informational)`, with both values, both sample counts, its
verdict and the reason (for example `not gated: 5 samples` or `under the latency floor`).
It never sets exit 5, and nothing is dropped. A figure whose count a report
does not hold (a report written before the counts existed) stays gated; a
figure that one report lacks stays gated as missing unless the other report
holds it on fewer samples than the minimum. `--gate-min-samples 0
--gate-min-latency-ms 0 --gate-min-bytes 0 --gate-skip-bucket-edges=false`
gates every figure, as before the rule.

### A quick baseline on one machine

`loadgen bench` runs a fixed short benchmark against a bongo binary on the
machine it runs on (it starts the server itself, from a generated config) and
writes a report that `report-compare` accepts. It is for checking a change
against the previous release, not for sizing a deployment; docs/performance.md
explains what it measures and how to read it:

```sh
./loadgen bench --target-allow 127.0.0.1 --test-domain bongo.test \
  --bench-bongo-bin ./bongo --bench-dir /var/tmp/bongo-bench \
  --bench-label v0.19.0 --bench-out bench-report.json
```

Besides the load, `bench` runs a quiet delivery cost pass on each run: after
the rebuild start it sends `--bench-cost-messages` messages (default 20, one at
a time, 2 a second) with one recipient and again with
`--bench-cost-recipients` distinct recipients each (default 4, at most
`--users` minus 2), and reports the Raft log entries, FSM applies and WAL
fsyncs per delivered message, with the per-user SQLite `IndexMail` commits
and search index `Index` calls (not the whole index cost: docs/performance.md
says what is left out). `--bench-cost-messages 0` skips it. docs/performance.md
explains the figures:

```sh
./loadgen bench --target-allow 127.0.0.1 --test-domain bongo.test \
  --bench-bongo-bin ./bongo --bench-dir /var/tmp/bongo-bench \
  --bench-label v0.19.0 --bench-cost-messages 20 --bench-cost-recipients 4
```

Three flags exist for measuring how blobs are stored (docs/storage.md, "Message
bodies are stored compactly"). `--bench-compress-blobs on|off` writes
`storage.compress_blobs` into the generated configuration, so the seeded mail and
the load are stored that way; left out, the key is not written and a release
before it can still be measured. `--bench-fetch-protocols` also times POP3 `RETR`
and the web message download of the small and the large message (it turns the
POP3 listeners on); the figures are `fetch.pop3_small`, `fetch.pop3_large`,
`fetch.web_small` and `fetch.web_large`, which `report-compare` gates like the
IMAP ones.

`bench` checks that its runs agree with the same rule: `--bench-threshold`
(default 10%) and the four `--gate-` flags above. The figures it does not gate are listed under
`agreement.informational` in the JSON, with the reason and whether the runs
were within the threshold anyway, and in the Markdown summary under "Figures
not gated (informational)". With the default plan and load these are the
client operations and the delivery probe (1 to 60 samples a run), the
quiet-pass cost figures (19 accepted messages a pass), CPU, memory and open files
during the load (38 to 44 sampler readings), the start times and the idle
readings. The bulk loader and `loadgen storage` open their own blob store and
never read a server configuration, so `--bulk-compress-blobs` and
`--storage-compress-blobs` turn compression on for them; without it a loaded
store is always raw.

### Does disk use stay bounded

`loadgen soak` loads the benchmark's quick plan and then, over IMAP, moves,
expunges and empties and refills folders for several rounds, recording disk use
per component after each round. It needs a server built with the `soakhooks`
tag, which shortens the blob garbage collector's interval and minimum age and
the disk sampler's interval for the test; `make soak` builds that binary.
docs/storage.md ("Storage stays bounded") has the figures:

```sh
./loadgen soak --target-allow 127.0.0.1 --test-domain bongo.test \
  --soak-bongo-bin ./bongo-soak --soak-dir /var/tmp/bongo-soak \
  --soak-label v0.19.0 --soak-out soak-report.json
```

Exit codes, from the top of `scripts/loadgen/main.go`:

```
Exit codes, shared by every subcommand unless noted:

  0  ok (egress-check: the sink is reachable and no probe connected;
     bulk check: the stores match)
  1  interrupted by a signal, or a failed read, write, listen or connection.
     Per subcommand: smtp, clients and probe: interrupted (probe also: it
     stopped on a connection failure); smtp also: a send error ended the
     run; sink, seed, bulk, sample, report, report-compare: the work or a
     file write failed; seed: also when interrupted; egress-check: the sink
     is down or a probe connected, so the server could deliver direct to MX;
     bulk check: the stores differ, or there was nothing to compare
  2  usage error or refusal (a flag, the safety layer, an existing sample
     file without --sample-append); every subcommand
  3  smtp: run invalid, the generator saturated; bench: a run was invalid
  4  smtp: a fixed --rate was not held; clients: no operation succeeded and
     the errors do not point at the setup, so the server served nothing
  5  report-compare: a measured result or an error rate is outside the
     threshold, or a measured result is missing (with --report-compare-gate
     regression: one is worse, missing or a higher error rate); bench: the
     runs do not agree on every gated figure (in both, a figure under
     a --gate- limit never sets it); soak: a component's disk use
     did not stay bounded
  6  clients: no operation succeeded because of the configuration or
     reachability (authentication, TLS verification, connection refused, a
     refused redirect); the server was not measured
```

Exit 3 and exit 6 mean the run did not measure the server: fix the generator or
the setup and repeat the run.

## 9. Restoring and moving the data

Restore the loaded data before every run, so each run starts from the same data.

1. Stop the server.
2. Empty the data directory and unpack the copy from section 6 into it. Never
   unpack over the old data: files the last run added would stay. Check the
   path before running the `find`, which deletes everything below it:

   ```sh
   sudo zstd -t /root/loaded-SEED-USERS-MESSAGES.tar.zst &&
     sudo find /var/lib/bongo/data -mindepth 1 -delete &&
     sudo tar --zstd --numeric-owner -xpf /root/loaded-SEED-USERS-MESSAGES.tar.zst \
       -C /var/lib/bongo/data
   ```

   With a volume snapshot, restore it to a new volume instead and mount that at
   the data directory.
3. Delete the previous run's output files from the generator (`ramp-mail-*`,
   `mixed-*`, `conn-*`, `soak-*` and `sink-summary.json`), or use new names.
   Never reuse a state file that does not match the restored data.
4. Start the server and check that it hosts `bongo.test` and the accounts
   answer (one IMAP login from the generator).

### Moving the data directory to another machine or path

A single node starts on a moved data directory. The dry run moved a 22,000
message store to a new path with new Raft, gossip and listener ports, and it
elected itself and served all of the data. The steps that worked:

1. Stop the server with SIGTERM and wait for the process to exit (about a
   second). Never copy or move a running store.
2. Optionally copy the directory first (`cp -R`) as a reference, and compare it
   after the move with `loadgen bulk --bulk-check-a COPY --bulk-check-b MOVED`
   (both servers stopped; exit 0 means the stores match).
3. Move or mount the directory at the new `storage.data_dir`. Keep
   `server.name` unchanged: it is the node's Raft ID.
4. In the config change `storage.data_dir`, and `server.advertise_addr` if the
   machine has a new address. Raft and gossip bind the advertise address
   (`cluster.bind_addr` if set), so it must be an address of the new machine.
5. Start the server. A moved store that was stopped cleanly starts as fast as
   a normal restart: the log says `raft: skipping snapshot restore on start`
   and `fsm: derived indexes complete, skipping rebuild`. If it says
   `raft: restoring snapshot on start` or `fsm: rebuilding derived indexes`
   instead, Pebble or the clean-shutdown marker (`derived-indexes.clean`) did
   not move with the rest, and the start takes as long as a full re-index.
   Wait for the log line `raft: leadership acquired`. If it does not appear within a minute, stop and
   report; do not edit the Raft state by hand.
6. Check the data: one IMAP login per account for the message counts, one
   `SEARCH TEXT` for a word you know is in the bodies, and one delivery by
   SMTP.

What this does not prove. The dry run had only the address 127.0.0.1, so the
node moved to new ports, never to a different IP address. The mechanism is the
same (the node votes for itself by its ID, and binds the address in the
config), but confirm it on the first real move.

The stored Raft configuration keeps the old address. After the move, the log
still reads `initial configuration: ... Address:127.0.0.1:OLD-PORT` while the
node runs at the new one, because a start on existing state never rewrites the
configuration. That is harmless for one node, and the load test never adds a
second. Never add a node to a moved store without first checking what address
the stored configuration holds for the first node.

## 10. Removing the machines and volumes

After the last run:

1. Copy off what you keep (below), then check the copy.
2. Delete the generator's secrets: the `session-secret` file, `seed.state`,
   `bulk.state`, and any copy of the server's config.
3. Delete the server and generator machines at the provider.
4. Delete the volumes, the copies of the loaded data and any snapshots, unless
   you keep one on purpose.
5. Delete the SSH tunnels' keys if you created them for the test, and the
   firewall rules and any extra addresses.
6. Check the provider's bill and resource list the next day for anything left.

Keep:

- the reports (`*-report.json` and `*-report.md`),
- the raw sample files (`*-samples.jsonl`, `*-raw.txt`) and the summaries,
- the metadata files and the config hash the reports record,
- the seed, the plan flags, the exact commands and the Bongo version and
  commit tested.

Do not keep the state files or the session secret. The test config holds no
secret, so its hash is kept with the reports; delete the environment file or
unit override that sets `BONGO_WEB_SESSION_SECRET`. The reports do not contain
the secret.

## 11. Safety rules

(PRD section 6.4.)

- The machines hold only generated test data on throwaway domains. Never load
  real mail or real accounts onto them.
- No DNS record points real mail at them. `bongo.test` never resolves.
- Live DNSBL lookups are off, so no third-party service is flooded. SPF, DMARC
  and reverse-DNS lookups for `bongo.test` still reach the resolver and return
  NXDOMAIN.
- Run `egress-check` before every run, and do not start load if it fails.
- Expose neither `/metrics` nor the control listener to the internet. Reach
  both through an SSH tunnel.
- The tool refuses production hosts and domains. Do not use
  `--i-own-this-target`.
- Keep the state files and the session secret off reports, out of the
  repository and out of chat. Delete them at teardown.
- Probe addresses for `egress-check` are the operator's choice. Do not probe
  hosts you have no right to connect to.
- Remove the machines and volumes afterwards (section 10).
