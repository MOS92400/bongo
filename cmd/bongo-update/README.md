# bongo-update

The service behind Bongo's version check. It answers `POST /v1/check` with the
current release and counts how many distinct installations run each version.
`docs/privacy.md` describes the check from the server's side.

It is one small binary that speaks plain HTTP and stores its counts in
PostgreSQL. Run it behind a reverse proxy that terminates TLS. A second,
private listener serves aggregate counts for a Prometheus scraper (see
Metrics).

## Requests

```
POST /v1/check
{"version": "0.17.0", "instance_id": "<32 hex characters>"}
```

The reply is `200` with exactly:

```
{"latest": "0.17.0", "release_notes_url": "https://...", "security": false}
```

- `security` depends on the version in the request: see `--security-since`.
  It is the only part of the reply that does.
- A leading `v` on the version is accepted and removed.
- The body must hold exactly those two string fields, at most 1 KiB. Anything
  else, a version that is not strict semantic versioning (no build metadata, at
  most 64 characters, so `dev` is refused) or an ID that is not 32 hex
  characters answers `400` and is not counted.
- Other methods on `/v1/check` answer `405`, other paths `404`.
- `GET /releases/{version}` (and `HEAD`) answers `302` to the GitHub release
  page of that version. It counts nothing.
- `GET /healthz` answers `200` without touching the database.
- If counting fails, the check still answers `200` and one line is logged
  without any request data.

## What is stored

Three tables, created at startup if missing (`schema.go`). Startup also adds
the `new_instances` column to a `daily_counts` table created by an earlier
version; existing rows read 0 in it.

- `seen (day, version, instance_id)`: the UTC day, the reported version and the
  random instance ID, one row per distinct combination. This is the day's set
  that makes distinct counting possible. It is deleted once the day's count is
  written.
- `instances (instance_id, first_day, last_day, version)`: per instance ID, the
  first and last UTC day it was seen and the version of its latest check.
  Written on every counted check. A row is deleted 30 days after the
  instance's last check, so an instance that checks in again after that counts
  as new.
- `daily_counts (day, version, instances, new_instances)`: distinct instance IDs
  per version per UTC day, and how many of them were first seen that day (not
  seen in the 30 days before). Rows are kept 13 months, then deleted.

An in-process job runs at startup and then every hour. In one transaction it
counts every completed UTC day into `daily_counts`, deletes those days' `seen`
rows, deletes `instances` rows last seen more than 30 days ago and deletes
counts older than 13 months. It is safe to run on several replicas at once:
each row is counted exactly once.

An instance that upgrades during a day is counted once under each version, in
both `instances` and `new_instances` of `daily_counts`.

The all-zero instance ID (`00000000000000000000000000000000`) is for trying the
endpoint by hand. Its checks are answered and kept in the day's `seen` set like
any other, but it is never counted and never written to `instances`.

The `instances` table starts empty when an existing deployment upgrades, so on
the first days after the upgrade every instance counts as new.

## Limits on counting

Anyone can send a valid-looking request with a version string and instance ID
of their choosing, so the service bounds what it will write per UTC day, in
memory and per process: at most 256 distinct versions and 1,000,000 counted
requests. A request over a bound is still answered 200 and is not counted, and
one log line per day and bound says so, without any request data. Per-client
rate limiting belongs to the operator's reverse proxy, because the service
never reads the client address.

## What is not stored or logged

No IP address, no request header, no user agent, no timestamp finer than the
UTC day and no access log. The code never reads the connecting address or any
request header, and `privacy_test.go` fails if it starts to. The standard
library's own error log is discarded, because it would otherwise print client
addresses. The only log lines are startup, shutdown, a failed startup database
connection, a failed count, a failed rollup and a failed metrics query,
without request data and without the connection string. A proxy in front of the service sees the connecting
address as for any HTTPS service; the service does not.

The endpoint takes unauthenticated requests, so anyone can send random IDs.
The per-day caps under "Limits on counting" bound how far that grows the day's
set; per-client rate limiting belongs to the reverse proxy.

## Configuration

Flags, each with an environment fallback (the flag wins):

| Flag | Environment | Meaning |
|---|---|---|
| `--listen` | `BONGO_UPDATE_LISTEN` | Address to listen on. Default `:8080`. |
| `--metrics-listen` | `BONGO_UPDATE_METRICS_LISTEN` | Address of the private metrics listener. Default `127.0.0.1:9090`. The service refuses to start if it could share a socket with `--listen`: the same port on the same host, or the same port with an unspecified host (`:9090`, `0.0.0.0:9090`, `[::]:9090`) on either side. |
| `--latest` | `BONGO_UPDATE_LATEST` | Latest release, e.g. `0.17.0` (a leading `v` is removed). Default: the version this binary was built with. A build that is not a final release (`dev`, an untagged commit or a pre-release such as `0.17.0-rc.1`) refuses to start without it, so a release candidate never advertises itself. |
| `--release-notes-url` | `BONGO_UPDATE_RELEASE_NOTES_URL` | An `https` URL. Default `https://update.bongo-project.org/releases/{latest}`. |
| `--security-since` | `BONGO_UPDATE_SECURITY_SINCE` | The oldest release that has every security fix so far, e.g. `0.19.1` (a leading `v` is removed). A server running an older version is told `"security": true`; a server running it or newer is told `false`. Set it to the release when a release fixes a security issue, and leave it there for the releases after it: they are normal updates for servers that already have the fix and security updates for servers that do not. Must not be newer than `--latest`. Default: not set. |
| `--security` | `BONGO_UPDATE_SECURITY` | `true` or `false` (nothing else). `true` tells every server, whatever it runs, that the latest release is a security update, and overrides `--security-since`. Use `--security-since` instead. Default `false`. |
| none | `BONGO_UPDATE_DSN` | PostgreSQL connection string, required. Environment only, so it never shows in a process list. Never logged. |

Invalid settings, a missing DSN or a database that is still unreachable after
about 30 seconds stop the service with a non-zero exit status. Error messages
never contain the connection string.

## Metrics

The metrics listener serves `GET /metrics` (and `HEAD`) in the Prometheus text
format. It is meant to be private: reachable by the scraper, never routed
publicly. It is a separate `http.Server` with the same timeouts and limits as
the main one, and `/metrics` answers 404 on the main listener.

- Only the path `/metrics` is served, compared exactly. Any other path answers
  404 and any other method on it answers 405 with `Allow: GET, HEAD`. The
  handler reads the request method and path only and takes no parameters.
- The output holds no instance ID and no request data.
- Values are read from the database on every scrape; nothing is cached. A
  database error answers 500 with a fixed body and logs one line without the
  driver's message.

All metrics are gauges with integer values. The labelled families have one
series per version, ordered by version. The `_all` families have no labels, so
an alert needs no sum.

| Metric | Labels | Meaning |
|---|---|---|
| `bongo_update_instances_seen_yesterday` | `version` | Instances seen on the last completed UTC day. |
| `bongo_update_instances_new_yesterday` | `version` | Instances first seen on that day, not seen in the 30 days before it. |
| `bongo_update_instances_active_30d` | `version` | Instances last seen on or after the day 30 days before today (31 calendar days including today), by the version of their latest check. |
| `bongo_update_instances_seen_yesterday_all` | none | Sum of `bongo_update_instances_seen_yesterday`. |
| `bongo_update_instances_new_yesterday_all` | none | Sum of `bongo_update_instances_new_yesterday`. |
| `bongo_update_instances_active_30d_all` | none | Sum of `bongo_update_instances_active_30d`: distinct instances. |

- An instance that upgrades during a day is counted under each version it
  reported, so the `*_yesterday_all` totals can exceed the number of distinct
  instances. The `*_active_30d` figures count each instance once.
- The all-zero test instance ID is in none of them.
- There is no date label. Only yesterday is exposed; the scraper keeps the
  history.
- Yesterday's figures are written by the hourly rollup, so for up to an hour
  after 00:00 UTC they can read 0. A check that arrives late can raise the
  figure of a past day slightly. The 30-day figures include today and are read
  live.

## Running

```
docker build -f deploy/update.Dockerfile -t bongo-update .
docker run --rm -p 8080:8080 \
  -e BONGO_UPDATE_DSN='postgres://user:password@db/updates?sslmode=verify-full' \
  -e BONGO_UPDATE_LATEST=0.17.0 \
  -e BONGO_UPDATE_METRICS_LISTEN=0.0.0.0:9090 \
  bongo-update
```

Inside a container, `127.0.0.1:9090` is reachable only from the container
itself. The example binds the metrics listener to `0.0.0.0:9090` in the
container and does not publish that port, so only a scraper on the same
container network reaches it.

or `make build` and `bin/bongo-update`. `SIGTERM` shuts it down gracefully.

## Tests

`go test -race ./cmd/bongo-update/` runs everything except the PostgreSQL
tests, which run when `BONGO_UPDATE_TEST_DSN` points at a database whose
`seen`, `daily_counts` and `instances` tables may be emptied and recreated. CI runs them against a
PostgreSQL service container.
