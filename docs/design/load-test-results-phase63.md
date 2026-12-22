# Load test results: delivery cost before and after Phase 63

2026-12-22. Two mail ramps on v0.21.0, repeated on a build of `main` at
`f17a085d9967`, which adds three changes: a lower merge floor for per-user search
indexes (docs/storage.md), trusted character set labels (docs/design/mail.md) and
a header backfill that parses only the headers. The causes are in PRD section 8.2
(`prds/active/prd-1.0-criteria.md`, items marked "60.7 load test").

**Status.** Each ramp ran once per version, on a shared-vCPU server. These are
not the final 1.0 figures: those need a tagged release candidate. Antivirus was
off, antispam on. No IMAP, POP3 or DAV load ran beside the mail.

## Setup

| | |
|---|---|
| Server | Hetzner cx23: 2 shared vCPU, 4 GB, local disk, ext4 |
| Generator | Hetzner ccx13: 2 dedicated vCPU, 8 GB; the v0.21.0 loadgen for every run |
| Data | 1,500 mailboxes of 50 messages, seed 1, `--body-text words`, sizes 2 KB:40, 8 KB:35, 32 KB:20, 128 KB:5; the same settled copy restored before each run |
| Load | 8 KB messages, 25 a second for 10 minutes, then 50 a second for 5.5 minutes: 31,500 messages |
| Config | the same file for every ramp; 512 open search indexes, 2,048 open user databases |

"Four" is the standard ramp, which sends to four mailboxes. "Spread" sends to
1,499 mailboxes in turn, so with 512 open indexes nearly every batch opens a
closed one. Both add the probe's own mailbox. The spread recipient list is not in
the bundle: it was a local change to `generator/run.sh`.

## Results

| | Four, v0.21.0 | Four, main | Spread, v0.21.0 | Spread, main |
|---|---|---|---|---|
| Accepted, SMTP errors | 31,499, 0 | 31,499, 0 | 31,499, 0 | 31,499, 0 |
| SMTP p50 / p95 / p99, ms | 35 / 246 / 344 | 12 / 31 / 78 | 655 / 1,573 / 2,228 | 13 / 43 / 82 |
| Probe messages seen | 186 of 186 | 186 of 186 | 83 of 186 | 186 of 186 |
| Delivery delay p50 / p95, seconds | 0.5 / 4.9 | 0.4 / 0.5 | 249 / 487 | 0.2 / 0.6 |
| Accept to found by search p50 / p95, seconds | 0.8 / 6.5 | 0.8 / 0.8 | 5 of 181 found | 0.5 / 1.4 |
| Most messages waiting for delivery | 283 | 117 | 21,254 | 72 |
| CPU per delivered message, ms | 28 | 12 | about 130 | 16 |
| CPU, cores, average / maximum | 1.0 / 1.2 | 0.4 / 0.7 | 1.5 / 1.5 | 0.5 / 1.0 |
| Resident memory, maximum | 233 MB | 226 MB | 957 MB | 821 MB |
| Open files, maximum | 151 | 274 | 5,712 | 7,182 |
| Search index files per mailbox after the run | 1.0 | 1.1 | 1.0 | 2.1 |

On v0.21.0 the spread ramp delivered about 11 messages a second and fell behind
from the first minute. On `main` neither ramp reached a limit: the server kept up
with 50 a second at about half its CPU, so the new limit is above that and was not
measured. The delay percentiles of the v0.21.0 spread run cover only the 83 probes
seen before the probe gave up.

## What the CPU does now

A separate four-minute spread run on `main` at 50 a second, one 60-second CPU
profile: 0.67 cores in use. Segment merging took 10% (77% on v0.21.0 while it
worked through the spread backlog) and character set guessing did not appear (47
to 53% in the fast phase of an earlier four-mailbox ramp on v0.21.0). No single
part stands out: the pipeline stages took 19%, garbage collection 12%, the search
index's persister 9% and accepting mail over SMTP 7%.

The test messages carry a correct character set label. Mail with no label, or one
that cannot be right, is still guessed and costs as much as before or slightly
more. The text is random words, so its indexes are larger than those of real mail.
