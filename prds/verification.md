# Verification: v0.20 and v0.21

PRD: `prds/active/prd-1.0-criteria.md`, the stories shipped in v0.20 and v0.21 (US-A1,
US-P2, US-P3, US-P5, US-R1 to US-R4, US-C1 to US-C4), plus a check of every open criterion
in the whole PRD (task 60.3, US-Q4 criterion 1). Verified 2026-12-19 on `main` at
`67f160e9`, rigour `adversarial`: two verifiers per story group (implementation and tests;
edge cases and constraints), one for the cross-cutting requirements across
`v0.19.2..67f160e9`, and a completeness critic that combined the verdicts, re-checked the
five weakest passes and listed every open criterion. 10 agents, 0 dropped; key tests run
narrowly.

Earlier stories: the v0.19 stories were verified on 2026-12-03 and the v0.18 part of the
v0.17 PRD (US-012 to US-017) on 2026-11-29; both reports are in the git history of this
file, and their gaps were fixed in Phase 52 and on the v0.19 branch. US-P1 criterion 2 is
still open (recorded in 8.2).

`67f160e9` is before #341, which added the 14 sweep gap tests from 60.2. PWD-9 (no
router-level CSRF test for reset-password and reset-2fa), counted below under FR-csrf, is
closed by #341.

## Summary

60 items: 41 PASS, 19 PARTIAL, 0 FAIL.

| Item | Verdict |
|------|---------|
| US-A1 c1 to c5, US-R1 c1 to c4, US-R2 c1 and c2, US-R4 c1 to c6 | PASS |
| US-P2 c1 and c4, US-P3 c2 and c3, US-P5 c3, US-R3 c2 | PASS |
| US-C1 c2 and c3, US-C2 c1 to c3, US-C3 c2 and c3, US-C4 c1 and c2, US-Q4 c2 | PASS |
| FR-admin-gating, FR-write-fails, FR-config, FR-i18n, FR-no-sensitive-logging, FR-keytable-mixed-version, FR-templ, FR-deps | PASS |
| FR-csrf | PARTIAL: closed by #341 (PWD-9) |
| US-P1 c2, US-P5 c1 and c2 | PARTIAL, recorded in 8.2 (operator measurements) |
| US-P2 c3, US-P3 c4 | PARTIAL, recorded in the status notes and TASKS 57.3 and 57.2 (operator measurements) |
| US-Q1 c1 and c2, US-Q2 c1, US-Q3 c2, US-Q4 c1 and c3 | PARTIAL, open Phase 60 rows |
| US-P2 c2, US-P3 c1, US-R3 c1, US-C1 c1, US-C3 c1, US-C4 c3, FR-log-prefixes | PARTIAL, unrecorded before this report (below) |

## Unrecorded gaps

- **US-C3 c1, config validation.** `Config.Validate` validates `pipeline.retry` but never
  calls `PipelineConfig.Validate` (`internal/config/config.go`), which has no caller
  outside tests. `pipeline.workers = 0`, a negative `pipeline.max_incoming`, and an unknown
  stage name or backend pass `bongo config check` and `bongo serve`. 25 keys have no
  validation; the reasons are listed only in a test file.
- **US-P3 c1, busy paths.** The password-check gate's busy answer has no test for DAV
  (503) or the LDAP listener (busy, 51), although `docs/design/auth.md` says each protocol
  has one. The handshake cap covers implicit TLS only, not STARTTLS, HTTPS or LDAP; that is
  in `docs/design/auth.md` but not in 8.2.
- **US-P2 c2, attachments in the index.** No test shows a message's attachment text stays
  out of the indexed body; it rests on enmime's split. The 256 KiB truncation can cut a
  UTF-8 rune.
- **US-C1 c1, stable command list.** `bongo config check` is missing from the stable
  command list in `docs/compatibility.md`, and no test compares the cobra tree with it.
- **US-C4 c3, Homebrew tap.** v0.21.0 is published but `bongo-project/homebrew-tap` is
  empty: the push was refused (403) because the Quartermaster agent has no access to that
  repository. Pushed on 2026-12-20 once the operator granted access.
- **US-R3 c1, 8.3 bookkeeping.** Four 8.2 items added after the 57.8 triage have no 8.3
  disposition; the bongo-import macOS item is stale (US-C4 shipped the darwin zips); the
  load-average flake item has none.
- **FR-log-prefixes.** `deploy/LOGGING.md` still says a full index queue waits (US-P2
  removed that) and does not describe the pipeline retry and move-to-error lines.

## Notes, not gaps

- No test drives the agent wiring of the retry policy or `SetIndexLag`; both are one call,
  read in the code.
- US-R1 c4 edge: if the envelope write fails after delivery and the deferred rewrite also
  fails, the envelope goes to `error/` without its progress, and a manual requeue could
  deliver twice. It needs two disk-write failures in a row.
- `docs/node-restore.md` has five restore steps; the test comments cite step 6.
- Three IMAP log lines carry a folder name (`internal/imap/backend.go`); they predate this
  work.
- `prds/active/prd-administration-v0.17.md` has unticked boxes for US-010 and US-018,
  although Phases 46 and 47 are done.
- CI flakes seen on 2026-12-19, each passing on rerun: `TestSharedIdleSeesNewMail`
  (internal/imap, twice), `TestIMAPUIDsDescendingAreFastAndSorted` (internal/fetch,
  twice).

## Sweep

Every phase from 43 to 58 has a mutation sweep in `prds/progress.md`. Phases 47 to 57 were
swept by release in 60.2 (35 of 141 invariants broken: the doubted ones and controls); its
14 gaps have tests since #341.
