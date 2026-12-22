# Norman Progress Log

> Compressed 2026-08-22. Full history: [progress-archive.md](progress-archive.md).
> Entries below this header are appended as normal.

## Patterns and learnings

### Configuration & Deployment

PATTERN: [config] A NON-POINTER block field is MANDATORY under strict hclsimple/gohcl decoding — every config file lacking that block fails to decode ("Missing <name> block"), including the deployed bongo.prod.hcl. Adding fields to an existing block is safe; adding a new block is not, unless the field is a POINTER (`*FooConfig`) with nil-safe accessors. Precedent and the full explanation: the SpamAssassin field at internal/config/config.go:251-257.
PATTERN: [config] A dev-mode convenience default that overrides configuration UNCONDITIONALLY is a bug, not a shortcut: it silently discards operator intent, and it forces every in-process test to share one fixed resource.
PATTERN: [deploy] first-boot with a sidecar-provisioned cert: EVERY listener that reads that cert path (raft cluster.tls AND imap/pop3) must tolerate absence (warn+fallback), else one hard-fail crashes startup before the cert is written.
PATTERN: [deploy] Verify WHICH compose file owns a running container before deploying — `docker inspect <c> --format '{{json .Config.Labels}}' | grep config_files`.
PATTERN: [deploy] Shipping the code is not the same as fixing the bug. A feature gated on config that is not set changes nothing in production — check the live config before reporting a fix.
PATTERN: [scope] A dormant validation gate is a deployment-affecting change the moment you enable it. Enabling "validation that should have been running all along" is never a side effect of another task.
PATTERN: [docs] Verify what a security/trust feature does NOT grant before documenting it. Trusted networks skip origin authentication but confer no relay rights.

### Security & Trust

PATTERN: [security] apply key derivation at the single sign/verify choke point per purpose so all callers stay consistent with zero call-site edits.
PATTERN: [security] Derive the DKIM public TXT from the stored private PEM at render time and keep the private key OUT of the template DomainInfo struct — never add a private-key field to a view model.
PATTERN: [security] A "cannot parse, return unchanged" guard is a BYPASS when the function it guards is a sanitiser. Ask what an attacker gains by making parsing fail.
PATTERN: [security] A trust/authz flag in exactly ONE helper and comment it as the only permitted writer. `grep -rn "Trusted:\|\.Trusted ="` over non-test code proves "nothing else may set it".
PATTERN: [security] Trust is server-local and must never be accepted over the wire. Any RPC/HTTP ingress that reconstructs an internal envelope must strip server-derived security fields from the caller-supplied payload.
PATTERN: [security] Check a code comment's factual CLAIM, not just its reasoning. "External backends do their own SPF/DKIM checks" was stated confidently, sounded plausible, and was false.
PATTERN: [security] Prefer making a finding untrue over annotating it away. url.PathEscape makes the redirect target structurally single-segment; the #nosec only asserts that someone once believed it was safe.
PATTERN: [security] Before trusting a source IP, check whether an external party can cause the server to SEE that IP. With PROXY protocol enabled the answer depends on whether the port is directly reachable.
PATTERN: [security] Treat a G115 integer-conversion finding as real until you trace what CONSUMES the value. Here the conversion fed a `>=` comparison whose failure mode was silently disabling a quota.

### SMTP, DKIM & Mail

PATTERN: [smtp] Session relay policy lives in internal/smtp/server.go; real client IP available via PROXY protocol (internal/netx). Backend has a per-IP conn counter map (perIP) already — reuse/extend for rate limiting.
PATTERN: [smtp-client] Go's net/smtp hardcodes localName="localhost"; NewClient's `host` arg is only the TLS ServerName/AUTH name, NOT the HELO. Any outbound net/smtp client MUST call client.Hello(fqdn) as its first command.
PATTERN: [dkim] Per-domain signing goes through mail.DKIMRegistry keyed by the From-HEADER domain (not envelope sender); registry.Add(domain, signer) is the hook to load DomainRecord keys.
PATTERN: [dkim] The admin handler and queue worker share ONE mail.DKIMRegistry created at agent.go:~377; inject via setters BEFORE route/worker construction so generated keys sign immediately without a restart.
PATTERN: [dkim] DKIMRegistry.Sign is deliberately non-failing: nil registry, unknown domain, and signing error ALL return the message unsigned with a log and a nil error. Callers that need to know whether signing happened must pre-check Get(domain).
PATTERN: [mail] Server primary domain resolution lives in mail.ResolveServerDomain — reuse it for any outbound-hygiene domain need.
PATTERN: [headers] sanitizeHeaderValue(v) strips CRLF in internal/smtp/server.go — reuse the same approach for compose/bounce header building.

### Storage, Indexing & Deduplication

PATTERN: [store] Global (non-per-user) derived indexes go in the system.db SystemIndex; a store that mirrors Pebble→SQLite takes a *SystemIndex handle (nil-safe) alongside pebble+applier. Raft write FIRST (source of truth), SQLite second, return SQLite errors.
PATTERN: [store] Per-domain quota = separate /quota + /usage keys (never the clobber-prone DKIM DomainRecord); storage attributed to the mailbox owner's PRIMARY domain; enforce max-users at create + storage at RCPT. Recompute MUST reset cleared domains to 0.
PATTERN: [migration] Leader-only startup seeding mirrors ensureConfiguredDomain; keep the seeding CORE as a store-package func (testable with directApplier + SystemIndex, no Raft node).
PATTERN: [migration] Create-only seeding = Get-before-Put, but populate any lookup maps (email→id) BEFORE the skip so dependent phases still work on every re-run.
PATTERN: [dedup-storage] Reading only headers from a queued message does NOT need store.RawMessageBytes. blob_hash addresses a skeleton for split records, but attachment spans live only inside the top-level body.

### Delivery, Recipients & Tenancy

PATTERN: [delivery] ONE shared store.RecipientResolver injected into every recipient-resolving consumer (SMTP RCPT guard + pipeline + compose) guarantees RCPT-accept and delivery agree; resolver reads Pebble for node-correctness.
PATTERN: [delivery] Per-domain catch-all is the LAST resolver tier; the open-relay guarantee is simply "no /system/catchall/{domain} key ⇒ fall through to 550" — never accept unmatched mail for a domain without an explicit catch-all entry.
PATTERN: [dependency] address index (4.1) is the keystone for delivery (4.3), address mgmt (4.5), and send-as (5.1); tenancy ownership (6.1) gates isolation (6.2) + quotas (6.3).
PATTERN: [sendas] Send-as identity alignment = set ONE fromAddr and thread it into From header + envelope SenderEmail + Message-ID host; DKIM needs NO extra code. ENFORCE server-side only when from != session primary.
PATTERN: [verification] One-time email codes: crypto/rand generate → store SHA-256 hash + expiry + attempts (never the plaintext) → email plaintext via outbound queue → crypto/subtle constant-time compare on submit. NEVER log the code.
PATTERN: [tenancy] Admin isolation = one AdminScope in context (RequireAdminOrDomainAdmin middleware) + explicit per-handler helper called FIRST; lists FILTER (never just block) to avoid row leakage. For address ops, scope BOTH the target user's domain AND the address's own domain.

### MIME & Headers

PATTERN: [mime] struct-driven builder — buildAlternativeBody/buildRelatedBody each return (contentType, body []byte) so nested parts embed cleanly. Content-ID header is <id> (brackets, RFC 2392); cid: src is bare.
PATTERN: [mime] RFC 2045 6.4 forbids quoted-printable/base64 on message/* parts, so message/delivery-status must be 7bit — which makes it the caller's job to ensure the content really is ASCII.
PATTERN: [mime] Detect a header block's line ending by comparing the POSITIONS of "\r\n\r\n" and "\n\n", never by testing for CRLF first: a body blank line after an LF-only header block otherwise wins the vote.
PATTERN: [sanitize] bluemonday cid: scheme must be whitelisted via AllowURLSchemes globally; a Matching(regex) on img[src] alone is insufficient for non-standard schemes.

### Testing & Verification

PATTERN: [testing] Assert protocol-level behaviour on the wire, not just the pure helper. A unit test of the name resolver alone would have passed while the relay still sent EHLO localhost.
PATTERN: [testing] Asserting a protocol field with strings.Contains over the WHOLE message is vacuous: "d=example.test" and "from" both occur naturally in a DSN body. Extract the specific header (unfold continuation lines first).
PATTERN: [testing] Verifying DKIM without live DNS: dkim.VerifyWithOptions accepts a LookupTXT func; return "v=DKIM1; k=rsa; p=" + base64(PKIX pubkey) for <selector>._domainkey.<domain>.
PATTERN: [testing] Before accepting "these two values cannot differ, so the test would be vacuous", look for a NORMALISATION seam. Two lookups of the "same" identity often differ in case/trailing-dot/trimming handling.
PATTERN: [testing] A cross-user/permission test that gives each user its OWN fixture proves nothing — the denial comes from absence, not from the guard. Share ONE dataset and add a positive control.
PATTERN: [testing] A helper that allocates a resource by opening-and-closing cannot be called in a loop for DISTINCT resources — the kernel may reuse what it just reclaimed.
PATTERN: [testing] Prove an isolation fix by INJECTING the failure it is meant to contain. "The suite passes" does not demonstrate that one failure stays contained; only a deliberate failure does.
PATTERN: [testing] A "still applies" guard test is vacuous unless the DISABLED case would actually fail. Pick an input BELOW threshold and let only the mechanism carry it over, and add the paired negative control.
PATTERN: [testing] Prove a guard test is real by INJECTING the regression it claims to catch and watching it fail. Cheap, and the only actual evidence.
PATTERN: [testing] The strongest proof a test is not vacuous is a PAIRED NEGATIVE CONTROL on the same code path — signed passes / unsigned escalates.
PATTERN: [testing] `go test ./...` SKIPS build-tagged suites entirely and says nothing. Gate with -tags=integration.
PATTERN: [test] to assert no injected header, split output on \r\n and compare whole lines, not substring Contains (avoids false positives).

### Code Review & Implementation

PATTERN: [review] When you fix a divergence between a guard and the thing it guards, check the FALLBACK branch for the same divergence inverted. Fixing the happy path and leaving the error path is a common half-fix.
PATTERN: [review] Not every reviewer suggestion is an improvement. Dropping the explicit CRLF before a MIME close delimiter transfers the framing guarantee to a helper's return-value suffix.
PATTERN: [review] Worker-written tests need the same scrutiny as worker-written code. Two of three substantive issues in a round were test-quality, not implementation.
PATTERN: [review] When an advisor identifies a real problem, check its PRESCRIPTION separately from its diagnosis. The diagnosis may be correct but the prescribed fix may have side effects.
PATTERN: [review] An outlier is a signal: when eight sibling call sites carry an annotation and one does not, the odd one out is usually an oversight from a later change.
PATTERN: [review] When behaviour was pinned wrongly, INVERT the test rather than deleting it, and say in the comment what the earlier revision did and why it was wrong. The test then documents the trap.
PATTERN: [coupling] A pre-check that resolves an identity one way while the helper it guards resolves it another agrees only by construction. Comment the invariant at the seam.

### Specifications & Architecture

PATTERN: [spec] When a PRD prescribes "fall back to helper X", verify X's OWN fallback chain — ResolveServerDomain bottoming out at "localhost" made FR-20 and FR-21 mutually contradictory.
PATTERN: [spec] Second spec bug caught by advisor plan review this phase. Both were the same shape: a requirement locally plausible but contradicting a constraint elsewhere.
PATTERN: [design] "Quarantine on failure" is only a safe policy if the quarantine is drainable. Check the drain path exists BEFORE choosing quarantine as a failure mode.
PATTERN: [design] A boolean named `enabled` must actually disable. Treating it as informational while a different field selects behaviour inverts the operator's plain reading.
PATTERN: [design] A directory in a spool/queue layout is not a work queue just because it is named like one. Grep for what READS it before assuming a move into it does anything.
PATTERN: [design] When an interface param list reaches ~5 and the next addition is a security boolean, introduce a metadata struct. A trailing bool is exactly how a careless caller sets a security flag by accident.

### UI, Frontend & Documentation

PATTERN: [alpine-csp] for a plain/rich editor toggle, use two <template x-if> branches (not x-show) so the inactive input is removed from the DOM and only one same-named field submits.
PATTERN: [admin-ui] Per-entity detail sub-screen is the pattern for admin objects with many settings — a slim list + a /{id} detail page beats a wide table. The new GET route MUST carry the same scope check as its mutations.
PATTERN: [ui] When capping attacker-controlled content for display, cap the RAW bytes before escaping (escaping can expand ~6x), cut on a line boundary, and re-validate UTF-8 after cutting.
PATTERN: [ui] Reused existing `[data-copy-previous]` clipboard handler (bongo.js:1740) for per-row copy buttons — copies previousElementSibling.textContent; CSP-safe (no inline handlers).
PATTERN: [dns] DNS-config verification = compare ACTUAL vs EXPECTED-for-this-server, not existence. Keep the compare logic PURE, run the lookups concurrently with a bounded deadline, model 4 states (ok/fail/neutral/error).
PATTERN: [dns-guide] Pure builder `buildDNSGuide(...) ([]DNSGuideRow, pending bool)` — no I/O so the same values feed the on-page table, the BIND zone download, and unit tests; can never drift.
PATTERN: [dns-guide] Shared-host model: MX + all SRV targets = server SMTP.Hostname (read dynamically, never hardcoded). A/AAAA come from resolveServerIPs(mailHostname).
PATTERN: [dns-guide] Never publish an empty-p= DKIM record (worse than none = "revoked"). buildDNSGuide omits the _domainkey row and returns pending=true when no key exists.
PATTERN: [docs] Quoting a UI label from the i18n KEY instead of its VALUE produces confident, wrong documentation.
PATTERN: [docs] Relative links inside docs/ must not be prefixed with docs/. Grep for "](docs/" in any file already under docs/ before committing.
PATTERN: [docs] Deleting a false claim is not the same as correcting it. Removing "antivirus is a no-op" left testers with no guidance where they previously had wrong guidance.
PATTERN: [docs] The riskiest documentation sentences are the confident ones about failure modes ("fails to start if X"). Trace the actual code path for every failure-mode claim.

### Protobuf & Code Generation

PATTERN: [proto] PreferenceStore Get/Set marshal the whole UserPreferences, so new scalar proto fields round-trip with zero store code — only the generated struct changes. Use next free field number (never reuse).
PATTERN: [proto] Adding a new proto message triggers a 1-line buf-version header rewrite across ALL *.pb.go — expected, harmless; verify signature_html + real content are untouched.

### Workflows & Processes

PATTERN: [workflow] Workflow `args` may arrive as a JSON string — guard with `const A = typeof args === 'string' ? JSON.parse(args) : args`.
PATTERN: [workflow] isolation worktrees base off a stale commit in this harness — for tasks depending on just-committed in-session work, run non-isolated (isolate:false) sequential batches so workers see current HEAD.
PATTERN: [workflow] A workflow reporting failure may still have mutated the tree. Always `git status` after a failed run, and treat surviving content as UNREVIEWED.
PATTERN: [workflow] A classifier can return an agentType that does not exist, killing the implement stage while its own side effects survive on disk. Treat ANY non-DONE workflow as "check the tree".
PATTERN: [lint] Go sentinel error strings must be lowercase (ST1005); when the same text is user-facing, keep the sentinel lowercase and capitalize at the http.Error boundary.
PATTERN: [go] A nil pointer stored in an interface is NOT nil. Converting a concrete dependency to an interface "so tests can fake it" silently breaks every `x != nil` guard on it.

### Concurrency, CI & Observability

PATTERN: [concurrency] Two norman tasks can share a working tree safely when their FILES are disjoint, but they still share the BUILD. Give the second task scoped build/test commands and an explicit "these packages are not yours, report BLOCKED" rule.
PATTERN: [ci] Sequential steps in one CI job MASK each other — govulncheck failing meant gosec never ran, for months. When a job goes green after a fix, check whether later steps were ever reached before.
PATTERN: [ci] `gosec@latest` / `govulncheck@latest` in CI means a new upstream rule or advisory can turn the build red with no code change. Good for security freshness, bad for reproducibility.
PATTERN: [ci] When CI reports a finding you cannot reproduce, FIX THE TOOLING GAP FIRST — install the same version CI uses and reproduce locally.
PATTERN: [ci] An intentionally fragile CI step needs its rationale AT THE STEP. Unpinned scanners look like drift to anyone who did not choose it.
PATTERN: [ci] A green deploy pipeline alongside a red test pipeline hides breakage indefinitely: the artefact still ships, so nothing feels broken. Check per-JOB status, not "did a run happen".
PATTERN: [container] Non-root low-port binding no longer needs setcap: run as the target uid with sysctl net.ipv4.ip_unprivileged_port_start=0, cap_drop ALL and no-new-privileges (18.19). The old setcap/su-exec model ruled out no-new-privileges.
PATTERN: [rate-limiting] inject nowFn for deterministic window tests; sweep map every N calls to bound memory without a background timer.
PATTERN: [pipeline] A composite/fallback processor that returns one backend's result verbatim drops any field only the OTHER backend populates. Adding a field to StageResult means auditing every place a StageResult is chosen.
PATTERN: [integration] web-UI integration tests need agent.NewAgent + a.Run (dev role, admin@localhost/admin) — the raft createTestNode/sharedStartHTTP helpers only expose /internal routes. Run with `go test -tags integration ./test/integration/`.

### Debugging, Observability & Operations

PATTERN: [debugging] Before adding instrumentation, check whether the system already persisted the measurement.
PATTERN: [debugging] Establish whether an outlier is the norm before chasing it. Median over 42 historical messages reframed this from "delivery is slow" to "the first delivery after a restart is slow".
PATTERN: [debugging] Fixing real bugs found along the way is not the same as fixing the reported bug. Three genuine defects can be found and none was the cause.
PATTERN: [debugging] When a scraping test stops finding what it expects, DUMP WHAT THE PAGE ACTUALLY CONTAINS before theorising.
PATTERN: [correctness] A timeout argument is not a bound unless you check what the callee does with it. `raft.Apply(cmd, timeout)` bounds ENQUEUE only; `future.Error()` is unbounded.
PATTERN: [observability] Sending a subsystem's logs to io.Discard converts a five-minute diagnosis into a multi-hour one. Consensus, storage and anything else that can block the write path should never be silent.
PATTERN: [ops] A backup verification script is itself untested until it has run against a real archive.

### Imports & Planning

PATTERN: [import] Verify a PRD's cited call sites before turning them into tasks. Three of the tasks changed shape once the actual signatures and the runner's error path were read.
PATTERN: [import] Re-check a PRD's stated dependencies at import time. This one was written two phases ago and its central "this field does not exist yet" caveat had since become false.

## Key decisions

- **2026-07-18** Phase 3 (multi-domain sending) recommended to execute first: independent, low-risk, unblocks hosting-for-sending. Phases 4→5→6 are sequential; Phase 6 is the security-critical bulk.
- **2026-07-19** Phase 6 scoping confirmed with operator: (1) context-injected authorized-domain SET + explicit per-handler filter/check + adversarial isolation tests; (2) incremental with checkpoints; (3) user belongs to domain of PRIMARY address; (4) per-domain max-users AND aggregate storage.
- **2026-07-19** Operator chose to WAIT and bundle Phase 5 (5.2 verification) + hygiene WITH Phase 6 (no separate v0.6.0).
- **2026-08-19** Antivirus failure policy = quarantine. Prerequisite 12.4 (bulk rescan) added because the existing release path was non-functional — it moved mail to a directory nothing reads.
- **2026-08-18** Keep both security scanners at @latest so new findings surface, accepting that CI can go red with no code change. govulncheck queries the live Go vulnerability database; gosec is a static analyser so @latest buys new rule classes.

## Recent entries (full detail)

## 2026-08-22 — Backups VERIFIED (first real run of verify-restore.sh)

All four checks pass against `bongo_2026-08-22_03-05-02.tar.gz` (9.9M): extracts with data/ +
secrets/, sampled blob hashes to its own filename, DKIM key parses, and a real server starts
against the restored data and reports ready. "We have backups" is now evidence rather than an
assumption.

**The first run failed on a bug in the script itself**, not the backup: `web.session_secret is
required outside dev mode`. The prod config deliberately keeps the secret out of the file
(BONGO_WEB_SESSION_SECRET), so a config derived from it has none. Fixed in `1a0e0b1`-era commit by
injecting a throwaway secret — the test instance has every listener disabled and is deleted on
exit, so it needs A secret, not THE secret. Verified end to end locally against a synthetic archive
built from a REAL Pebble store before asking the operator to reinstall it.

Host setup: `/usr/local/sbin/verify-restore.sh` and `/usr/local/bin/bongo-go`, both
root-owned, with `(root) NOPASSWD:` on the script only. Re-run over ssh with
`sudo -n /usr/local/sbin/verify-restore.sh --latest`.

Not yet checked: DKIM key vs published DNS (`VERIFY_DKIM_DOMAIN`), which sudo's env_reset strips.

PATTERN: [ops] A backup verification script is itself untested until it has run against a real
archive. This one had a latent failure that only a production run could expose — the same class of
problem it exists to catch.
PATTERN: [security] A NOPASSWD sudoers rule pointing at a user-writable script is full passwordless
root in disguise. Scoping is only real if the target is root-owned and not writable by the granted
user.

## 2026-08-22 — norman import: Phase 13 (DNSBL / blocklist checks)

Imported `prd-dnsbl-blocklist-checks.md` (research -> backlog). 5 tasks from 4 user stories / 11 FRs.

Verified the PRD's cited dependencies before importing rather than trusting them — it was written
before Phase 12 and two of its assumptions had changed:
- FR-7's trust skip is now directly implementable: `env.GetTrusted()` exists (`builtin.go:169`).
  The PRD says "QueueEnvelope currently has no such field" and offers a fallback; that fallback is
  no longer needed.
- The `DNSResolver` seam is real (`internal/mail/spf.go:41`, LookupTXT + LookupIP), so DNSBL's
  A-record queries fit without inventing an abstraction.
- `proxy_protocol = true` on prod, so the PRD's decisive caveat is already satisfied — but it
  inverts if bongo moves to face the internet directly, which the operator has planned. Captured
  in 13.5 rather than left as a footnote.

Also carried B8 forward into 13.2: config validation must happen at the point of use, NOT by wiring
`cfg.Validate()` into startup.

PATTERN: [import] Re-check a PRD's stated dependencies at import time. This one was written two
phases ago and its central "this field does not exist yet" caveat had since become false.

## 2026-08-22 — 13.1 DNSBL lookup engine — DONE

Commit: 9ddfa33. New package `internal/dnsbl` (dnsbl.go, query.go, cache.go + tests).
Advisor plan returned REVISE (amended FR-3); code review returned MINOR with 7 findings,
all fixed by the orchestrator before commit:

1. Cache poisoning — a cancelled/expired parent context produced an all-timeout Result that
   was cached for a full TTL, silencing DNSBL for that IP. `lookup` now returns `cacheable`,
   false when `parent.Err() != nil`. Guard: TestCheck_CancelledParentIsNotCached.
2. Collector could drop a buffered result — `select` picks pseudo-randomly when both
   `<-ch` and `<-ctx.Done()` are ready. Added a non-blocking drain before writing zones off.
3. Cached `Result.Zones` aliased one backing array across all callers. Cloned on get and set.
4. Comment cited the 2026-08-17 barracudacentral incident as a shared-resolver policy error;
   the PRD says it was a genuine listing of a recycled IP. Rewrote the comment to the real
   rationale and recorded the FR-3 deviation in the PRD itself.
5. Non-positive timeout/TTL not clamped — a missing HCL value in 13.2 would silently disable
   DNSBL. Now clamped to defaults with a Warn.
6. FR-4 timing assertion allowed 5x the timeout with only one hanging zone — a per-zone-timeout
   implementation passed it. Tightened to 2x with three hanging zones.
7. `queryName` failure path was the one silent fail-open branch. Now logs and records Err.

Gate: `make test-all` green (35 packages), gosec clean, golangci-lint 0 issues.

PATTERN: [testing] A latency guard can pass against a broken implementation if some OTHER
mechanism still bounds the observable time. Injecting per-zone timeouts did NOT fail the FR-4
test, because the collector's shared deadline still capped elapsed time; only removing the
collector bound as well produced the 3x latency the test was written to catch. When proving a
timing guard, check WHICH mechanism the injection actually disabled.

PATTERN: [testing] Attributing a flake to the change under test needs more than "it passed
once with the package removed". First run showed dnsbl-present FAIL / dnsbl-absent PASS, which
looked causal; repeating at -count=1 gave pass, pass, fail with the package present. Repeat
before attributing.

PATTERN: [testing] The FSM writes Pebble and THEN updates derived indexes, so any test that
polls Pebble for a key and then asserts the SQLite/Bleve row can observe the gap. Poll both.
Fixed TestEnsureConfiguredDomainSeedsOnStartup, which failed ~1 run in 3.

## 2026-08-22 — 13.2 DNSBL config block — DONE

Commit: 4c61ded. internal/config (DNSBLConfig/DNSBLZone + accessors + Validate),
internal/agent/agent.go (startup validation), deploy/bongo.example.hcl.

Workflow returned BLOCKED — not a decision blocker, the worker simply ran out of time
before `make test-all` finished and declined to claim DONE without observing it. Correct
call, but it meant the advisor code-review stage never ran; orchestrator reviewed instead.

Defect found in review and fixed before commit: config normalised zone names with
trim+lower-case only, while internal/dnsbl.normalizeZone ALSO strips a trailing dot.
So `zone "zen.spamhaus.org"` and `zone "zen.spamhaus.org."` passed Validate as two
distinct zones and then collapsed to one in the checker — the same blocklist queried
twice, its weight counted twice against the sender. Confirmed with a throwaway probe
(both names reached DNSBLZoneNames intact) before changing anything. Fixed with a single
normalizeDNSBLZone helper used by both Validate and resolvedZones.

The test that should have caught it was named "duplicate zone name differing only by case
and trailing dot" but its data differed only by case. Split into real cases (trailing dot;
case + dot + surrounding space; bare "." which must be rejected as an empty name) and
proved non-vacuous by removing the TrimSuffix and watching all three fail.

Worker did better than the task spec in one place: validation wired at the TOP of
Agent.Run rather than the SMTP call site the task named, because the SMTP branch is
skipped for agent-role nodes and for nodes with SMTP disabled. Covers every role.

PATTERN: [config] When two packages normalise the same identifier, they must share one
helper or be pinned to each other by an explicit test. config and internal/dnsbl each had
their own zone-name normalisation and they disagreed on trailing dots — validation passed
and the duplicate reappeared downstream. A mismatch between a validator's notion of
identity and the consumer's is invisible to both packages' own tests.

PATTERN: [testing] Check that a test's DATA matches its NAME. A subtest called "...differing
by case and trailing dot" contained no trailing dot; the requirement read as covered in the
worker's report and in the test list, but nothing asserted it.

PATTERN: [testing] test/integration helpers discard the error from `a.Run(ctx)`
(`go func() { a.Run(ctx) }()`), so a genuine startup failure and a merely slow startup both
surface as "agent not ready in time" with no cause. Anything added early in Run() that can
return an error will present as a readiness timeout.

PATTERN: [ops] A killed background wrapper does NOT kill its `go test` child. Starting a
second integration suite on top of a surviving one starves both under -race and produces
readiness timeouts that look like real failures. Check `ps -eo cmd | grep integration.test`
before attributing an integration failure to the diff. Run long gates with
`setsid nohup`, and confirm no strays before re-running.

## 2026-08-22 — 13.3 DNSBL wired into antispam scoring — DONE

Commit: b28121d. internal/pipeline/antispam/{builtin.go,dnsbl_test.go},
internal/agent/{antispam.go,antispam_test.go,agent.go}.
Advisor plan REVISE, code review MINOR with 4 findings: 3 fixed, 1 filed as B14.

Advisor caught a gap in the ORCHESTRATOR'S task spec, not the worker's code: the task
named only buildAntispamProcessor, but there is a SECOND construction site,
startProcessorAgent in agent.go. Following the spec literally would have left agent-role
nodes with DNSBL configured and enabled while never checking anything. Both wired.

Fixed before commit:
1. Debug log bound score_before to the pre-DNSBL score on every iteration while score_after
   was the running total, so with two listed zones the second line implied one zone
   contributed what both did. Logs the running value now.
2. The "feature disabled" row in the skip-rule table built a processor with the fake
   resolver unwired, so calls==0 held regardless of applyDNSBL's behaviour. Removed, with
   a comment pointing at TestBuiltinDNSBLDisabled_ScoringUnaffectedBySourceIP which covers
   it for real.
3. Dead assertion: `Action == "reject"` checked immediately after asserting the action was
   "quarantine". Unreachable, and implied reject is a state this stage can reach.

B14 (filed, out of scope): CompositeProcessor replaces the winning StageResult wholesale
and carries across only DmarcResult, dropping Reasons. On an rspamd/spamassassin
deployment the dnsbl_<zone> reason never reaches X-Spam-Reasons, breaking US-004 there.
Pre-existing. Not biting prod, which runs backend = "builtin" with rspamd disabled, so no
composite is constructed.

Gate: make test-all EXIT=0, 35 packages. gosec 2 findings, both LOW and pre-existing
(agent.go:1857/1877 unhandled Close()). golangci-lint 0 issues.

PATTERN: [scoring] Where a signal enters a blended score changes what an operator's
configured number MEANS. Adding DNSBL before the `0.6*heuristic + 0.4*bayes` blend would
have turned a configured weight of 0.4 into 0.24. Any new signal must state which side of
a blend it lands on and why.
PATTERN: [wiring] Before specifying "wire X in at <site>", grep for every construction site
of the thing being wired. internal/agent has TWO antispam processor construction paths
(buildAntispamProcessor and startProcessorAgent) that build different option sets. A
single-site task spec silently disables the feature on one deployment shape.
PATTERN: [trust] The "trust never bypasses filtering" rule admits origin-REPUTATION signals
as a legitimate exception, distinct from content filtering. DNSBL skips on Trusted; the
reasoning is in the comment specifically so the general rule is not eroded by the exception
and the exception is not "fixed" away by someone applying the general rule.
PATTERN: [review] Third instance this phase of a test that reads as evidence while asserting
nothing (12.3 vacuous Bayes guard, 13.2 subtest named for absent data, 13.3 unwired fake +
unreachable assertion). Check the DATA and the WIRING, not the test name or the report.

## 2026-08-22 — Phase 13 verification (adversarial) — 5 findings fixed

Commit: d171e73. Ran a 4-lens adversarial verification over the whole phase: PRD
conformance, test vacuity, security/failure modes, docs-vs-code. Every finding was handed
to a separate agent instructed to refute it. 20 raised, 15 refuted, 5 confirmed.

Security lens: 0 of 6 survived. Fail-open, skip rules, cache bounds and score clamping all
held under adversarial reading.

CONFIRMED AND FIXED:
1. (docs, the serious one) bongo.example.hcl claimed a listing "never rejects or
   quarantines on its own" while its own suggested weights summed to 0.95 against a 0.9
   high_threshold. An IP listed on all three suggested zones would be QUARANTINED by
   blocklists alone -- message removed from delivery, no DSN, deleted at
   quarantine_retention. Claim corrected to what is actually guaranteed, weights lowered to
   total 0.75, and the arithmetic is now asserted by the doc-contract test.
2/3. (tests) BOTH wiring tests passed with the wiring deleted.
   TestBuildAntispamProcessorDNSBLWiring used a Trusted envelope, so applyDNSBL's trusted
   skip returned before the checker was consulted. TestStartProcessorAgentDNSBLWiring never
   called startProcessorAgent and merely duplicated an existing dnsblOption test. Both now
   assert via BuiltinProcessor.HasDNSBL and were verified to fail on deletion; agent-role
   option assembly extracted to Agent.buildAgentAntispamProcessor to be reachable at all.
4. (comments) Three test doc comments cited FR numbers describing other requirements.
5. (docs) The proxy_protocol justification was factually wrong -- a PROXY header from a
   non-private peer is ignored and the real socket address used, so a public sender's IP is
   NOT lost. Advice unchanged, reasoning replaced with the real risk (a local/LAN-adjacent
   peer asserting an arbitrary source IP).

PATTERN: [docs] Shipped example values ARE the configuration operators copy. Check the
example's own numbers against the thresholds its prose promises: the "never quarantines"
claim was disproved by three weights in the same file, and a test asserting the
contradicted behaviour already existed and had been green for a day.
PATTERN: [testing] A test whose envelope/input triggers an early-return skip in the code
under test cannot observe anything downstream of that skip. Both DNSBL wiring tests chose
Trusted inputs to avoid live DNS and thereby guaranteed they asserted nothing.
PATTERN: [testing] "Cannot be unit tested" is often "is not a named function". Extracting
an inline switch case into a method made a construction site with zero coverage testable
in a few lines.
PATTERN: [verify] Adversarial refutation earned its keep: 15 of 20 findings did not
survive, including confidently-argued ones citing real line numbers. Refutation caught a
verifier assuming every FR citation in a touched file referred to the PRD under review.

## 2026-08-30 — norman import: B15 → Phase 14 (blob GC reference integrity)

Imported B15 from the backlog. B15 had no PRD (it was a one-row backlog entry for an
investigation with an unknown root cause), so a PRD was written first per the documented
PRD → import → continue workflow, then imported to backlog/ and extracted into Phase 14
(7 tasks).

Operator decisions taken at PRD time:
- Investigate AND fix in one PRD, rather than splitting diagnosis from repair.
- Returning `blob_gc` to "on" IS part of done (14.7), so dryrun is explicitly temporary.
- The two already-deleted blobs get attributed but NOT recovered (US-004, Non-Goals).

Grounding done during PRD authoring, so 14.1 does not start from zero:
- CONFIRMED GAP: `OutboundMessage` carries blob refs in two fields — `blob_hash = 5` and
  `repeated BlobRef attachments = 14` (populated at internal/queue/worker.go:166) — and
  `collectReferencedBlobs` reads only `msg.BlobHash`. Queued mail using attachment-dedup
  has its attachment blobs uncounted. This is 14.2.
- Two silent-skip paths in the same function: both the mail and queue loops `continue` on
  a `Value()` error and on a failed `proto.Unmarshal`, so an unreadable record contributes
  no references and says nothing. The spool branch argues the opposite in its own comment
  and returns an error. This is 14.3.
- RULED OUT: blobs are not held by calendar events or contacts. `BlobRef` appears only in
  mail.proto (MailMeta.raw_message, .attachments) and queue.proto (OutboundMessage), and
  `Contact.vcard_raw` is inline bytes. NOTE: the key-space table in CLAUDE.md claims
  `contact/{guid} → contact + BlobRef (vCard)`, which is stale and should be corrected.

PATTERN: [investigation] A proto-field census beats reading the consumer. Grepping BlobRef
across proto/ bounded the problem in one step — it both found the uncollected queue field
and ruled out the events/contacts hypothesis that reading the key-space docs had suggested.
PATTERN: [docs] The key-space table in CLAUDE.md described a BlobRef on contacts that does
not exist in the proto. Architecture docs drift; confirm against the schema before treating
them as the reference set.

## 2026-08-30 — 14.1 DONE: blob GC reference-set audit

Read-only audit on the advisor model, briefed AGAINST the two gaps already identified so it
would not re-derive them and was told explicitly that the value was in finding what the
prior reading had anchored past. Eight gaps found, three of them HIGH.

VERIFIED THE THREE LOAD-BEARING CLAIMS AGAINST SOURCE before accepting the report:
- blobstore.go Put early-returns on Exists without touching the file: confirmed.
- pebble ValueAndErr sets i.err (pebble@v1.1.5/iterator.go:2199-2208): confirmed.
- prevBlobs is assigned on every non-"off" pass, so dryrun accumulates: confirmed.

HEADLINE (new, HIGH) — dedup defeats the mtime grace. BlobStore.Put/PutReader return early
when Exists(hash), never touching the file, so a deduped write leaves the ORIGINAL mtime.
planBlobSweep's only time protection is mt.After(cutoff). A year-old unreferenced blob that
becomes referenced again DURING the reference scan is therefore both absent from the
snapshot and older than the cutoff, and is deleted while a brand-new MailMeta points at it.
The stamped-message path makes this deterministic: deliver.go notes a redelivery re-derives
identical stamped bytes and hash. Produces exactly the observed symptom - metadata present,
body missing, small count. Root cause is the absence of any barrier between the scan and
the delete; fix is to re-validate candidates immediately before deleting.

MY CLAIM HALF WRONG. The proto.Unmarshal continue is a real gap. The Value() continue is
NOT: the error is recorded on the Pebble iterator and surfaced by Close(), which
collectReferencedBlobs checks, so a value-read failure already aborts the sweep. It reads
like a bug and is safe only by a non-obvious library property. PRD and PR #7 description
both corrected.

OPERATIONALLY URGENT — prevBlobs is not reset on a mode change, and dryrun still populates
it. Flipping blob_gc back to "on" would delete the entire accumulated dry-run candidate set
on the FIRST pass, with no fresh two-pass confirmation. Production is on dryrun right now,
so this must land before 14.9.

ALSO: prev survives a failed pass (returns prev, not empty), so "two consecutive passes" can
span hours. Making unmarshal fatal REQUIRES tightening the key filter first - it matches
bytes.Contains(key, "/mail/"), so a user-created mailbox named `mail` yields a
MailboxMessage that fails to unmarshal as MailMeta; fatal-without-filter lets any user
disable the GC. Spool scan order can miss an envelope moving backward. The scan reads only
the node-local spool, which is not replicated.

ORDERING QUESTION ANSWERED: all four sweeps run sequentially in ONE tick, mail first and
blobs last, which explains the 14-minute gap - the metadata reclaim supplied the 17
candidates and the two-pass rule correctly held them one interval. Correct behaviour, NOT
the fault. Worth changing anyway since sharing a tick collapses a full interval of margin.

FORENSIC NARROWING: nothing ever removes envelopes from spool/deliver/, so every delivered
message's pre-stamp original stays pinned forever. The 17 deleted blobs were therefore
almost certainly stamped bodies, split attachments or compose/Sent blobs, not inbound
originals.

13 hypotheses ruled out with evidence, including my own leading one (mailbox rename/delete
stranding msg/ keys without /meta - refuted: both are single commitSyncBatch operations).
Also confirmed only two blobs.Delete call sites exist, so CLAUDE.md's "the GC is the ONLY
component that deletes blobs" holds.

Phase 14 re-scoped from 7 tasks to 10; 14.2 is now the re-validation fix, not the queue
field.

PATTERN: [gc] A mark-and-sweep whose mark phase is a point-in-time snapshot must
re-validate at the sweep, not rely on an age heuristic. Content-addressed dedup breaks the
"old object = safe to delete" proxy outright: a dedup hit creates a brand-new logical
reference with an arbitrarily old physical timestamp.
PATTERN: [storage] In content-addressed dedup, the write that does nothing is the write
that needs the bookkeeping. Short-circuiting on Exists is correct for bytes and wrong for
liveness, and it makes the cheap path the unsafe one.
PATTERN: [proto] A field added to a message is not automatically added to every consumer
that SCANS it. attachments=14 was wired into its writer and its reader and missed in the
third consumer, the reference scanner. Blob-bearing fields need a census of every scanner.
PATTERN: [review] Briefing an auditor with your own hypotheses AND an explicit instruction
to refute them is worth more than withholding them. It refuted half of one, confirmed the
other, and spent its effort on ground I had not covered - finding a better root cause than
the one I brought.
PATTERN: [agents] Verify an agent's load-bearing claims against source before acting. All
three checked out here, but one of them reversed a conclusion I had already written into a
PRD and a merged PR description.

## 2026-08-30 — Task 14.2: re-validate blob GC candidates before deleting

Closes the write-after-scan class, including the deduped-blob case the 14.1 audit
identified as the actual cause of the 2026-08-30 loss.

**Change.** `revalidateSweepCandidates` re-collects the reference set and drops any
candidate that reappeared; `reconfirmSweep` is the pure filter underneath it.

**The design decision that matters.** The first implementation put the barrier at the
`sweepOrphanedBlobs` call site, guarding a later `deleteSweptBlobs` call. Mutation
testing showed that deleting those six lines left every test green — the fix would
have gone inert and silent, the same class as the incomplete FSM race fix that only
CI caught. No test could distinguish wired-from-unwired at that level without either
a genuine concurrent writer (flaky by construction) or a test-only injection seam.

Fixed by changing the shape rather than adding tests: the re-validation now lives
inside `deleteSweptBlobs` itself, so it is unbypassable — removing it is not
"forgetting a call site", it is editing the body every caller goes through, and
`deleteSweptBlobs`'s own tests become the wiring proof. Also matches the acceptance
criterion more literally ("immediately before deleting").

Re-validation runs in dryrun too; `dryRun` gates only `Blobs.Delete`. A dryrun list
that skipped re-validation would over-report and mislead exactly the operator doing
the 14.9 verification.

**Mutations (6, none survived):** filter never spares; failed scan returns stale
candidates; re-validation drops everything; short-circuit removed; barrier removed
from `deleteSweptBlobs`; `dryRun` no longer gates the delete.

PATTERN: [testing] - a barrier at a call site is untestable wiring; a barrier inside
the function it guards is covered by that function's existing tests. Prefer
unbypassable placement over a correct call site when the failure mode is silent.

PATTERN: [testing] - polling `a.IsLeader()` is NOT sufficient synchronisation for
fields `Agent.Run()` assigns after leadership resolves (`a.Spool`, agent.go:1037,
vs the leader wait ~line 968). Under -race a test calling a leader-gated method can
read a still-initialising Agent. Poll `a.Ready()`, set only after Run()'s synchronous
setup completes.

PATTERN: [testing] - "add the reference between call N and N+1" is not equivalent to
"between two scans inside one call". Code that re-scans on entry is already safe
against the former, so such a test is vacuous for a same-pass guard.

NOTE (flake, for B16): `TestLoginRateLimit` in test/integration fails at ~15s when run
alongside other auth integration tests, on the unmodified tree as well as this branch.
Passes alone. Shared per-IP rate-limiter state across tests in one process is the
likely cause. Pre-existing, not caused by 14.2.

## 2026-08-30 — Task 14.3: candidate set does not survive a failed pass or a mode change

**Correction first.** The 14.1 audit claimed `dryrun` accumulates a candidate set that a
flip to `"on"` would delete on the first pass, and that production was therefore at risk.
That is wrong, and I relayed it to the operator unchecked. Verified: `a.Config` is assigned
once in `NewAgent` (agent.go:240), `Storage.BlobGC` is never written outside tests, and the
only `signal.Notify` is SIGINT/SIGTERM (cmd/bongo-go/agent.go:178) — no SIGHUP reload. So
`BlobGCMode()` is constant per process; a mode change needs a restart, which already gives
`runOrphanGC` a fresh empty `prevBlobs`. 14.9's dependency on 14.3 removed.

This is the same anchoring failure the audit was briefed to catch in me, displaced one level:
I checked the audit's claims about Pebble and BlobStore against source, but took its
reachability conclusion on trust.

**Real half, fixed.** Both `sweepOrphanedBlobs` error paths returned `prev`, so the candidate
set survived an arbitrary run of failed passes and "two consecutive passes" stopped meaning
two consecutive GOOD passes. Both now return an empty set, with a comment on why the failure
modes are asymmetric: an empty set costs one grace interval, a stale set deletes on
unconfirmed evidence, and only one of those is recoverable.

**Defence-in-depth half, kept but labelled.** `blobGCCandidatesAcrossModeChange` resets on a
mode change. Its comment states outright that it cannot fire today and cites the three facts
above, so a future reader is not misled into thinking it fixes something live. It exists so
B9 (SIGHUP reload) does not have to remember to.

`blobGCPass` extracts the loop body, matching how the other three sweeps are structured and
tested.

**Mutations (4, none survived, all re-verified independently of the worker):** revert each
`return prev` (caught by SEPARATE subtests, so a half-revert cannot hide); reset never fires;
reset fires every tick (caught by `same_mode_keeps_candidates`, proving the test distinguishes
a correct reset from one that permanently disables deletion).

NOTE (flake, for B16): the integration suite is unreliable on this dev machine — each run fails
a different random subset at exactly the 15s readiness deadline that every test file uses
(`deadline := time.Now().Add(15 * time.Second)`). Reproduced on clean main at 84ac4a6 with CI
green on that same commit, so it is local contention, not a regression. The deadline is too
tight for a loaded machine. Worth raising the readiness budget or serialising server startup.

PATTERN: [testing] - `Run()` launches `go a.runOrphanGC(...)` without joining it, so a test's
`cancel(); <-done` does not guarantee the goroutine has exited. Several leader Agents created
in quick succession let a leaked goroutine's `Config.Storage.BlobGCMode()` read race the next
test's allocation at the same freed heap address. Worked around by sharing one Agent across
subtests; the durable fix is joining Run()'s background workers on shutdown.

## 2026-08-30 — Task 14.4: queue attachments enter the reference set

Verified the gap against source before implementing rather than taking the audit's word:
`attachments` is field 14 on `OutboundMessage` (`proto/bongo/v1/queue.proto:37`) and the
queue worker reassembles the message from skeleton + attachments before relaying
(`internal/queue/worker.go:166`). `collectReferencedBlobs` took only `BlobHash`, so every
attachment of every queued message was unreferenced.

Consequence, which is worse than it first looks: the queue entry stays healthy throughout.
The GC reclaims the attachment blobs after the grace period and the message then relays with
its attachments missing — outbound mail damaged in flight with nothing in the queue to show
for it.

Both `/queue/pending/` and `/queue/bounced/` are covered. A bounced message is still readable
in the admin UI and can be retried, so its attachments are just as live as a pending one's.
Empty-hash entries are guarded, matching how the mail scan treats the same field.

**Mutations (3, none survived):** remove the attachment loop (the pre-fix behaviour); drop the
empty-hash guard; scan only `/queue/pending/`. The single test catches all three because it
asserts membership per prefix, absence of the empty hash, and total set size.

Ran `golangci-lint run` before pushing this time. 14.3's first CI run failed on `ineffassign`
alone, having passed gofmt/vet/gosec/-race locally — the linter is what CI runs and it was the
one check not being run locally.

## 2026-08-31 — Task 14.5: structural mail-key filter, then fatal unmarshal

Verified the collision at the wire level before implementing: `MailboxMessage.uid` is field 1
`uint32` (varint), `MailMeta.guid` is field 1 `string` (length-delimited), so a mailbox named
`mail` (key `/user/{id}/mailbox/mail/msg/{uid}`, which contains `/mail/`) genuinely fails
`proto.Unmarshal` rather than decoding a harmless zero value.

That is why the order was load-bearing. Making unmarshal fatal while the substring filter was
still in place would let ANY user permanently disable blob GC for the whole node by creating a
mailbox called `mail` — converting a silent under-count into a user-triggerable denial of
service on a background job. `parseMailMetaKey` (structural `/user/{id}/mail/{guid}`, both
segments non-empty and separator-free, matching `OrphanedMailGUIDs`) landed first.

Queue writers audited before making queue unmarshal fatal too: only `internal/queue/store.go`
writes `/queue/pending/` and `/queue/bounced/`, always marshalling `OutboundMessage`. No hidden
second value type, so the risk profile matches the mail scan.

`Value()`'s error path now carries a comment recording why `continue` is safe there — Pebble
records the error on the iterator and `Close()` re-surfaces it. An earlier PRD revision (mine)
claimed it was a silent skip; the comment exists so the next reader neither "fixes" a non-bug
nor copies the pattern somewhere it is not safe.

**Mutations (4, none survived, re-verified independently):** revert to `bytes.Contains`; mail
unmarshal back to `continue`; queue unmarshal back to `continue`; an off-by-one that makes the
parser reject every valid key. The mail and queue reverts fail DISJOINT tests, so a half-revert
cannot hide. Note one intermediate mutation was rejected as invalid rather than counted: it
corrupted only the returned `guid`, which `collectReferencedBlobs` never consumes, so it did not
exercise the dangerous "silently empties the reference set" direction.

PATTERN: [go] - returning an error from inside a Pebble-iterator loop bypasses the loop's own
`Close()` and leaks the iterator. Under `-race` this surfaces as a leaked-iterator panic on
store shutdown plus a genuine data race on the leaked iterator's state, not merely a resource
leak. Close explicitly before any early return.

PATTERN: [testing] - assigning `a.logger` on an Agent after `Run()` has started races every
background goroutine that reads it. Pass the logger into `NewAgent` before `Run()`. A plain
`strings.Builder` is also unsafe as a sink when the subject is a real multi-goroutine Agent.

FLAKE MEASUREMENT (for B16): `TestHealthEndpoints` fails "Run did not return after context
cancellation" at 3/6 runs on clean main and 2/6 on this branch — pre-existing and NOT aggravated
by 14.5, contrary to the initial suspicion. Local only; CI has been green throughout. Root cause
is already documented in-file: `Run()` launches its background workers without joining them, so
`cancel(); <-done` does not guarantee they have exited. Worth noting this is arguably a
production shutdown-ordering issue and not only a test problem.

## 2026-08-31 — Task 14.6: enumeration guard over blob-bearing proto fields

The guard against a third round of this bug. Twice a field that pins a blob was absent from
`collectReferencedBlobs` — `QueueEnvelope.blob_hash` (the spool) and `OutboundMessage.attachments`
(14.4). Both were found only after the fact, and the failure is structural: nothing connects a
protobuf edit to a garbage collector in another package that must learn about it.

**Design.** A runtime walk of the `bongo.v1` descriptors via `protoregistry`, not a hardcoded
list, so a new field is discovered rather than needing to be remembered. Every discovered field
must have an entry classifying it `pinning` or `transient`; an entry naming a field that no
longer exists fails too, so the table cannot decay into stale claims of coverage.

**Detects both shapes, which is the load-bearing detail.** A `BlobRef`-typed field is the obvious
one, but `QueueEnvelope` and `OutboundMessage` name blobs with bare `blob_hash` strings — so a
walk looking only for the `BlobRef` type would have missed precisely the two fields that caused
both incidents. Mutation M5 pins this.

**Coverage is demonstrated, not asserted.** Each pinning entry carries a populate func writing a
real record through the real key layout with a hash unique to that field; the test then asserts
`collectReferencedBlobs` returns every one. So removing the attachments loop fails this file even
though the table is untouched, and a failure names the responsible field rather than reporting a
count mismatch.

**Survey findings.** Only seven blob-bearing fields exist. Two are gRPC-only
(`DepositResponse.blob_hash`, `FetchBlobRequest.blob_hash`) and never at rest. Calendar events and
contacts bear NO blob fields at all, independently confirming that CLAUDE.md's key-space table is
wrong to claim they carry BlobRefs — the 14.10 item.

**Mutations (5, none survived):** drop `OutboundMessage.attachments` (the 14.4 bug); drop the spool
envelope collection (the earlier bug); remove a table entry to simulate a new undeclared field;
add an entry naming a non-existent field; restrict the walk to `BlobRef`-typed fields only.

**Known limit, recorded in the file rather than hidden:** classification is a judgement no test can
make. A genuinely pinning field marked `transient` with a plausible `why` passes everything. The
guard cannot prevent that — what it does is refuse to let a new field pass unnoticed and force a
written claim about what pins the blob instead, which a reviewer can check. A new transient entry
is the part of a diff deserving most attention.

## 2026-08-31 — Task 14.7: per-candidate audit logging

What the 2026-08-30 incident lacked. Its only record was `blob-gc: swept orphaned blobs
candidates:17 deleted:17`, so the seventeen hashes were unrecoverable afterwards and attributing
the two lost bodies meant decoding spool envelopes by hand. Per-blob detail existed but only at
Debug, which the default configuration drops.

**Logs at Info in BOTH modes, not only dryrun.** Dryrun is what 14.9's operator review reads, but
a DELETING pass is the one whose record cannot be reconstructed later — the blob is gone. A
dryrun-only fix would leave the incident's own scenario exactly as unauditable as it was. Mutation
M1 is precisely that half-fix, and it fails only the `deleting` subtest.

**Added `BlobStore.Size(hash)`**, mirroring `ModTime`. Only aggregate `Stats()` existed. Size and
mtime are in the line because a hash alone does not tell a reviewer whether a candidate is a few
hundred bytes of debris or a message body, and mtime says how long it sat unreferenced.

**A failed stat never suppresses the line** — an unreadable candidate is more interesting than a
readable one, not less, and suppressing it would hide exactly the anomaly an audit looks for.
Size and mtime report -1 and the zero time with the error alongside.

**Mutations (6, none survived):** log only in dryrun; drop to Debug (what the incident had);
suppress the line on stat failure; drop size and mtime keeping the hash; `Size` without hash
validation; `Size` swallowing the stat error and returning 0.

The size test uses a 1237-byte body deliberately — not a round number — so an implementation
returning a block size, a constant, or the hash length cannot pass by coincidence. (Same trap as
the 255-byte truncation test in the global learnings.)

## 2026-08-31 — Task 14.10: spool scan ordering, and two deliberate non-changes

**Fixed: the backward-move race.** An envelope moves between spool directories by rename, which
is atomic, so a move crossing the scan's own position is invisible to it. Reading in pipeline
order makes a FORWARD move safe but leaves a BACKWARD move exposed — an admin releasing a
message from quarantine moves it to `incoming`, and if that lands after `incoming` was read and
before `quarantine` is, the envelope appears in neither listing while the message is still alive.
No single ordering fixes this; reversing it just exposes forward moves instead. The scan now runs
twice and unions.

**Made it provable.** Written inline, "delete the second pass" would have survived — the same
untestable-guard problem that forced 14.2's redesign. Extracted `collectSpoolBlobs` behind a
consumer-side `spoolLister` interface (idiomatic here: CLAUDE.md says define interfaces at the
consumer), so a fake can move an envelope between passes deterministically while preserving the
real invariant that it is in exactly one directory at every instant. Added a CONTROL test running
the same scenario over a single pass and asserting the blob IS missed — without it, the two-pass
test could pass for reasons unrelated to the fix.

**Corrected CLAUDE.md.** `Event.ical_raw` and `Contact.vcard_raw` are inline `bytes`, not BlobRefs.
Independently confirmed by 14.6's descriptor walk. Noted why it matters rather than just fixing
the line: a maintainer who believes events pin blobs will either add pointless GC scanning or
reason wrongly about what the reference set must contain — the exact class of error behind this
whole phase. Pointed the table at `knownBlobBearingFields` as the authoritative, test-enforced list.

**NOT changed (1): interleaving the sweeps.** The task proposed separating the mail and blob
sweeps onto different ticks. Declined. The 14.1 audit explicitly cleared the shared tick, and a
freshly orphaned blob is already protected three times over — the minAge cutoff, the two-pass
rule, and 14.2's fresh reference check immediately before deletion. Separating them adds
scheduling complexity for no correctness gain, on a path where complexity is the risk. Documented
at the call site so the next reader does not re-propose it.

**NOT changed (2): the node-local spool.** Blob GC is leader-only and the spool is not replicated,
so on a multi-node cluster the leader would build a reference set blind to other nodes' in-flight
mail. Real, but the deployment is single-node, where leader and spool are the same machine.
Closing it is a design decision — replicate spool state, restrict GC to what the leader can
account for, or gate GC on single-node — and it belongs with the multi-node work in B7. Recorded
as a KNOWN GAP in the code rather than left implicit.

**Mutations (3, none survived):** single pass (the pre-fix behaviour); second pass treated as
best-effort so its read errors are swallowed; a directory dropped from the scan list.

## 2026-08-31 — Phase 14 status: 8 of 10, all code merged

Merged as PRs #8 through #15. Deployed: nothing yet — production still runs v0.6.24 with
`blob_gc = "dryrun"`.

What the phase actually fixed, in order of how much mail each one loses:

1. **14.2** — no re-validation between the reference scan and the delete. The dedup case
   defeats BOTH existing guards at once, because `BlobStore.Put` early-returns on an existing
   hash and never touches the mtime. This is the one that matches the observed symptom.
2. **14.4** — queued outbound attachments were never referenced. Loses attachments in flight,
   and leaves the queue entry looking healthy the whole time, so it produces no evidence at all.
3. **14.5** — a mail-key substring filter that a user could trip by naming a mailbox `mail`,
   plus silent `proto.Unmarshal` skips. Fixed in that order, because the reverse would have let
   any user disable the GC node-wide.
4. **14.3** — the candidate set survived failed passes, so "two consecutive passes" did not mean
   two consecutive GOOD passes.
5. **14.10** — an admin releasing a message from quarantine could have its body reclaimed, because
   the move crosses the scan's own position.

And two that add no fixes but change what happens next time: **14.6** fails the build when a new
blob-bearing proto field appears unclassified, and **14.7** makes a sweep leave a per-blob record
instead of a count.

Two process notes worth carrying forward:

- The recurring failure mode this phase was **untestable guards**, not wrong logic. 14.2's barrier
  and 14.10's second pass both started as code that every test would still pass without. Both were
  fixed by changing the shape — put the guard inside the function it protects, or behind a seam a
  fake can drive — rather than by writing more tests around it.
- I relayed an audit conclusion to the operator without checking its reachability, and it was
  wrong (see 14.3). I had verified that same audit's claims about Pebble and BlobStore against
  source. The lesson is that verifying a report's FACTS is not the same as verifying its
  CONCLUSIONS, and the conclusion is what reaches the operator.

## 2026-08-31 — v0.6.25 released and deployed; 14.8 scope corrected to eight messages

**Deployed.** Tag `v0.6.25` cut, image published to GHCR, `docker-compose.yml` on the production
node bumped 0.6.24 -> 0.6.25 (previous file kept as `docker-compose.yml.bak-0.6.24`), container
recreated. Healthy, no ERROR or FATAL lines on startup. Confirmed live:
`orphan-gc: started interval=15m min_age=1h blob_gc=dryrun`. The >=24h dryrun window for 14.9
starts here.

**Scope correction: eight messages have missing bodies, not two.** Checked on the node rather
than inferred. Eight distinct GUIDs log `could not read message body for indexing` on every
restart, and all eight hashes are confirmed absent from `/mnt/data/bongo/data/blobs`.

This PRD said two because two were all that appeared in the log excerpt the original
investigation read; the other six were in the same logs the whole time. Nobody noticed because
the warnings fire only during startup indexing -- a burst per restart, silent otherwise -- and
nothing surfaces in the UI: the messages still list, they just render empty. The operator
reasonably reported seeing no further problems.

Still consistent with the single 2026-08-30 sweep, which deleted 17 blobs. No evidence of a
second loss event and no blob-gc activity since dryrun. But the container log only reaches back
to the most recent restart, so the sweep is outside the window and single-cause cannot be
confirmed from logs alone.

LESSON: the earlier investigation generalised "two messages" from a log excerpt without ever
counting distinct GUIDs across the full log. Two `grep -c` calls would have caught it on day one.
When a number describes production damage, get it from production, not from the excerpt that
first surfaced the problem.

## 2026-08-31 — Task 14.8: no deletion needed. The warnings are a stale-snapshot artifact

Deployed the report tooling as v0.6.26 and ran it. `bongo-go mail dangling` reports
"every message body blob is present" -- while the SAME restart logs all eight
`could not read message body for indexing` warnings. Both statements are true.

**Cause.** The newest Raft snapshot is `141-16388`, dated 2026-08-23, eight days before the
incident. Every startup restores from it (`fsm: restored from snapshot keys=132`), rebuilds
derived indexes for the 35 mails alive at that point (`fsm: derived indexes rebuilt mails=35`),
and the background indexer then reads all 35 bodies. Eight of those blobs no longer exist, so
eight warnings appear ~30s in as the queue drains. Raft then replays the log past the snapshot,
applying the `orphan-gc` deletions that already reclaimed those records. Current state has no
dangling metadata at all.

**The debris-versus-live question is settled, and the answer is debris.** `sweepOrphanedMail`
only reclaims `MailMeta` that NO mailbox entry references. It reclaimed these, so by
construction none of the eight sat in anyone's mailbox. They were unreachable ghost deliveries
from the alias incident -- the same category as the five blob candidates inspected separately,
two of which were real sign-in links from a hosted application delivered into a deleted account.

**So nothing a user could open was lost by the GC.** The bodies are gone, but they were already
unreachable before the sweep ran.

Consequences:
- The purge has no target. `DeleteDanglingMail` is correct and tested; there is nothing to
  delete. That is the right outcome, not a failure, and the tool stays for the next time.
- The tombstone proposal is moot -- no `MailMeta` remains to tombstone.
- US-004's "a restart no longer logs..." criterion is not achievable by deleting metadata. It
  needs a fresh Raft snapshot, or an indexer that is quieter about a missing blob during a
  snapshot rebuild.

LESSON, and this is the third correction in this phase. I escalated "two lost messages" to
"eight lost messages" from a log count, and both framings were wrong in the same way: a log line
is evidence that something was ATTEMPTED, not that a record currently exists. The decisive check
was reading current state with a tool, not counting warnings. Counting log lines tells you about
the past; it takes a query to learn about the present.

## 2026-09-01 — Task 14.9: dryrun evidence collected, check written, flip NOT performed

~36h of dryrun on v0.6.25/v0.6.26. Every 15-minute pass proposed the same five candidates and
never grew: `candidates:5 deleted:0 dry_run:true`, identical across every sweep. 66 blobs on
disk. Zero `spared` lines, so 14.2's re-validation barrier never had to save anything.

Wrote `scripts/verify-blob-candidates.sh` — the repeatable check US-005 asks for. It
deliberately avoids re-running `collectReferencedBlobs`, which would only show the GC agreeing
with itself, and instead uses three independent paths: the derived per-user SQLite indexes
(looked up by Message-ID read from the blob itself), the on-disk spool, and the blob's own
headers for identification. All five candidates clean on every path.

Identity: three are test probes I sent during the alias investigation; two are genuine sign-in links
from a hosted application delivered into deleted user `<user-id>` and never reachable by anyone. All five are
the tail of the alias incident, not new loss.

**Flip not performed.** Deliberately left to the operator, and the PRD records why in plain
terms: 36 hours of ONE pattern is not 36 hours of varied traffic. The candidate set never
changed, so the window exercised no new deliveries, no attachment dedup, no quarantine releases
and no blob sync. The fix is confirmed on the case we understood. The decision to accept that is
a judgement, not a test result.

Access note: SSH on the public IP stopped responding partway through this work (port 22 timing
out while HTTPS answered normally), most likely an SSH rate-limiter reacting to the volume of
connections made during the deploy and investigation. Resolved by the operator connecting
a private network. Worth using fewer, batched SSH
invocations in future rather than many small ones.

### Config drift found while closing 14.9

`deploy/bongo.prod.hcl` still said `blob_gc = "on"` while the live node ran `"dryrun"`. The
mitigation applied on 2026-08-30 was made on the node only and never landed in the repo, so a
redeploy from this file would have silently re-enabled deletion — reintroducing the incident
with no one intending it. Now `"dryrun"` in both places, with a comment pointing at
`scripts/verify-blob-candidates.sh` as the gate before it ever goes back to `"on"`.

Worth generalising: an urgent production mitigation applied by hand is only half done. The
config in the repo is what the next deploy believes, and a value that decides whether a
collector can destroy data is exactly the one that must not drift.

### 2026-09-01 — blob_gc returned to "on" by operator decision

The caveat above was put to the operator and they authorised the flip. Recording that the
decision was informed rather than incidental: the evidence covers the failure mode we
understood, and the dryrun window exercised one traffic pattern rather than many.

Both the repo config and the node now say `"on"`. The comment in `deploy/bongo.prod.hcl` carries
the evidence, the decision, and the rollback instruction, so the next person to read that line
learns why it says what it says without needing this file.

## 2026-09-06 — v0.6.27 deployed: raft snapshots fixed, verified; B19 opened

**Deployed and verified.** Snapshot went from `141-16388` (2026-08-23) to `167-22544` (today).
Boot warnings 14 -> **0**. Blobsync failures 14 -> **0**. Time to healthy ~46s -> **16s**.
Live config updated alongside the repo (`snapshot_threshold = 256`, `trailing_logs = 128`,
`snapshot_interval = "120s"`) -- applying it only in git is the drift that bit us with `blob_gc`.

**The log DID truncate; "no logs to truncate" was me misreading it.** Inspected a copy of the
live Pebble store with a throwaway read-only tool: the raft log now holds **131 entries**, first
`22417`, last `22547`. That is exactly `22544 - 128`, so `trailing_logs` is working. The line I
read as failure came from a LATER snapshot call finding nothing left to do after an earlier one
had already truncated. Replay went from ~6000 entries to 131, which is what turned 46s into 16s
and is the most direct thing available for B12.

Pebble's 9.5M was also misleading: the copied directory is 84K once opened and obsolete files
are cleaned. The real key data was always small.

**A measurement error worth remembering.** I reported "14 boot warnings after the fresh snapshot,
worse than before" and nearly concluded the fix had failed. The `--since 5m` window covered BOTH
restarts. Measured against the post-snapshot restart alone: zero. Pick the window to match the
event, not a round number.

**B19 opened** for queue integrity: the same message id in both `/queue/pending/` and
`/queue/bounced/`, and a pending message referencing a blob that no longer exists. Ruled out by
reading the code -- non-atomic moves (the transitions are a composite command committed in one
synced Pebble batch), a silent copy (`findPendingKey` errors rather than returning empty), and
blob GC (that hash appears in no sweep). Most likely legacy from before the composite command
existed; `applyMove`'s own comment describes the two-call era that would produce exactly this.
Not losing mail, but the queue is in a state the code says is impossible and the cause is
unproven.

Also corrected in the same session: the stuck message is NOT retrying forever. `maxAttempts = 10`
means it bounces at attempt 9. Every attempt until then is wasted and the bounce reason will be
wrong, but it terminates.

## 2026-09-06 — B19: fail fast when a body blob is gone

A message enqueued before the 2026-08-30 incident spent seven days cycling through attempts that
each failed identically, because `handleFailure` treats every error as worth retrying and only
bounces once `maxAttempts` is spent. The bytes are gone; the ninth attempt fails exactly as the
first did.

`handlePermanentFailure` bounces immediately without consuming retries. It fires only on
`errors.Is(err, store.ErrNotFound)` -- the distinction that matters is "the body is gone" versus
"the blob store is unwell". An I/O error, a permissions problem or a store still starting are all
transient and keep their backoff.

Both blob paths are covered: the plain `Get`, and `RawMessageBytes` for split messages, where a
missing skeleton or attachment is equally unrecoverable.

The DSN now says the body is no longer in the blob store, so the sender can tell that resending
is the remedy rather than assuming a delivery problem.

**Mutations (3, none survived):** revert to always-retry; treat EVERY failure as permanent; skip
`MarkBounced` so the message stays pending. The second is the one worth having -- an
implementation that bounced on everything would pass the fail-fast test while silently destroying
the retry behaviour real delivery depends on. `TestWorkerRetriesWhenRelayFailsRatherThanBouncing`
exists solely to kill it.
## 2026-09-06 — B19 re-scoped: the duplicate-key symptom was my measurement artifact

Re-inspected the live queue. Pebble now shows **1 pending, 0 bounced**, matching `queue status`
exactly. The earlier "same id in both namespaces" reading came from copying Pebble while raft was
still replaying its log after the 08:31 restart -- a window in which both keys legitimately exist,
because the composite move is applied as part of replay. Once replay finished, state converged.

**The queue is not corrupt.** The atomic composite move works as designed.

That is the third measurement error of this shape in this phase: counting log warnings across two
restarts, reading `no logs to truncate` as failure, and now inspecting a store mid-replay. The
common fault is sampling a system while it is converging and reporting the sample as the state.
When inspecting a store copy, wait for replay to finish first, and cross-check against an
independent reading -- `queue status` disagreed with me and was right.

**What is real:** `<message-id>` (`noreply@app.example.com` -> `user@example.com`, enqueued 2026-08-30)
references blob `<blob-hash>...`, destroyed by the incident sweep. Every attempt fails
identically. It is bounded at `maxAttempts = 10`, so it bounces at attempt 9 and self-resolves,
but it burns nine attempts over days and the eventual DSN blames delivery rather than saying the
body is gone.

Worth fixing as fail-fast: a missing body blob is not a transient condition and no retry can
change it.

## 2026-09-06 — B12 closed on measurement

The accepted 42-85s first-delivery stall is gone. Measured on v0.6.30 rather than inferred.

**Server-side, SMTP accept -> mail stored:** warm ~30ms; **first delivery after a restart ~0.93s.**
No `stage was slow`, no `apply was slow`, no `raft_apply_ms` warnings. Startup to healthy fell from
46s to 16s in the same window.

The original root cause was right -- it scaled with raft log replay -- and v0.6.27 removed the
mechanism. Three separate faults, only one of which was tuning: `snapshot_interval` was parsed and
never applied; `TrailingLogs` was not configurable and raft's default of 10240 exceeded the 8192
threshold, so the threshold was inert and the log never truncated; and 8192 was far too high for
~5 messages/day. Production runs 256/128 now, and the log went from ~6000 entries to 131.

**A false alarm I raised and then retracted.** The probe showed a constant ~10.00s before the SMTP
banner, on warm and cold alike, and I reported it as a possible deliverability problem affecting
every inbound connection. It is not. `netx.MaybeProxyProtocol` sets `ReadHeaderTimeout: 10s`, and
Traefik sends `proxyProtocol.version=2` to port 25; my probe connected straight to the container
IP, bypassing Traefik, so it sent no PROXY header and the listener waited the full timeout. Real
mail pays none of it, and nothing was logged because bongo's own code had not started yet.

Two lessons, both about method:

- **Bypassing the proxy changes what you are measuring.** Connecting direct to a container is not
  the production path when the production path adds a protocol header the listener requires.
- **The false alarm did not invalidate the result**, because warm and cold probes paid the same
  10s and it cancels. Worth noticing when a constant is shared by both arms of a comparison: it is
  noise in the delta even when it is alarming on its own.

To answer the operator's question, recorded here because it will come up again: the server DOES
check sending IPs against DNS blocklists, but in the antispam pipeline stage AFTER the message is
accepted (`smtp: message accepted` at :05.167, `antispam: scored` at :06.026), not on connect. A
slow or unreachable blocklist cannot delay the SMTP banner or stall a connection.

## 2026-10-11 — 15.3: IMAP missing mailbox answers NONEXISTENT / TRYCREATE

`mailboxLookupError` maps only `store.ErrNotFound` to an `*imap.Error`; every other store error is
wrapped with %w, so a corrupt record is no longer blamed on the client as "not found". go-imap sends
an `*imap.Error` as-is and logs nothing, which removes the biggest stdout line in prod (Apple Notes
polling SELECT "Notes"). Existence is pre-checked in the session before any Raft write rather than
by classifying errors returned through `ApplyCommand`, whose error chain may not survive leader
forwarding. The pre-check plus write is not atomic; a racing delete just surfaces as a generic error.

Two client-visible changes, both required by RFC 3501: APPEND to a missing mailbox returns TRYCREATE
instead of silently creating it, and DELETE of a missing mailbox is NO instead of OK. SMTP delivery
still auto-creates via `readOrInitMailboxMeta`.

Advisor review: MINOR. Orchestrator mutation re-check: restoring the blanket wrap turned four tests
red (TestMailboxLookupError, TestMissingMailboxIsNonexistent, TestMissingDestinationIsTryCreate,
TestSelectNonexistentDoesNotLogServerError).

15.5 decided by the operator: do nothing. No auto-create of Notes.

PATTERN: [imap] Map to an IMAP status only on errors.Is(err, store.ErrNotFound); wrap everything else.
PATTERN: [raft] Pre-check existence before ApplyCommand rather than classifying errors returned through
Raft; the chain may not survive forwarding to the leader.
PATTERN: [testing] An e2e test asserting a log line is ABSENT needs a positive control at the same
level (here a corrupt-meta SELECT that does produce imap.command_error) or it passes vacuously.
PATTERN: [norman] Parallel worktree workers running the integration suite at once starve each other
("agent not ready in time") and one ran pkill on integration.test. Run the integration gate once,
from the orchestrator, after merging. Locally the full suite also flakes on this Mac on clean main
(6 readiness timeouts, each passing alone) while Linux CI is green.

## 2026-10-11 — 15.4: gRPC logs through slog

`observability.GRPCLogger` implements grpclog.LoggerV2 with stable msg keys and the text in
`line`. It is installed once in `newServeLogger`, extracted from `runServe` so the wiring is testable
and runs before `agent.NewAgent` constructs any gRPC object (SetLoggerV2 is not goroutine-safe).
The Depth variants are deliberately not implemented so grpclog falls back to the *ln methods, which
carry `[component] text`. Advisor review: MINOR (infra doc should note GRPC_GO_LOG_* env vars stop
applying). Orchestrator mutation re-check: replacing the install call with a no-op turned
TestNewServeLoggerInstallsGRPCLogger red.

PATTERN: [testing] Deleting a call to mutation-test wiring often just fails the build on an unused
import. Replace it with a harmless no-op instead, so the test, not the compiler, goes red.

## 2026-10-11 — 15.6: Pebble logs through slog; Phase 15 complete

`store.WithLogger` wires an slog adapter into `pebble.Options.Logger` at both construction sites.
The advisor revised the task: Pebble v1.1.5's Logger has no Errorf, and background errors arrive
through Infof, so the adapter classifies on the compile-time format string and promotes
`background error:` to ERROR. Advisor review: MINOR (the NewAgent call site is covered by the
extracted `pebbleStoreOptions` test, not by a full Agent). Orchestrator mutation re-check:
`pebbleStoreOptions` returning nil turned TestPebbleStoreOptionsRouteLogsThroughSlog red.

Gate with 15.3, 15.4 and 15.6 applied: fmt-check clean; `go test -race ./...` green (TestHealthEndpoints
passed this time); integration had 3 "agent not ready in time" timeouts (TestI18nFallback,
TestLoginRateLimit, TestRemoteImageBlocking). The clean baseline had 6 of the same kind, the set
changes run to run, and each passes alone. Linux CI on main is green.

PATTERN: [pebble] v1.1.5 Logger is Infof + Fatalf only; classify on the format string, not the
formatted text, and assert with log.SetOutput (the default logger uses stdlib log, stderr).
PATTERN: [pebble] Under -race, invariants finalizers exit the process on an unclosed DB; every test
must Close its stores.
NOTE (for B16): integration startup readiness flakes locally under the full suite, beyond the three
tests B16 names. The integration helpers discard Run()'s error (`go func() { a.Run(ctx) }()`), so a
failed start shows only as a 15s timeout. Surfacing that error is the first step to diagnosing it.

## 2026-10-11 — 16.1 (B16): the integration flakes were a fixed port, hidden by a discarded error

Every dev-mode agent bound memberlist's default gossip port 8301 (`sharedAssignFreePorts` randomised
every port but that one). Tests cancelled their agent without waiting for Run to return, so the next
test's agent started while 8301 was still held; gossip is the first step after "leadership
acquired", Run returned the bind error, and 14 helpers discarded it. The symptom was a 15s "agent
not ready" whose victim set changed run to run -- indistinguishable from load flakiness.

Evidence, not inference: with the new fail-fast helper and the fix reverted, ~15 tests failed in
under a second with `listen tcp 127.0.0.1:8301: bind: address already in use`.

TestHealthEndpoints was a different mechanism: the client transport parked an unused connection,
which the server sees in StateNew, and `http.Server.Shutdown` only treats StateNew as idle after 5s.
Measured 7/25 failures under load before, 0/25 after `client.CloseIdleConnections()`.

Advisor review: MINOR (port-race retry could hide an intermittent overlap; agent-package tests still
use fixed IMAP/POP3 ports). Orchestrator gate: `go test -race ./...` and uncached integration both
green (345.8s), the first clean local integration run of the day.

PATTERN: [testing] A helper that discards a goroutine's error turns every failure into the same
timeout. Before diagnosing a "flaky timeout", make the thing that failed report why.
PATTERN: [testing] "Randomise every port" must include library-default ports (memberlist 8301) the
config struct sets on your behalf.
PATTERN: [testing] Wait for the previous test's server to stop (Cleanup waiting on Run) before the
next starts; cancelling is not stopping.
PATTERN: [testing] http.Server.Shutdown waits up to 5s on a client connection that sent nothing;
call CloseIdleConnections on the test client before shutting the server down.

## 2026-10-11 — 16.2-16.6 batch

Five tasks in parallel worktrees, each fast-forwarded to the branch head first (worktrees are
created from an older commit; 16.4 depended on 15.3's IMAP code). Workers ran only package-level
tests; the orchestrator ran one full gate after applying all five patches in order: fmt, vet,
`go test -race ./...`, uncached integration 337.7s -- all green. Committed one task per commit by
re-applying each patch to the index (`git apply --cached`), since 16.3 and 16.5 both touch agent.go.

- 16.2 advisor REVISE caught three wrong premises in the task text: no shared normaliser existed,
  the admin UI used a hand copy of CreateUser (stale "import cycle" comment), and login did not
  lower-case at all -- so AC4 needed a code change, not a check. Review MINOR.
- 16.3 review MINOR (fixed 100ms waits in runner tests; failure-path sites untested).
- 16.4 review PASS. Reviewer corrected the worker's report: the session RENAME pre-check is not
  redundant with the FSM guard -- removing it turns its test red.
- 16.5 review MINOR (stale comment and env isolation, both fixed by the orchestrator).
- 16.6 design, review MINOR (contradictory heading fixed). The worker ran one `pkill -HUP` against a
  pattern-matched scratch binary despite the no-pkill rule; no collateral damage found.

Orchestrator follow-ups applied before the gate: stale Validate comment in raft_test.go; BONGO_BIND,
BONGO_JOIN and BONGO_LOG-LEVEL cleared in the serve config test; envIdentity on the shutdown
return-envelope line; design doc bullet moved.

PATTERN: [norman] Advisor REVISE earns its cost when the task text names helpers or behaviour that do
not exist. Write task descriptions as hypotheses to verify, not settled facts.
PATTERN: [raft] A new refusal inside FSM apply changes how OLD log entries replay. Note it whenever an
apply path starts rejecting something it used to accept.
PATTERN: [testing] A worker's claim that a guard is "redundant, so not mutation-tested" must itself be
tested; here removing the "redundant" guard turned four subtests red.

## 2026-10-11 — Phase 16 complete: config reload increment 1 and the gap fixes

Reload increment 1 shipped as 16.7-16.14: holders for log level, trusted networks, the spam threshold
pair and the ClamAV policy; `config.Diff` with a reflection-checked classification; `Agent.Reload`
(validate, prepare, apply all-or-nothing, report); SIGHUP wiring with registration that applies the
reloader's current values; and an end-to-end integration test. Operator decisions: widened trusted
networks apply with a WARN; blob_gc stays restart-only; unread group-1 keys connected (16.18-16.20),
group 2 left alone, group 3 kept for future features (B21).

Gaps closed: 16.15 duplicate accounts refused before any write, 16.16 alias normalisation, 16.17
failure-path log tests, 16.21 FSM cleans up users rows and GAL entries on profile delete (plus the
orchestrator's exact-match fix in rebuildProfiles).

Final gate on cd27b9a: fmt, vet (with integration tag), `go test -race ./...`, uncached integration
343.1s, all green. gosec: 68 findings, all pre-existing, none on lines this branch changed.

Process notes:
- Twice, agents treated a mid-run user message (a question) as the whole request and refused the
  scheduled work. Quoting the user's actual instruction in the agent context fixed it; telling agents
  to "ignore" a user message was correctly blocked by the safety classifier and must not be repeated.
- 16.21 changed a behaviour three older tests relied on (a Raft profile delete left an orphan row).
  The tests were changed to build the orphan the way a pre-16.21 node left it, not loosened.

PATTERN: [norman] When the user sends a message mid-run, agents may read it as the latest and only
request. Give agents the user's own words for the task they are running; never instruct them to
disregard a user message.
PATTERN: [testing] When a fix removes the way a test manufactured its precondition, rebuild the
precondition the way real legacy state arises (here: delete the Pebble key directly), rather than
deleting or weakening the test.
PATTERN: [reload] Registration of a reloadable consumer must apply the reloader's current values under
the reload lock; setting values from the startup config after registering re-opens a race.

Open backlog from this phase: B21 (reserved config keys), B22 (follower orphan rows), B23 (log config
mtime on reload), B24 (bounded signal-test teardown), B25 (SMTP ignores bind_addr).

## 2026-10-12 — Sweep of Phase 16 (invariants + comments)

**Invariants.** 22 Phase 16 guarantees broken one at a time through `go test -overlay` (working tree
never touched; clean after every run). Harness proven first by hand: breaking the error-purge cutoff
turned TestPurgeErrorSpool red. Result: 20 fully guarded, 2 partially unguarded (confirmed by an
independent refuter), 0 refuted, 1 structural (cannot break).

Confirmed gaps (coverage, not bugs):
1. **register-applies-current-values, the locking half (medium).** Removing `r.mu.Lock()` from
   `currentHotConfig` (internal/agent/agent.go) passes the agent package under -race and the
   integration reload test. Without the lock a backend registered while a reload is in flight can
   read the old baseline, miss the reload's consumer snapshot, and keep stale trusted networks until
   the next change. The value half (registration applies the reloader's current values) IS guarded.
   A test needs a deterministic interleaving (a seam pausing reloadLocked after reloadConsumers()).
2. **diff-flags-secrets, smtp.relay.username only (low).** Dropping it from `secretKeys` keeps every
   test green: TestSecretLookingKeysAreFlagged matches by name pattern and "username" matches none.
   A table over the exact required secret set would close it.

Structural: the error purge cannot delete a blob; it holds no blob store handle (TestPurgeErrorSpoolLeavesBlob
also asserts it).

**Comments.** Phase 16 left little scaffolding: three test comments citing "pre-16.21" reworded; one
over-long line reflowed in auth/create.go; and the blob-GC mode-change comment in agent.go corrected,
since it said there was no SIGHUP reload and pointed at backlog B9; it now gives the real reason the
guard cannot fire (blob_gc is restart-only under reload). Three long Phase 16 blocks (shared start
helper, CreateUser partial-failure semantics, SetSubscribed) left alone: each carries distinct claims.
Out-of-scope references left: `task 14.9` and `B7` in agent.go, `B21` in diff.go (open backlog).
Comment ratio across the 82 Phase 16 files: 0.18.

PATTERN: [sweep] Run the whole owning package under a break, not a -run filter: test names rarely
match the feature (`-run ErrorPurge` missed TestPurgeErrorSpool and reported a false gap).
PATTERN: [sweep] Locking guarantees survive -race when both sides already share another mutex; the
race detector sees happens-before edges and the bad interleaving is logical, not a data race. They
need a deterministic interleaving test, not a stress loop.

## 2026-10-12 — Phase 17: both sweep gaps closed

17.1 reload-lock test (deterministic: test-only hook pauses the reload, runtime.Stack proves the
registration is parked on the lock) and 17.2 exact secret-key table. Both mutation-checked by the
orchestrator through overlays. Release gate on the final tree: fmt, vet (with integration tag),
`go test -race ./...`, uncached integration 341.8s, all green.

PATTERN: [testing] To prove a goroutine is blocked on a specific lock without sleeping, poll
runtime.Stack(buf, true), split per goroutine, and match the lock frame plus the calling function.

## 2026-10-12 — Release PR #34: CI lint caught what the local gate skipped

CI failed only on golangci-lint (govet inline: `reflect.Ptr` should be `reflect.Pointer`, three sites
from 16.11/16.12). Tests, integration, security and build were green on Linux. The local gate ran
fmt, vet, race and integration but never `make lint`, and config.md names gosec as the lint command.

PATTERN: [gate] The release gate must include `make lint` (golangci-lint), which CI runs and which
catches things `go vet` alone does not.

## 2026-10-20 norman secure (v0.7.0)
Report: prds/verification.md. 327 agents, 46/47 Track B findings confirmed (skeptic over-agreement as expected).
PATTERN: [security] An index that routes mail must only hold verified records. A self-serve "add address" that writes the same record type the recipient resolver trusts turns an unverified claim into inbound interception.
PATTERN: [security] Scope checks must cover every object a request names, and the target's role, not just the first object's domain. Domain-admin checks keyed on the target's domain let a tenant admin reset a global admin, and accepted a second user_id from another tenant.
PATTERN: [security] Two signed token types sharing one key and overlapping JSON fields are interchangeable. Give each cookie type its own derived purpose, or a type field the verifier checks.
PATTERN: [security] "Fail open when the profile lookup fails" also fires for a deleted profile. Distinguish not-found (revoke) from store error.
PATTERN: [security] Authenticated sender checks must bind the header From, not just MAIL FROM, whenever the outbound path signs by From domain.
PATTERN: [security] Every Traefik router for the app needs the same internal-path deny middleware; a later-added Host router silently bypasses the allowlist.
PATTERN: [security] Parse untrusted MIME with a depth/complexity cap; enmime has none and unclosed nested boundaries are exponential.

### 2026-10-21 Task 18.1 (H3) DONE
Cookie types and blob sync now have distinct HMAC purposes. Advisor PROCEED, review MINOR (two surviving mutations logged in TASKS.md). Gate: make test-all EXIT=0 (integration 320s), GOTOOLCHAIN=go1.26.9 make lint 0 issues.
PATTERN: [tooling] golangci-lint 2.13.2 cannot read Go 1.27 export data ("export data version 5"); run lint as `GOTOOLCHAIN=go1.26.9 make lint`, the go.mod toolchain CI uses. Rebuilding golangci-lint with 1.27.3 does not help.
PATTERN: [security] Moving a route to a new auth scheme needs a test that drives the real client against the real route; the integration helpers' fake mux hides a signer/verifier mismatch.

### 2026-10-21 Task 18.3 (H2) DONE
Domain admins can no longer act on global admins or on users who administer out-of-scope domains. Review REJECT twice; second rejection was a single missing test target (out-of-scope domain listed first), added by the orchestrator per the reviewer's fix and mutation-checked. Gate: make test-all EXIT=0, lint 0 issues.
PATTERN: [testing] A loop guard "every element must pass" needs a test where the failing element is not last; otherwise a last-element-wins bug passes. Check the order the store returns.

### 2026-10-21 Task 18.4 (H1) DONE
Unverified identity records no longer route mail; self-serve add refuses taken and hosted-domain addresses; create paths write address records. Advisor REVISE (six changes, adopted), review MINOR (follow-ups as B26). Orchestrator finished the reviewer's five unrun mutations (all red), fixed one govet finding, and parallelised TestUserActions after the handlers package hit the 10m test timeout. Gate: make test-all EXIT=0 (handlers 307s, integration 364s), lint 0 issues.
Release notes so far for v0.7.1: (18.1) 2FA/TOTP-setup flows in progress restart; (18.4) admin-added extra addresses never granted send stop receiving mail until GrantSend or re-add, see the boot report; exploit-era verified identities on others' addresses are reported at boot and need revoking by hand.
PATTERN: [testing] The handlers package runs near Go's 10m default test timeout; a feature adding ~1 min of serial subtests tips it over. Give bcrypt-heavy table tests t.Parallel, and watch package times in the gate log.

### 2026-10-21 Task 18.2 (H4) DONE
Deleted accounts' web sessions are revoked (profile not-found -> Missing). Advisor PROCEED, review MINOR. Gate: make test-all EXIT=0, lint 0 issues.
PATTERN: [testing] proto.Marshal of a message with only default-valued fields is zero bytes. A "live record" test fixture must set a non-default field or it exercises the empty-record branch.

### 2026-10-21 Task 18.5 (H5 submission) DONE
Authenticated submission binds envelope sender and header From to the shared send-as rule. Review REJECT twice, both times on missing tests; a fix-up worker closed the five surviving mutations, two re-verified by the orchestrator. Gate: make test-all EXIT=0, lint 0 issues.
Release note: SMTP clients submitting with a From the account may not send as are rejected (550/553 5.7.1).
PATTERN: [security] A hand-rolled header scanner has as many exits as states (EOF, buffer full, parse error, empty list); each exit is a place to fail open, and each needs its own test.
PATTERN: [norman] Two parallel tasks that both need "may user X send as Y" will each build one. When tasks share a predicate, sequence them or name the owner of the shared function in both specs.
PATTERN: [norman] Workflow `isolation: worktree` branches from the repository's default branch (main), not the orchestrator's current branch. On a feature branch, later batches are built against code missing earlier commits. Either merge to main between batches, or create the worktrees yourself from HEAD and tell workers to cd there. The full gate after applying each patch on the real branch is what catches the drift.

### 2026-10-21 Task 18.6 (H5/H6 signing and forwarding) DONE
Forwards are never DKIM-signed by us; trusted-submission DMARC bypass is limited to authorised From; signer domain parsing is strict. Ported onto 18.5's shared rule after the parallel build duplicated it. Gate: make test-all EXIT=0 (integration 349s), lint 0 issues. All six HIGH findings (H1-H6) now fixed.
Release notes for v0.7.1 (collected): see 18.1, 18.4, 18.5, 18.6 rows in TASKS.md.

## 2026-10-22 — v0.7.1 released; Phase 18 batch 2 (18.7, 18.8, 18.10, 18.11, 18.12, 18.15) DONE

v0.7.1 (H1-H6) merged as #35 and tagged on 60bda5a; the image published. CI needed three fixes first: Go 1.26.10 (GO-2026-6809), bcrypt MinCost in handler tests via `auth.PasswordHashCost` (the package overran the 10m timeout under -race -cover), and TestSweepOrphanedUsers waiting for Ready (SQLITE_BUSY against dev-mode startup writes).

Batch 2 ran six tasks in parallel worktrees. Reviews: 18.8 and 18.10 MINOR first time; 18.12 and 18.7 REJECT then MINOR; 18.11 and 18.15 REJECT twice. The orchestrator ran one more fix round each for 18.11, 18.15, 18.12 (tests that could not fail) and 18.7 (log flood, unpinned attsplit rule), and re-ran one named mutation per fix by hand: all went red.

Added tasks 18.32 (sign forwards of locally authored mail), 18.33 (SRS) and 18.34 (shutdown closes stores while a pipeline message is in flight: `pebble: closed` panic seen in the integration suite). Fixed a load-sensitive race in TestSMTPFullMailFlow (mail is indexed off the apply path).

PATTERN: [testing] A bounded-read test that takes its bound from the constant under test cannot catch the constant being raised. Assert against a literal.
PATTERN: [testing] A "success forgives failures" test must record enough failures that the total would reach the limit if nothing were forgiven; max-1 failures pass either way.
PATTERN: [security] A connection cap enforced after a TLS handshake can be held by a client that never sends ClientHello. Refuse below the TLS listener, on the raw connection.
PATTERN: [tooling] BSD sed does not understand `\s`; a mutation applied with it silently changes nothing and the "mutant" passes. Apply mutations with Python and diff the result before trusting a green run.
PATTERN: [norman] Worktree diffs must be re-staged (`git add -A`) after a follow-up fix agent runs, or the exported patch misses its files.

## 2026-10-22 — PR #36 merged; Phase 18 batch 3 (18.9, 18.13, 18.14, 18.16, 18.17, 18.34, 18.35) DONE

PR #36 (batch 2) squash-merged as 34ff9e3; its tree matched the CI-tested 89284f2 exactly, so the branch was reset onto it with no rebase.

Batch 3 ran in worktrees the orchestrator created from the branch tip (the workflow script now takes a per-task `workdir`), avoiding the stale-main base problem. Reviews: 18.13, 18.16, 18.17, 18.34 MINOR; 18.9 and 18.14 REJECT. 18.14's review found a real bypass: "hosted" was defined as "the resolver finds an owner", and the resolver routes a verified external send-as identity to its owner, so a user could forward to another user's verified external address without verifying it. Fix rounds for all six; one named mutation per fix re-run by the orchestrator, all red.

New: 18.35 (spool temp-file race refusing inbound mail with 554 under load), 18.36 (web write paths skip the quota), 18.37 (pipeline shutdown follow-ups). A network outage killed four fix agents mid-run; resuming each by SendMessage continued from its transcript with the worktree intact.

PATTERN: [security] "Local" for a forward or relay decision must mean the address's DOMAIN is hosted here. "Something resolves it to a user" also matches verified external identities and catch-alls.
PATTERN: [testing] A "disabled" case built by rewriting the profile with a re-hashed password also changes the session epoch, so it silently tests password reset instead. Flip only the field under test.
PATTERN: [norman] Never `git add -u` after applying a worker patch when prds/ has uncommitted edits; stage the patch's own paths. Recovering cost a commit rebuild.
PATTERN: [tooling] `git cherry-pick` has no `-q`; a failed option in a loop under `set -e` still let later commands move a branch. Check each step's exit code explicitly before moving refs.

## 2026-10-22 — PR #37 merged; paused with Phase 18 batch 4 in flight

PR #37 (batch 3) squash-merged as d49554b after one fix: CI's gosec flagged G118 because 18.34 called the shutdown cancels from a slice; they are now called by name. Local gosec had been passing without checking anything: under Go 1.27 it loads no packages and exits 0. `prds/config.md` now runs it under GOTOOLCHAIN=go1.26.10. Batch 2 and 3 "gosec clean" claims rested on CI alone.

Paused for travel. Batch 4 (18.18, 18.19, 18.20, 18.21, 18.22, 18.27, 18.29) runs as workflow wf_592260b1-3b8 in worktrees .claude/worktrees/p18-<task>, based on b02fc50 (identical to d49554b except the G118 change in agent.go). Branch norman/phase18-low sits on d49554b. To resume: read the workflow journal (or resume the run with resumeFromRunId if it died), verify each fix with one mutation, re-run gosec under go1.26.10, apply patches task by task staging only each patch's paths, full gate, PR, merge on green. Then batch 5 (18.23-18.26, 18.28, 18.30, 18.31) and batch 6 (18.36, 18.37, then 18.32 before 18.33).

PATTERN: [tooling] gosec run under a newer Go than go.mod loads nothing and exits 0. A clean security scan with no findings at all after a big change is a reason to check the tool ran, not a pass.

## 2026-10-22 — Phase 18 batch 4 (18.18-18.22, 18.27, 18.29) DONE

Resumed after the pause: the batch 4 workflow had finished with five agents killed by a network error (two reviews, two re-reviews, one fix round); `resumeFromRunId` with identical args replayed the 21 finished agents from cache and re-ran only those five. 18.19 never reached review because it has no Go test by design and the pipeline's evidence gate marked it FAILED; the orchestrator reviewed it by hand from the recorded docker run (including a negative control: with the sysctl at 1024, bind :25 fails).

Reviews: 18.18, 18.20, 18.29 MINOR; 18.27 PASS; 18.21 and 18.22 REJECT (the login-path TOTP lock and the agent-role SMTP trust wiring had no test). One fix round each, plus small follow-ups on 18.18, 18.19, 18.20, 18.29. The orchestrator re-ran one named mutation per task; all red. Two patch conflicts (middleware/auth.go between 18.29 and 18.21; SECURITY.md and config_test.go between 18.21/18.18 and 18.22) were both "two additions at the same spot" and resolved by keeping both.

Release blocker carried into the PR: deploy/bongo.prod.hcl sets trusted_proxies to a placeholder; with proxy_protocol on, a wrong value silently turns every client into Traefik's address.

PATTERN: [norman] A task whose proof is not a Go test (container, deploy config) fails the workflow's test-evidence gate and skips review. Review it by hand from recorded command output, and ask for a negative control in that output.
PATTERN: [testing] A mutant that removes the only use of an import does not compile; keep the call (e.g. `len(x) > 0 || slices.Contains(...)`) so the mutant builds and actually runs.

## 2026-10-23 — Phase 18 batch 5 (18.23-18.26, 18.28, 18.30, 18.31) DONE

Correction first: production is not behind Traefik. It is internet-facing with proxy_protocol false, its live config is in the infra repo, and deploy/bongo.prod.hcl is a template. The 172.18.0.0/16 placeholder recorded as a release blocker in batch 4 was itself the risk (it is bongo's own sidecar network); commit 8ef9668 ships the template's trusted_proxies empty.

Workflow wf_acffa308-bb7 in worktrees from 8b76a88. First reviews rejected all seven; after the one fix round, 18.25 and 18.31 passed and 18.23, 18.24, 18.26, 18.28 and 18.30 were rejected again, all for surviving mutations (untested wiring in Agent.Run, an untested resolver fallback branch, index bound and ordering, compose not read by the certs test, the touch lock). A second targeted fix round per task closed each one with a test that the named mutation turns red. The orchestrator re-ran its own mutation per task (all red). All seven patches applied with --3way without conflicts. Review follow-ups recorded as 18.39 and in 18.38.

PATTERN: [norman] Parallel worktrees that run dev-agent tests clash on gossip 8301 and IMAP 1143; agents report "address already in use" and pass on a rerun. Treat a bind error as noise only after a clean rerun.
PATTERN: [testing] A wiring helper extracted for testability is not tested until something checks that Run calls it; delete the call as a mutation.

## 2026-10-23 — Phase 18 batch 6 (18.36, 18.37, 18.38) DONE

Workflow wf_6f407ef5-676 in worktrees from b779e0b (tree-identical to 65e41d5). The advisor corrected 18.36's premises: only the domain quota is enforced (UserProfile.QuotaBytes is not), and the helper was yes/no, so it gained RecipientWouldExceedQuota. First reviews rejected all three; after the fix round 18.36 and 18.38 passed, 18.37 was rejected for two surviving mutations (grace timeout marking shutdown done; runner `continue` vs `return`, indistinguishable while the buffer equals the worker count). A targeted fix added a test-only queue depth and both now go red. Orchestrator mutations: import size check, Require2FA policy read, DATA revocation re-check; all red. One conflict (agent.go wiring and the CalendarHandler struct between 18.36 and 18.38), two additions at the same spot, kept both. Follow-ups in 18.41.

PATTERN: [testing] A drain-on-shutdown test cannot tell "drain the rest" from "stop now" if the buffer never holds more than the worker count; give the test a deeper buffer.

## 2026-10-23 — Phase 18 forwarding (18.32, 18.33) DONE

18.32 ran alone (workflow wf_dd7e0412-ab1) and passed review on the first round; the advisor corrected the audit premise (web compose and the verification mailers never build a QueueEnvelope). 18.33 ran in a worktree whose base commit was the 18.32 patch, so it built on the final forwarding code; review rejected once (TT not covered by a tamper test; tampered-hash cases used a constant hash rather than a flipped one), fixed in the round. The passing review still noted the SRS bounce relay had no rate limit, a new abuse channel the change itself introduced, so the orchestrator had it closed before merge (per-address and per-node hourly caps, wiring test) rather than deferred. Orchestrator mutations: 18.32 lookup-error and refusal branches; 18.33 both HMAC checks disabled (red in srs, smtp and deliver).

PATTERN: [norman] Defer a review finding to a follow-up only when it is pre-existing. A gap the change itself opens (here an unthrottled relay) is fixed before merge.
PATTERN: [norman] A fix agent that reports damaging files with its own mutation tooling needs its diff re-read by the orchestrator, not just its test results.

## 2026-10-23 — Follow-ups 18.39(b), 18.41(a), 18.42(c) DONE; v0.8.0 tagged

v0.8.0 tagged at c810f19 (CI green, image published). Workflow wf_6564b28b-2fe in worktrees from c810f19. The advisor disproved the 18.39(b) premise: web cookies, IMAP, POP3 and SMTP sessions already ended on an admin reset through the password-hash epoch, and DAV re-runs bcrypt per request. The one credential that did survive was the 2FA-pending cookie, which carried no epoch; it now does. 18.39(b) and 18.41(a) were rejected once for surviving mutations (a pending cookie built by hand rather than by Login; contact update growth and the record-size placeholder untested) and passed after the fix round; 18.42(c) passed first time. Orchestrator mutations: pending-epoch check disabled, recompute halving record size, SRS window doubled; all red. Follow-ups in 18.43.

PATTERN: [security] A short-lived intermediate auth cookie (2FA pending) must carry the credential epoch, or a reset between the two steps mints a fresh session.
PATTERN: [quota] Size a pre-check with exactly the quantity the recompute counts; the estimate helper is tested against len(stored value).

## 2026-10-23 — 18.43 (a)-(e) DONE; v0.8.1 tagged; Phase 18 closes with v0.8.2

v0.8.1 tagged at 95f1504. Workflow wf_923d7b19-14a in worktrees from 95f1504. The 18.43a advisor corrected the premise twice: imported events have no ical_raw (the import encoder fails on a missing PRODID and the error is swallowed), and applying the lossy form blindly onto the raw would itself delete custom RRULEs, client VALARMs and TZIDs, so the rewrite changes only properties whose form value differs. All three tasks were rejected once and passed after the fix round. The 18.43a review could not finish its mutations; the orchestrator ran all 20, three survived (undecodable raw on update and reschedule, re-encode failure), and it added TestEventEditRawFailurePaths, after which all 20 go red. Orchestrator mutations for 18.43b (create size halved) and 18.43c (ChangePassword generation bump removed) went red. One comment conflict in handlers/calendar.go between 18.43a and 18.43b, merged by hand.

Process change, at the user's request: Phase 18 ends here. Review findings no longer become new TASKS rows. They are candidates for a hardening PRD under prds/research/, and each release gets a written scope before work starts. Candidates from this batch: DAV PUT has no request-body cap (memory before the 507); IMAP APPEND and SMTP RCPT quota checks are size-blind; all-day web edits shift a day when the server zone is behind UTC; icalToEvent reads the first VEVENT, which can be an override; calendar import loses ical_raw and splits overrides; ChangePassword re-authenticates against a separate profile read across nodes; ReissueSessionCookie has no middleware-level test; IMAP/POP3/SMTP authenticate-then-AccountState race.

PATTERN: [norman] When a review cannot finish its mutation run, the orchestrator runs the reviewer's list before merge; surviving mutants on error branches are the usual gap.
PATTERN: [process] A review finding outside the task goes into the next PRD's candidate list, not straight into TASKS.md.

## 2026-10-23 — v0.8.2 tagged; hardening PRD imported as Phases 19-22

v0.8.2 tagged at 0a76063 after a rerun: the first main CI run failed TestUserManagement with 'connection refused' on the first login. The cause is in code: Agent.Run sets ready before the web listener binds, so the start helper's bind retry never sees a web bind failure (now 20.4).

Phase 18 is closed and archived (43 tasks, v0.8.0 to v0.8.2). The open follow-ups and backlog items went through a PRD instead of new rows: prds/backlog/prd-hardening-v0.9.md, 39 stories, each checked against 0a76063 and tagged with its source. Already fixed and left out: B8, B9, B16, B17, B18 (78b6477), B12, B15. Operator decisions: one release per phase group (v0.9.0 = Phases 19 and 20, v0.10.0 = 21, v0.11.0 = 22); B7 cluster transport back in scope; the drafter's defaults accepted; US-010 uses a non-relaying bounce sink, not an SRS flag. Review findings during these releases go to the PRD's section 8.2, not to TASKS.md.

PATTERN: [process] Before scoping a release from old backlog rows, verify each against the code and git log: seven of the fourteen status-less rows were already fixed.

## 2026-10-23 — Phase 19 batch 1 (19.1, 19.6, 19.7, 19.11, 19.12, 19.13) DONE

Workflow wf_f8c2ba6a-228 in worktrees from 21dc5e0, four workflow tasks. 19.6+19.7 was rejected once (no TOTP-account case, so a login epoch mixing in the TOTP state survived; a vacuous DisableTOTP assertion) and passed after the fix round; the others passed first time. The 19.12+19.13 review left one surviving mutation that mattered: the compose size test compared two copies of the same variable, so a wrong size went unnoticed. The orchestrator added an assertion against store.RawMessageBytes and the mutant went red. Orchestrator mutations: share limiter doubled (red), DAV cap 11 MiB (red), reauth bcrypt check disabled (red). The US-011 204 criterion was amended: go-webdav v0.7.0 answers every PUT with 201. Review findings went to section 8.2 of the PRD, not to TASKS.md.

PATTERN: [testing] A test that compares two values copied from the same variable proves nothing; compare against the bytes actually stored.

## 2026-10-23 — Phase 19 batch 2 (19.2-19.5, 19.8-19.10) DONE; Phase 19 complete

Workflow wf_97948b7e-fd7 in worktrees from 749bb32, four workflow tasks. 19.8 passed first time. 19.9+19.10 was rejected once (the resolver let a catch-all owner's forward rule run on the no-relay sink; pre-upgrade FORWARDs and null-sender forwards untested) and passed after the fix round. The final reviews left gaps the orchestrator closed before merge: 19.2+19.3 kept one surviving mutation (the SQLite-only path ignored every identity row, verified ones included), now pinned by a SQLite-only negative test; 19.4 had no case for an alias whose target resolves to nobody, now added; 19.10 queued a target twice when two users forwarded it unauthenticated, and kept the forged sender when the forwarding domain was unknown. Targets are now deduplicated across all forwarding users, and an unauthenticated forward with no forwarding domain leaves with the null sender; TestDeliverForwardAddressesEnqueued encoded the old forged-sender behaviour and now uses SPF pass. Each fix was mutation-tested (red). Review findings went to section 8.2 of the PRD.

PATTERN: [testing] When a check runs against two stores (Pebble and its SQLite index), each needs its own negative case; the other store hides a mutation in one.
PATTERN: [forwarding] Grouping forwards by user rather than by destination can queue one target twice; deduplicate across the whole approved list.

## 2026-10-23 — Phase 20 (20.1-20.8) DONE; v0.9.0 scope complete

Workflow wf_75087717-98e in worktrees from bff481e, four workflow tasks, all accepted (20.1-20.3 after one fix: the deploy workflow's exit-code check was dead under set +e). 20.5 found the real cause of the TestSMTPFullMailFlow flake: FSM.Apply made the Pebble write visible before the derived-index item was counted, so WaitIdle could report idle mid-apply; 1/16 failed before, 30/30 passed after, and a unit test that freezes Apply between write and enqueue is the deterministic guard (the integration test alone does not reliably catch the regression). 20.4: TestUserManagement 20/20 after Ready waits for the bound web listener; the taken-port test is the deterministic guard, the 50-dial test is probabilistic. Review findings went to section 8.2 of the PRD.

PATTERN: [flakes] For a flake, the deterministic guard is a unit test that freezes the racing step (here via a log hook between write and enqueue); a repeat-count integration run is evidence of a fix, not a regression test.
PATTERN: [ci] A path-filtered workflow should never hold a check every PR needs; put such checks in the unfiltered CI workflow.

## 2026-10-23 — v0.9.0 tagged; Dependabot removed

v0.9.0 tagged at 0d9b5b2 (CI, Deploy and Publish image green). Dependabot's first run after #47 opened twelve PRs (#48-#59) and its Go modules job failed on a hashicorp/raft bump that needs memberlist and go-metrics upgraded together. At the operator's request Dependabot is removed and the PRs closed; vulnerable dependencies come through govulncheck in CI and the release gate, and go through the PRD flow like any other finding. The version bumps it raised are listed in PRD 8.2.

PATTERN: [process] Automated per-dependency PRs bypass the release-scope flow; dependency work goes through govulncheck findings and a release scope instead.

## 2026-10-23 — Phase 21 batch 1 (21.1, 21.3, 21.5-21.10) DONE

Workflow wf_cd549871-54d in worktrees from ce66b8c, four workflow tasks. 21.5+21.6 passed first time; the other three took one fix round each. The final reviews left gaps the orchestrator closed before merge: the orphan report aborted on one corrupt alias-target record, so a single bad record made GET and repair of real orphans return 500 (now counted as live, never a false orphan); a disabled owner found only through an alias record was untested; Master's DTSTART fallback for an unparsable RECURRENCE-ID and the import create-failure count had surviving mutants; compose refused a send with no spool only after the rate limiters had charged it. Each fix was mutation-tested (red). Review findings went to section 8.2 of the PRD.

PATTERN: [rules] The rules stage decides per envelope, not per recipient; any path that queues several local recipients needs one envelope each.
PATTERN: [reporting] A report pass that aborts on one corrupt record blocks repair of everything else; skip what cannot be read, as the existing pass does, unless skipping produces a false positive.

## 2026-10-24 — Phase 21 batch 2 (21.2, 21.4) DONE; Phase 21 complete

Batch 1 merged as #61 (0721edb) after one CI rerun for the TestReadyImpliesWebBound port race. Production's server.bind_addr is 0.0.0.0 (infra session, bongo.prod.hcl line 19), so US-031 does not change production SMTP; 0.0.0.0 and :: stay a dual-stack wildcard. Batch 2 ran as one workflow task (wf_54393ea3-0ab) in a worktree from 0721edb, since both stories touch the calendar handler. It was rejected once (search results and the non-htmx delete redirect still formatted all-day dates in the local zone; nothing proved the unshare route was registered; the prune guards against "/" in an entry were unpinned) and passed after the fix round. The advisor found what the task text missed: eventTimesChanged and setEventTimes formatted all-day dates in the local zone, so a title-only edit would still have rewritten DTSTART. The one surviving mutant (unshare matching a whitespace variant would also revoke the real share) is now pinned by a table row and went red. Review findings went to section 8.2 of the PRD.

PATTERN: [calendar] An all-day date is a UTC date; every reader (form, change detection, writer, views, export, CalDAV) must use one helper, and rounding to the nearest UTC midnight keeps legacy local-midnight records on their date.


## 2026-10-24 — Phase 22 batch 1 (22.1-22.5, 22.7) DONE

Workflow wf_6a4aa3be-bfd in worktrees from 6bae258, three workflow tasks. 22.5 passed review (MINOR) after its work stage was retried once. 22.1-22.3 and 22.4+22.7 were each rejected in the final review for one surviving mutant, closed by the orchestrator before merge: Run could go back to picking the secret inline without storing it on the Agent and the package stayed green (now TestRunSetsInternalSecret, red against that mutant); raft could bind server.bind_addr (0.0.0.0) with a routable advertise address and still pass, because the tests only dialled the advertise address (now the loopback dial must fail, red against that mutant). The docs gained the third mTLS trigger (a non-loopback cluster.bind_addr). The advisor found that wiring SRS on the agent backend alone was a no-op: Rcpt accepted every recipient before the SRS check when there was no resolver. Review findings went to section 8.2 of the PRD.

PATTERN: [testing] A bind test must also dial an address that should NOT answer; reachability on the intended address is satisfied by a wildcard bind too.
PATTERN: [tls] A wrong-CA client test must force its certificate with GetClientCertificate; Go silently sends none when it does not match the server's advertised CAs, and the test then passes for the wrong reason.
PATTERN: [testing] A helper tested on its own does not prove its caller uses it; test the effect through the real entry point (Run) as well.

## 2026-10-24 — Phase 22 batch 2 (22.6, 22.8) DONE; Phase 22 complete

Batch 1 merged as #63 (d077733); make test-all had caught test/integration/raft_test.go still building a stream layer with InsecureSkipVerify and no CA pool, fixed before the PR. Batch 2 ran as workflow wf_c766ab14-4ac in worktrees from d077733; both tasks passed review (MINOR). The advisor found that no production code runs AgentServer, so agent mode cannot register with anything (recorded, not wired: that is a feature), and the 22.8 worker found gossip advertised server.bind_addr:web.port, so multi-node blob pull and join had never reached a peer. The orchestrator closed four review gaps, each mutation-tested red: the dispatch-before-start test passed against a plaintext fallback because its target refused every connection (now asserts the not-started error); the bind-host refusal test caught its mutants only by a ticker panic (now by its own assertion); the dev-role test leaked its Run goroutine and read agent state while Run was live; LoadPeerTLS was strict only because raft loaded first (now pinned directly). Review findings went to section 8.2 of the PRD.

PATTERN: [testing] A negative test against an address that refuses every connection passes whatever the client does; assert on the reason, or point it at a listener that would accept the wrong behaviour.
PATTERN: [testing] A mutant that goes red only through a panic is killed by accident; fix the fixture so the assertion itself fails.
PATTERN: [cluster] Check what a node advertises, not just what it binds: a wildcard advertised address is unreachable from every peer.

## 2026-10-24: Phase 23 batch 1 (23.1 to 23.3)

- 23.1 control listener, 23.2 bounce relay needs SPF pass, 23.3 declared SIZE enforced in DATA and BDAT. All three reviews MINOR; fixed in the orchestrator: CLI default flag test, stale docs, a BDAT wire test, and a SIZE slack (a tenth plus 1 KiB) after the reviewer flagged the interop risk of a strict limit.
PATTERN: [smtp] go-smtp advertises CHUNKING and routes BDAT through the same Session.Data; a body guard there covers both, but test BDAT on the wire rather than assume it is off.
PATTERN: [smtp] A client-declared size is an estimate; enforce it with slack, or legitimate mail from MTAs that count differently is refused.
PATTERN: [testing] Pin a CLI flag default with Lookup(name).DefValue; nothing else notices a reverted default.

## 2026-10-24: Phase 23 batch 2 (23.4, 23.5, 23.7)

- 23.4 DAV body budget, 23.5 send-as claims off the request path and capped, 23.7 account checks fail closed. The workflow's reviews rejected 23.4 and 23.7 after one fix round, for surviving mutants only (production code was right); a second targeted round killed them and the orchestrator re-ran sample mutants. 23.6 and 23.8 remain.
PATTERN: [testing] A comment that justifies a choice (cap rather than len) needs a test input where the two differ; a small input where they coincide hides the mutant.
PATTERN: [testing] A shared guard called from many sites still needs a table test over every site with the failing input, or a per-site exemption survives.
PATTERN: [shutdown] A background worker fed by HTTP handlers must take its context from Background and be cancelled after the HTTP drain, not from the signal context.
PATTERN: [testing] Run timing-sensitive whole-package mutation checks one at a time; parallel runs produce load-induced failures that look like kills.

## 2026-10-24: Phase 23 batch 3 (23.6, 23.8, 24.1); Phase 23 complete

- 23.6 claim clean-up and SubmitCode lock, 23.8 redirect bind and Serve errors, 24.1 one envelope per recipient. All three reviews rejected once for test gaps (a lock reuse case, the runAgent Serve-error drain, rollback and caller-id handling in DepositMessage) and passed as MINOR after the fix round. The orchestrator moved the deposit recipient check before the blob write, bounded the deposit log, and tidied go.mod (pflag is now a direct dependency).
PATTERN: [process] Ask the deployment owner before a change that turns a logged failure into a startup failure; production may rely on the old behaviour.
PATTERN: [api] Validate a request completely before the first side effect; a check after a content-addressed write leaves an orphan for GC.
PATTERN: [logging] A log line built from a caller-sized list needs a bound, like the pipeline's maxLoggedRecipients.

## 2026-10-24: Phase 24 batch 4 (24.2 to 24.4)

- 24.2 idempotent web sends (send log), 24.3 export time zones, 24.4 all-day reminders and month grid edges. Reviews rejected 24.2 and 24.3 for untested guards (From in the fingerprint, unreferenced zones); a targeted fix round added tests and the orchestrator re-checked mutants. One of my own spot-check mutants (sed against an aligned struct field) silently changed nothing: always diff the mutant before trusting a green result.
PATTERN: [testing] Diff every mutant against the source before running it; a sed pattern that misses (e.g. on gofmt-aligned spacing) produces an identical file and a false "survived".
PATTERN: [idempotency] Node-local or short-lived objects (spool files, delivered queue entries) cannot prove a step happened; a durable marker written after each step can.
PATTERN: [idempotency] Fingerprint the submission, not the generated output (which carries a Date), and include identity fields such as From.

## 2026-10-24: Phase 24/25 batch 5 (24.5, 25.1, 25.4)

- 24.5 compose messages translated, 25.1 port and bind validation, 25.4 YAML image-pin check. All three reviews rejected once for test gaps and passed after a fix round; the orchestrator closed the last gaps (dev gossip collision, agent redirect exemption, a no-literal-text scan for compose.go, an image in a complex YAML key) and proved each with a mutant.
PATTERN: [testing] Source-scanning tests are invisible to -overlay; mutate a scratch copy of the tree to prove them.
PATTERN: [config] Validate collisions against the ports a node will actually bind (effective dev ports, role-dependent listeners), or it either misses real clashes or refuses valid configs.

## 2026-10-24: Phase 25 batch 6 (25.2, 25.3, 25.5); v0.12.0 scope complete

- 25.2 isolated test ports with an AST guard, 25.3 Go 1.27.3 and current actions and modules, 25.5 uploads spooled and the mbox import streamed. 25.2's guard needed two fix rounds (wrapper callers and config closures); 25.3 and 25.5 passed as MINOR.
PATTERN: [testing] A source guard that exempts helper functions must also check the helpers' callers, transitively; otherwise every test that goes through the helper escapes.
PATTERN: [testing] Draw all the free ports a test needs from listeners held open together; drawing them one at a time can return the same port twice.

## 2026-10-26: Phase 27 batch 1 (27.1, 27.3, 27.4)

- UI foundation: static Geist 1.8.2 fonts, tokens and icons; preview and attachment data with a backfill; the ui-shots visual check. 27.1 and 27.3 were rejected once (dark-mode contrast from a light-only token, restyles outside scope; an untested backfill loop and rebuild guard) and fixed with tests. The harness's first run found real production bugs (tags page CSP errors, login dark mode).
PATTERN: [css] An alias must point at a token defined in every theme; test both blocks.
PATTERN: [ui] Foundation work must not restyle screens; keep fallback-only properties undefined with an owner-tagged allowlist until their screen story.
PATTERN: [workers] A background loop needs its interval as a field so a test can prove it stops on cancel and repeats.

## 2026-10-31: Phase 28 batch 1 (28.1, 28.3, 28.5)

- 28.1 postmaster@ and abuse@ resolver tier. Plan review returned REVISE: go-smtp v0.24.0 refuses a bare `RCPT TO:<postmaster>` at the parser, so that criterion is met in the resolver only; the PRD was amended and the limitation logged in 8.2 and SECURITY.md. Review MINOR: the orchestrator added a guard so a domain containing "/" cannot read a /system/domain/{d}/ sub-key (test red first). The owner path is tested in the resolver and SMTP RCPT tests, not end to end.
PATTERN: [store] A resolver that builds Pebble keys from an address domain must refuse "/" in the domain, or a crafted address reads a sub-key such as /system/domain/{d}/owner.
PATTERN: [smtp] Check what the protocol library's parser accepts before writing an acceptance criterion for an RFC edge case; go-smtp rejects some RFC-valid forms before the backend sees them.
- 28.3 implicit-TLS submission on 465. Plan review returned REVISE (per-IP limit stays per session after PROXY; Apple profile has one outgoing server; TLS source; explicit marking); the PRD was amended in the 28.1 commit. One merge conflict with 28.1 in config/diff.go, resolved by keeping both keys. Review MINOR, logged: no test covers the agent's autoconfig wiring (effective ports, 465 only when enabled); the "smtp: started" log lines do not list 465; the compose template's 465 router matches HostSNI(WEB_HOST) where HostSNI(`*`) would cover other names.
PATTERN: [smtp] Mark a listener's role with a backend wrapper, not by comparing the local port: PROXY protocol rewrites LocalAddr.
PATTERN: [config] Share one predicate between the code that binds a listener and the code that advertises it (SubmissionsEnabled), so they cannot disagree.
- 28.5 several actions per rule. Plan PROCEED, review MINOR; the worker had not run the full gate, the orchestrator did (green). Logged: spam-stays-in-Junk holds in the default stage order only (in 8.2); a copy dropping its flags is caught only by the integration test, not a deliver unit test; FETCH FLAGS is checked through the store, not a real IMAP FETCH; stage reasons still say move/copy when spam suppresses them. The installed protoc-gen-go is the old golang/protobuf plugin; the worker built v1.36.11 into a scratch GOBIN to regenerate.
PATTERN: [proto] Regenerate .pb.go with the protoc-gen-go version named in the existing generated header; the plugin on PATH may be older.
PATTERN: [rules] Read and write a field that grew from singular to repeated through one helper pair (store.RuleActions/SetRuleActions) so every consumer sees the same compatibility rule.

## 2026-10-31: Phase 28 batch 2 (28.2, 28.4, 28.6)

- 28.2 bounce copy to the postmaster. Plan PROCEED, review MINOR. The orchestrator moved the agent's hosted-domain closure into a tested method (a disabled domain falls back to the account; mutant killed) and made the "sender is the target" skip ignore a trailing root dot (test red first). Logged: the CRLF case tests the domain check, not the copy's header sanitising, which is covered through buildBounce.
PATTERN: [mail] Build a best-effort side message as its own Deliver call, so it cannot fail the primary all-or-nothing delivery, and build it from the header block rather than the primary's bytes so a later RET=FULL cannot leak the body into it.
- 28.4 vacation reply. Plan PROCEED, review MINOR; the worker had not finished `make test-all`, the orchestrator ran it. The orchestrator fixed, each with a test red first: two replies when one message reached two of a user's addresses and the first tracking record was not yet readable (now one per user and sender per message); the window check used the wall clock rather than the stage's clock; a reply to a message with no subject had the subject "Auto: " (now "Auto-reply"). Old queue workers sign and relay an unknown origin and never bounce it (null sender), recorded in SECURITY.md. PRD subject wording conflicts with 6.1; the original subject is decoded, sanitised and re-encoded, not copied. Logged: the "deleted by a rule with no copies" case is rejected in the rules stage and is not retested here.
PATTERN: [raft] A record written through ApplyCommand may not be readable on a follower yet; deduplicate within one operation in memory rather than relying on a read-back of your own write.
- 28.6 match any condition. Plan PROCEED, review MINOR. The orchestrator fixed an ASCII "Waehlen" in de.json. Logged: the templates compare against the literal "any" because they do not import the engine's constant; the rules list sidebar has no vacation link (it is deliberately minimal, settings and back to mail only).
PATTERN: [rules] An enum stored as a string must fail closed in the engine: treat every value except the explicit opt-in as the safe default, and refuse unknown values only at save.
- 28.7 MIME-type and header conditions. Plan PROCEED, review MINOR. The orchestrator made `mime_type` matches case-insensitive (test red first), corrected the header-name error text in four locales, updated the rules intro for any-match and part type, and checked the CSP Alpine editor in a browser: the header row posts `header:List-Id`, MIME rows offer only equals/contains/matches, and a saved rule reopens unchanged.
PATTERN: [rules] Parity between a preview or tester and the real path comes from sharing the parser, not from reimplementing it; the tester must not fall back to stored metadata.
PATTERN: [ui] Pair positional form lists through one computed hidden input per row, so an optional sub-field cannot shift the lists out of step.
- 28.8 queue lifetime, retry interval and concurrency. Plan PROCEED, review MINOR. The orchestrator strengthened the legacy created_at test to read the stored record back (mutant that stamped only a local copy killed). Logged: defaults are defined both in config and in queue (they can drift); two tests still carry "MaxRetries" names; the "retry scheduled" log's attempt field now shows the completed count.
PATTERN: [testing] When a fix depends on a value being persisted, assert on the stored record, not on the in-memory object the code mutated.
- 28.9 refuse new work when the disk is nearly full. Plan PROCEED, review MINOR. The orchestrator removed a nested role="alert" around the admin banner, made an all-error sample while low log a failed check rather than "recovered" (both with tests, mutants killed), and moved the per-request refusal logs from Warn to Debug so a full disk is not filled further by logs. Linux amd64 and arm64 builds checked with CGO_ENABLED=0. Logged: the agent route test greps agent.go source text.
PATTERN: [ops] When a gate exists because a resource is scarce, log transitions, not each refusal; per-request warnings consume the resource being protected.

## 2026-10-31: Phase 28 batch 4 (28.10, 28.11, 28.12)

- 28.10 DSN parameters. Plan PROCEED (the advisor read go-smtp v0.24.0: EnableDSN plus its parser already refuses malformed RET/ENVID/NOTIFY/ORCPT with 501), review MINOR. The worker's first full run failed once on an unrelated POP3 timeout under load; the orchestrator re-ran the full gate. Orchestrator fixes: a startup warning when the default delay is not below a short max_lifetime (accessor tested), suppressed delay reports log at Debug since they are re-checked on every failure, and the RET=FULL limit is re-checked after CRLF conversion (test red first). Found: reports to external senders are dropped by the deliver stage, as bounces are; recorded in 8.2.
PATTERN: [mail] Persist an at-most-once flag in the same write that reschedules the record, and send the side effect only after that write succeeds; a crash then loses a notice rather than repeating it.
PATTERN: [limits] Check a size limit on the bytes that will be emitted, after any normalisation that can grow them.
- 28.11 domain aliasing. Plan PROCEED, review MINOR. Orchestrator fixes, tests red first: the startup postmaster report counted an alias as covered when its target was disabled (resolution refuses it); the delete refusal flash is translated (en, de, es, fr); the create test no longer exempts the 409 case from the "nothing written" check. Mixed-version note added to 8.2.
PATTERN: [store] A report that predicts resolution (HasPostmasterTarget) must apply the same refusals as resolution, including a disabled rewrite target; test the two side by side in one table.
- 28.12 Archive and Unarchive. Plan PROCEED, review MINOR. The orchestrator's browser check found a real bug the string-level tests missed: the worker changed the `swipeHandler` component, which no template uses, while the mailbox list binds `messageList`, whose swipe still moved mail to Trash. Fixed in `messageList`, the dead `swipeHandler` removed, and the guard test now checks the component the template binds (red first). Also `e` acts only on a visible archive button, so a hidden reading pane cannot be archived. Checked in a browser: `e` on a focused row and on an open message, swipe left in INBOX and in Archive, shortcut help.
PATTERN: [ui] A source-text test of front-end behaviour must locate the code through what the template binds (x-data name), or it can pass against dead code; check the real behaviour in a browser at least once.

## 2026-10-31: Phase 28 batch 5 (28.13, 28.14, 28.15)

- 28.14 `bongo sendmail`. Plan REVISE (the advisor tightened config permission checks to fstat on the open handle, STARTTLS-or-fail before AUTH, and per-phase exit mapping), review MINOR. Deviations recorded in 8.2: `-bm`/`-B<type>` accepted for Debian cron, unqualified `-f` replaced by the account. Found: an authenticated RCPT to an unknown local part on a hosted domain is relayed rather than refused (8.2, v0.15 candidate). Logged: the end-to-end `-t` test counts messages rather than reading the Bcc-stripped copy (covered by the fake-server unit test).
PATTERN: [cli] A drop-in replacement for a classic tool must accept the flags real callers pass (cron's -B8BITMIME, -f root), not only the documented set; check the callers before writing the flag list.
- 28.13 Reply to List and Reply-To. The worker ran out of time before its full gate finished and reported BLOCKED, so no review ran; the orchestrator ran the gate and an independent opus review (MINOR). Fixed after review, tests red first: Reply-To is stored and parsed raw, because enmime's decoded value turns an encoded name holding a comma into text net/mail rejects, and the reply silently went to From (mutants at delivery and in the handler killed). Logged: no thread test with a List-Post sibling (shared code path).
PATTERN: [mail] Parse address headers from the raw value with net/mail, which decodes encoded-words itself; decoding first can introduce commas and quotes that break the address-list grammar.
- 28.15 CLI list commands. Plan PROCEED, review MINOR. The orchestrator made `--http-addr` refuse a non-HTTP scheme with a clear error (test added) and clarified PRD 6.1 (no new /internal/* route on the public router; the control listener carries the US-018 routes). Logged: fetchDirectory is the fifth copy of the signed control-request helper (dedup candidate for the sweep); `--json` adds an `id` field.
PATTERN: [security] DTOs built field by field for CLI output keep secrets out by construction; embedding the stored proto would leak any secret field added later.
- Phase 28 complete (15 tasks, 2026-10-31): collapsed into TASKS-archive.md, PRD moved to done/. Sweep (invariants and comments) offered rather than run, since sweep_mode is unset and the session reached its 15-task limit. Next: `norman verify` against the PRD, in a fresh session.

## 2026-11-01: norman verify v0.14 and Phase 29 batch 1

- norman verify (adversarial, 33 agents) on a13cbbe: 1 PASS, 14 PARTIAL, 1 FAIL (US-003, DNS guide without 465). Report in verification.md; the gaps became Phase 29, scoped into v0.14 by the user. The user agreed to tag v0.14.0 after the behaviour fixes (batches 1 and 2), with test-only tasks and the sweep allowed to follow.
- 29.1 hosted unknown RCPT. Plan PROCEED, review MINOR (address parse now inlined three times in server.go; resolver transient errors become 5.1.1, noted in 8.2). Two mutants killed by the reviewer.
- 29.2 port 465 follow-through. Review MINOR; the orchestrator moved newDAVHandlers' doc comment back above its function.
- 29.3 rules migration on leadership. Review MINOR, with one real defect: the worker's new re-read before each PUT treated a deleted rule as "proceed" and would write it back. The orchestrator fixed it (skip on ErrNotFound, test with a delete between scan and PUT, mutant killed) and replaced the timing-dependent Run wiring test with a check that Run registers the worker under a one-hour interval (mutant killed).
- 29.4 translations. Review PASS.
- 29.6 reply recipients. Review MINOR (the worker summary wrongly said Reply to List goes through replyRecipients; it does not).
PATTERN: [store] A re-read guard before a blind PUT must treat a missing key as "skip"; treating NotFound as "proceed" writes back a record the user deleted.
PATTERN: [testing] A test of a background loop's wiring should not race the loop's own exit; make the loop unable to tick (long interval) and assert it was started, and test the loop's behaviour directly.
PATTERN: [verify] Most PARTIAL verdicts in an adversarial verify were wiring gaps: the behaviour was right, but deleting the agent line that wires it left the suite green. Ask for one wiring test per option when a story adds an option.
- Phase 29 batch 2 (29.5, 29.7, 29.8, 29.13). 29.5 plan REVISE (the rows had no real mailbox anywhere; UIDs are per mailbox, so the POST must go to the real mailbox, not the virtual one), review MINOR, checked in a browser by the orchestrator (e and a simulated swipe in Starred, both directions, and a forced 500). 29.7 review MINOR (orchestrator updated the configureBouncePostmasterCopy comment). 29.8 review PASS: the verify finding was false; go-smtp already refuses it, and verification.md is corrected. 29.13 review MINOR; the orchestrator fixed humanBytes rounding 1048575 to "1024.0 KiB" (mutant killed) and rewrapped a doc comment.
PATTERN: [verify] A verifier that reasons from one library function can miss an earlier parser stage; reproduce a protocol-level finding against the real listener before filing it as a defect.
PATTERN: [ui] An action from a virtual view must address the message by its real mailbox, because UIDs are per mailbox; picking only the verb from the real mailbox still acts on the wrong message when UIDs collide.
PATTERN: [testing] agent-browser's device preset does not make (pointer: coarse) match; stub matchMedia with a plain object (not Object.assign on a MediaQueryList, whose matches is a getter) to drive touch handlers.
- Phase 29 batch 3 (29.9 to 29.12, tests only). Reviews: 29.9 MINOR (the worker skipped the mutation check; the reviewer ran it and every mutant went red), 29.10 PASS (one read-only accessor, Worker.Settings), 29.11 PASS, 29.12 PASS. No real bugs found. Follow-ups noted, not done: the 29.9 alias valid-token case stops at "target not hosted"; sendMXWithRetry retries permanent 5xx.
PATTERN: [testing] To prove a route is behind CSRF, assert the CSRF refusal body as well as the status; a 403 from the admin gate or same-origin check would otherwise pass for a route moved out of the group.
- Phase 29 complete (13 tasks, 2026-11-01), collapsed into TASKS-archive.md.
- Sweep over Phase 28 and 29 (2026-11-01). Invariants: four opus agents listed 49 v0.14 guarantees and the orchestrator kept 48. Each was broken through go test -overlay (working tree never touched; harness hand-checked first on the 29.1 hosted refusal). 48 guarded, 0 unguarded, 0 could-not-break; no verify round was needed. One break agent caught its own no-op (a sed with three matches) and redid it. Comments: one Phase 28 citation removed ("the US-004 list", vacation.go); the resolver's "map this to a 550 (no relay)" corrected to the 29.1 behaviour; two over-long lines rewrapped. The long blocks (rules Process, RecipientResolver tiers, CreateDomain, reportDelivered, vacation, enabledListenerPorts) were left alone: every paragraph is a contract or hazard, and compressing would drop claims. Older task citations outside the v0.14 scope remain (agent.go task 14.9 and US-023, admin.templ tasks 7.3 and 8.1).
PATTERN: [sweep] When a mutation sweep reports every guarantee guarded, check the evidence of the entries without test names before believing it; here each had a named failing test in its notes.
- 2026-11-01: v0.14.0 tagged on 7d331ef and deployed by infra (PR #6, 465 opened, smtp.postmaster_account set). Infra's restored-backup test found the startup postmaster report naming domains whose postmaster@ was delivered by explicit aliases. Fix (v0.14.1): DomainsWithoutPostmaster resolves postmaster@ and abuse@ through every tier; warning text says "postmaster@ or abuse@ does not resolve". Test first (red with the old tier-only check), abuse@-dropped mutant killed.
PATTERN: [ops] A startup report that predicts behaviour must ask the same function that decides it (here ResolveRecipient), not one tier of it; a partial check produced a false warning operators acted on.

## 2026-11-01: v0.15 import

- v0.14.1 deployed by infra (PR #7, 11:15 UTC); postmaster report silent with smtp.postmaster_account set, and confirmed firing correctly without it on restored data.
- Imported prds/backlog/prd-calendar-v0.15.md as Phase 30 (20 tasks). Operator decisions 2026-11-01: no split, all 20 stories in v0.15.0; published feed tokens random and stored; resources same-domain only. Added US-020 (RFC 6638, decision 3 of 2026-10-27) as an L story implemented in Bongo's CalDAV wrapper (go-webdav v0.7.0 has no scheduling support). Corrected at import: US-017 default start page is summary (decision 4), US-016 extends the shipped v0.13 agenda, US-018 also relays reports to external senders (v0.14 PRD 8.2).

## 2026-11-01: Phase 30 batch 1 (30.1, 30.3, 30.6)

- 30.1 US-001: the suspected 404 was real (first test red on main). Expansion in the event's IANA zone (rrule-go builds instances in DTSTART's location), EXDATE and RECURRENCE-ID matched by instant, CANCELLED overrides exclude, `recurrence_id = 50` on Event (never persisted), `?occurrence=` links, old `{guid}_{date}` links redirect by RECURRENCE-ID date, recurring blocks not draggable (409), reminder dedupe keyed per instance, RRULE/EXDATE/VTIMEZONE in export and CalDAV fallbacks (VTIMEZONE built from probed zone transitions, span capped at 50 years).
- 30.3 US-003: Grant proto, `/acl/` + `/aclrev/` via composite `/__acl__/` in one commitSyncBatch, HasCalendarAccess replaces IsSharedWith, calendar-grants-v1 leader migration (marker last, clean run only), orphan sweep in the GC tick (two sightings), user delete cascades best-effort. Share at a new level updates the grant; same level writes nothing.
- 30.6 US-006: organizer/attendees/sequence/status (16-19) + Attendee; ToEvent reads them, SetParticipants writes them; raw path edits ATTENDEE lines in place (keeps unknown params, applies CN changes); form field with multi-value GAL autocomplete (`data-gal-multi`), PARTSTAT badges; 100-attendee cap on the structured copy only.
- Merge: 30.1 and 30.6 conflicted in event.proto and CreateEvent; kept both, regenerated event.pb.go (protoc-gen-go v1.36.11 installed into the scratchpad) and templ. One fix round for 11 review MINORs. Full gate green; attendee autocomplete checked in the browser.
PATTERN: [proto] A helper that copies a message field by field drops every field added later; build "copy with changes" from proto.Clone and overwrite only what differs.
PATTERN: [testing] Prove "no write on a repeat" with an applier that fails every write and expect success, not by comparing timestamps.
PATTERN: [limits] A cap checked before resolving the target must still exempt an existing grantee; carry a `full` flag and apply it after the existing-record lookup.
PATTERN: [merge] When parallel stories both add proto fields, give the transient one a high field number so numbering never collides; the .pb.go conflict is resolved by regenerating, never by hand.

## 2026-11-01: Phase 30 batch 2 (30.2, 30.4, 30.7)

- 30.2 US-002: scope choice (this / following / all) on edit and delete from an occurrence; "this" writes a RECURRENCE-ID override into ical_raw (synthesised first for web events) in one PUT; "following" sets UNTIL (raw and structured Rrule) then creates the new series, restoring the whole original record if the create fails; COUNT carried over minus instances before the split. Criterion 5 wired after 30.7 merged: instance REQUEST/CANCEL with RECURRENCE-ID and the series' stored UID.
- 30.4 US-004: sharing section in calendar settings; read/write shares in the views under "Shared with me"; resolveEventTarget/needWrite on every write route; CalDAV shared-{owner}-{guid} collections with current-user-privilege-set; writes land under the owner and count against the owner's quota.
- 30.7 US-007: internal/imip (BuildCalendar with optional RECURRENCE-ID, BuildMessage, Describe); DeliverGenerated shares compose's local/queue/DKIM/rate-limit path; send after save, translated not-reached warning; only when the caller may send as the organiser.
- Merge: the instance handlers now take owner (data) and caller (zone) separately; Synthesise reuses SynthVEvent so CalDAV, export and iMIP build one VEVENT. Full gate green; occurrence edit checked in the browser.
PATTERN: [merge] When parallel stories each extract the same builder, keep one and make the other a thin wrapper before the fix round; two near-identical builders drift on the first change.
PATTERN: [sharing] When a route gains an owner distinct from the caller, every helper it calls needs both: owner for the data, caller for the caller's zone, locale and send-as.
PATTERN: [testing] A "no attendees sends nothing" test needs a valid organiser and no attendees; with no organiser an earlier guard returns first and the mutant survives.
PATTERN: [testing] An agent that leaves a background test run behind skews the next gate; check for stray test binaries before every gate.

## 2026-11-01: Phase 30 batch 3 (30.8, 30.11, 30.12, 30.13)

- 30.8 US-008: imip.Parse (256 KiB cap, METHOD must match the Content-Type, one UID); invitation card in the message view (escaped text, DMARC warning from the local Authentication-Results); POST /mail/{mailbox}/{uid}/invitation re-parses the stored message, never trusts form data; deterministic guid from the UID hash; decline as PARTSTAT=DECLINED hidden from views and free/busy; updates and cancels only when the organiser matches and SEQUENCE is not lower; REPLY sent through DeliverGenerated.
- 30.11 US-010: Calendar 9-12; GET /pub/calendar/{owner}/{cal}/{token}.ics with one 404 for every failure, constant-time compare, Basic password throttled per IP and per calendar; CalendarStore.Mutate per-calendar read-modify-write; shared buildCalendarICS.
- 30.12 US-011: internal/netx safe client (dial Control check after resolution, redirects, ports, size, userinfo refused); calendar.subscriptions.allow_private_networks; leader refresh worker with conditional GET, replace by UID, caps 20/5000; generic connect error so the refresh state is not an address oracle; VALARMs stripped from feed events.
- 30.13 US-018: relay on go-smtp with STARTTLS over textproto (go-smtp exports no client StartTLS), DSN and SIZE parameters passed on, relayed reports, reports to external senders under the SRS limiters; existing relay tests unmodified.
- Merge: 30.11 and 30.12 collided in calendar.proto, the settings card, agent routes and CLAUDE.md; both kept, regenerated. Fix round: per-occurrence PARTSTAT carried into expanded instances, subscription state through Mutate, one eventMovable helper for drag handles. Full gate green on a quiet machine, including the four tests that failed under load for the worker. Browser: Alice invites Bob, Bob accepts from the card.
PATTERN: [store] A background worker that writes refresh state onto a user-editable record must use the same per-record Mutate as the user's edits, or each overwrites the other.
PATTERN: [calendar] Pull per-occurrence override state (PARTSTAT, status) into the expanded instance, so every filter sees it without reading ical_raw.
PATTERN: [security] An error shown to the user from a server-side fetch must not distinguish network failures (refused address, DNS, timeout); collapse them to one message or the field becomes an internal-network oracle.
PATTERN: [testing] A browser check after green tests still finds things: here an end-before-start event that the form has always accepted, now sent as an invitation.
- PR #143 CI: TestRunSetsInternalSecret failed once on CI (server not ready within its 5 s budget in a 280 s agent package run). Not a regression: the test takes 1.5-1.8 s on the branch against 1.7-2.0 s on main locally, and passed 3/3 locally and on the CI re-run. The 5 s budget is tight on a loaded runner; candidate for a longer wait if it recurs.

## 2026-11-02: Phase 30 batch 4 interrupted (30.5, 30.9, 30.14, 30.16)

- Workflow wf_ec361ff4-5a8: all four advisor plans completed; all four workers stopped part-way when the account hit its weekly usage limit. Nothing reviewed, nothing merged.
- Partial, untested work is left in .claude/worktrees/wf_ec361ff4-5a8-5 (30.5), -6 (30.14), -7 (30.9), -8 (30.16), each based on main 5ebebac. Do not merge it as is.
- Resume: rerun the workflow with resumeFromRunId wf_ec361ff4-5a8 (the advisor plans replay from cache; workers restart), or start the four tasks fresh. Remove the four worktrees and worktree-wf_ec361ff4* branches afterwards.

## 2026-11-02: Phase 30 batch 4 (30.5, 30.9, 30.14, 30.16)

- Resumed wf_ec361ff4-5a8 after the usage limit: the four advisor plans replayed from cache, the workers ran fresh from main.
- 30.5 US-005: grants start pending; FSM-side `accept` and `keep_state` so a revoke between read and write cannot be undone; /calendar/shares with Accept and Decline; invitation email from a worker off the request path in the recipient's locale; "Send the public link" for published calendars with visible status (htmx:responseError listener fills data-form-status).
- 30.9 US-009: REPLYs applied in the deliver stage after the copy is stored; From must equal the attendee and be verified (DMARC pass or authenticated send-as); per-occurrence REPLY updates the override; at most 100 overrides created by REPLYs.
- 30.14 US-019: maildocument to_me, sender_addr, list_name (guarded ALTER, backfilled by the rebuild); /mail/to-me, /mail/from-contacts, /mail/lists, /mail/lists/{id}; actions by real mailbox.
- 30.16 US-013: Task protobuf at /user/{id}/task/{guid}; Calendar.components (14); 403 with supported-calendar-component on a wrong component; Tasks calendar for new users and, via a one-time step, existing users (operator to confirm); event pickers and writes refuse tasks-only calendars.
- One conflict (agent struct fields). Full gate green; browser checked the mail views and the public-link status messages.
PATTERN: [ui] htmx 2 does not swap 4xx/5xx bodies; a form that must show a server refusal needs a data-form-status target filled from htmx:responseError, and success answered with a fragment rather than HX-Refresh.
PATTERN: [calendar] A new component kind means auditing every place that lists or files into calendars (pickers, move, import, iMIP), not only CalDAV.
PATTERN: [ops] A usage-limit interruption mid-workflow loses only the running agents: resume with resumeFromRunId and the same args, and completed plan reviews replay from cache.

## 2026-11-02: Phase 30 batch 5 (30.10, 30.15, 30.17, 30.18) and operator decisions

- 30.10 US-020: ScheduleHandler in Bongo's CalDAV wrapper (calendar-auto-schedule, inbox and outbox, principal properties moved from the 404 propstat); implicit scheduling as organiser (REQUEST/CANCEL through the US-007 core, SCHEDULE-STATUS best-effort second write) and attendee (REPLY, including a create that already carries the answer); schedule inbox /user/{id}/schedinbox/ capped at 500, not counted in usage; outbox answers free-busy only; foreign ORGANIZER 403.
- 30.15 US-012: Event.reminder_email (20) browser/email/both; leader worker; /user/{id}/remindersent/{guid}/{occurrence} written before the send; one due-reminder computation shared with SSE; reminder_minutes limited to the offered values.
- 30.17 US-014: /tasks (overdue first, completed filter), CSRF POSTs, COMPLETED/STATUS kept in ical_raw, tasks in the agenda; read-only tasks show no actions.
- 30.18 US-015: UserProfile kind/capacity/resource_type (12-14); resources refused on every login path like a wrong password; deliver-stage auto-answer from the resource's domain only, verified sender; bookings in the resource calendar; answers in the resource's locale.
- Merge: 30.10 and 30.18 both hooked the deliver stage (kept both calls) and each split the REPLY sender; merged into replyEvent + deliverReply with the send-as check inside deliverReply, sendReplyIn a thin wrapper. 30.17's templ fmt churn (380 lines for 19 real) was rebuilt from HEAD before export.
- Operator decisions 2026-11-02: no Tasks calendar for existing users (no users to migrate); the event form refuses an end not after the start; all-day events are busy in free/busy, transparent events are not (Event.transparent 21); the form has Show as Busy/Free, defaulting to Free for all-day and Busy for timed.
- Full gate green; browser: Show as follows all-day until chosen, end-before-start refused, a task created, completed and listed under Completed.
PATTERN: [merge] When two stories each refactor the same helper, merge onto one shape and put the security check (send-as) in the innermost function every caller passes through.
PATTERN: [templ] A worker running `templ fmt` reformats hundreds of unrelated lines; compare `git diff` with `git diff -w` before export and rebuild the file from HEAD plus the real hunks.
PATTERN: [calendar] A busy/free rule needs a structured field when expansion drops ical_raw (Event.transparent), or recurring instances lose it.
PATTERN: [product] Check what mainstream clients default to before stating it: Google and Outlook make all-day events free by default, which changed the form's default.

## 2026-11-02: Phase 30 batch 6 (30.19, 30.20), Phase 30 complete

- 30.19 US-016: CalendarHandler.agendaDays gathers own events (subscriptions included), read/write shares and due tasks, clamps days to [1, 30], writes nothing; task rows carry data-cal-id so the sidebar toggle applies.
- 30.20 US-017: /summary with four sections (unread to me, starred, invitations awaiting an answer, next 7 days), each at most 10 rows with its own empty and error state; start_page preference (UserPreferences 21, default summary) for / and every login path including recovery codes, which carry an allow-listed, translated warning; benchmark 10 ms/op with 10,000 INBOX messages.
- Merge: both stories extracted the agenda gathering; kept agendaDays and pointed the summary at it. Fix round: colour assertions scoped to the agenda item (the sidebar repeats the classes), localised fallbacks and dates. TestTOTPSetupAndLogin updated for the summary start page.
- Separately on main (PR #146): /.well-known/caldav and /carddav redirect every method (Apple sends PROPFIND first and got 405); docs/caldav-carddav.md.
PATTERN: [testing] A class or colour assertion over a whole page is vacuous when a sidebar or legend repeats it; scope to the element and mutate the producer once.
PATTERN: [security] A redirect parameter that a page renders is a reflection vector; allow-list its exact shape and re-render it from a translation key.
PATTERN: [dav] Register discovery redirects (/.well-known/caldav, /carddav) for every method: DAV clients lead with PROPFIND, and a GET-only route answers 405.

## 2026-11-03: v0.15 verification and Phase 31 batch A

- norman verify (adversarial, 41 agents): PASS 2, PARTIAL 17, FAIL 1 (US-013 manual client check unrecorded). 13 behaviour defects, test gaps, two doc gaps; report in prds/verification.md. Operator: fix all before the tag (Phase 31); US-004's scheduling assistant becomes availability in the event form; discovery fix ships with v0.15.0; Apple profile also sets up CalDAV/CardDAV; infra adds well-known redirects on the domain websites.
- Batch A (31.1-31.6) fixed defects 1-7, 10-12, each with a test red on main. Orchestrator: hideCardPart reuses attachmentURL; 31.13 added (invitation writes into a subscribed calendar via findKnown).
- Gate: TestIMAPFullRoundTrip failed once in the full make test-all (failure text not captured), then passed 4/4 alone and in a full integration rerun. The batch's only IMAP change is APPEND header fill, which this test does not use. Unexplained; watch for a recurrence and capture the output.
PATTERN: [verify] Tests that build forms with bare IDs hide the bugs of the real UI, which sends shared:{owner}:{cal} keys; use the key the template renders.
PATTERN: [gate] Keep the full output of a gate run (tee to a file); a filtered FAIL line without its message cannot be diagnosed after the fact.

## 2026-11-03: Phase 31 batch B (31.7-31.13), Phase 31 complete

- 31.7 resource conflicts expand the request with its overrides and EXDATEs (from 0, bookings listed from the first occurrence); one free/busy authorisation helper mayReadFreeBusy for the JSON lookup, the CalDAV outbox and the availability view.
- 31.8 an attendee answering over CalDAV as an address they cannot send as gets SCHEDULE-STATUS 3.8 on the ORGANIZER (5.1 on a lookup or delivery failure); the attendee cap counts only invitees the server schedules, the stored copy is bounded at 200, and the web form applies the same rule.
- 31.9 availability in the event form: per local attendee, Busy blocks for the day against the proposed time; refused and unknown addresses render identically; 20 attendees per request, rate-limited.
- 31.10 test gaps closed (production-router CSRF for share, unshare, invitation and /tasks; GC tick sweeps and SetResourceBookings wiring; card zone; VALARM over CalDAV; COUNTER/REFRESH; cap 49 to 50).
- 31.11 SECURITY.md covers the public feed route and the subscription SSRF guard; DAV doc corrected. 31.12 Apple profile adds CalDAV and CardDAV payloads. 31.13 invitations never write into a subscribed calendar (card read-only, storeInvited backstop).
- Merge: 31.7 and 31.9 each added a free/busy helper (kept mayReadFreeBusy, which refuses an empty caller); dropped an unrequested docscheck package that matched wrapped prose. Full gate green; browser: availability view shows own Busy blocks, a non-sharing local user and an external address render the same.
PATTERN: [security] A view that looks up people by address must render refused and unknown addresses identically, and must use the same authorisation helper as every other free/busy path.
PATTERN: [limits] A cap enforced where data is parsed cannot know who is exempt; parse with a hard bound, apply the business rule where the record is in hand, and grep for every other user of a constant before raising it.

## 2026-11-03: v0.15 invariant sweep

- Enumerated 61 v0.15 guarantees across sharing, recurrence and tasks, iTIP and scheduling, publish and subscribe, and mail (59 after dedup); broke each through go test -overlay against eefd2e9. 58 guarded. MM-1 (require-TLS domain refuses to continue in plaintext after an injected 454 to STARTTLS) was confirmed unguarded by the verifier; added TestRelayRequireTLSRefusedSTARTTLSNeverFallsBackToPlaintext (red under the break, with a no-policy control). Removed the last story numbers from production comments.
PATTERN: [security] A downgrade guard needs a test with a mock that offers the capability and then refuses it; mocks that never offer it exercise a different branch.
- PR #150 CI: TestSubmitDelivers/starttls (internal/sendmail) failed because the random hex Message-ID contained "bcc" and the test searched the whole message for that substring. No Bcc header leaked. The test now matches a Bcc header line (and dave's address); still red when Bcc stripping is disabled.
PATTERN: [testing] Do not search a message for a short substring when it carries random hex (Message-ID, boundaries); match the header line or a distinctive value.

## 2026-11-03: Phases 30 and 31 closed

- Phases 30 (20 tasks) and 31 (13 tasks) moved to TASKS-archive.md; the v0.15 PRD moved to prds/done/. Remaining before the v0.15.0 tag: the operator's manual client checks (CalDAV scheduling with Apple Calendar and Thunderbird; tasks with Apple Reminders, Thunderbird and DAVx5 with tasks.org; Apple account setup by discovery and by profile) and tag approval.

## 2026-11-03: v0.15.0 released; v0.15.1 imported as Phase 32
- v0.15.0 tagged at ba14689 and deployed to production by the infra session (image digest c06e4275...).
- The 58 v0.15 PRD 8.2 notes were triaged; four read-only reviewers checked group A against v0.15.0. Worse than noted: MKCALENDAR is 405 in go-webdav v0.7.0, Windows TZIDs give StartTime 0, missing CalDAV objects answer 500, ETags are double-quoted (If-Match always 412). Already fixed: user-zone week/day views, reminder_minutes bound.
- prd-calendar-fixes-v0.15.1.md (23 stories) imported as Phase 32 with the operator-approved defaults in its 8.1.

## 2026-11-03: Phase 32 batch 1 (32.1, 32.2, 32.4, 32.6, 32.9, 32.17, 32.21, 32.22)
- Eight tasks via the norman workflow (opus advisor, sonnet golang-pro workers in worktrees, review). 32.4 had one fix round (TZID=UTC written as Z; CLDR release 48 file checked in unmodified).
- Follow-up agent closed review test gaps: MKCALENDAR production wiring, CreateNew store test, CalDAV listing after leaving a share, replaceFollowing compensation. Deleted the near-vacuous TestPlanACLAcceptIgnoresWallClock (passed under a time.Now() mutant; TestACLAcceptExpiry catches it).
- Gate green: make test-all, make lint, gosec.
- PATTERN: testing - a wall-clock determinism test needs a command timestamp far from now; two calls 2ms apart prove nothing.
- PATTERN: caldav - go-webdav v0.7.0 decodes only displayname for extended MKCOL; intercept MKCOL on collection paths too.

## 2026-11-03: Phase 32 batch 2 (32.3, 32.7, 32.10, 32.11, 32.13, 32.14, 32.18, 32.20)
- Eight tasks via the norman workflow; worktrees were cut before batch 1 merged, applied with --3way (one conflict in caldav/schedule.go, both sides kept; duplicate CalendarHandler.clock removed).
- Follow-up agent fixed review findings: one store.EventEntirelyPast for web and CalDAV; organiserRevision uses icalevent.Sequence/SetSequence; repliedPartstats marked a key seen before validating it (a first unusable VEVENT hid a valid one) - fixed with a test; CalendarStore.Exists read-error test.
- Gate found: TestSchedulerOrganise pinned "a rename sends nothing" (reversed by US-010, test updated); gosec G115 in organiserRevision (icalevent.ClampSequence shared); integration tests showed calendar_id=default refused for a new user (32.3 regression) - "default" now resolves through EnsureDefault, unit test added and mutation-checked.
- Operator scoped in US-024 (CardDAV ETags) and US-025 (flash allow-list) as 32.24 and 32.25.
- Gate green: make test-all, make lint, gosec.
- PATTERN: testing - run the integration suite before trusting a resolver change; handler tests built on seeded calendars missed the new-user path.

## 2026-11-03: Phase 32 batch 3 (32.5, 32.8, 32.12, 32.15, 32.16, 32.19, 32.23, 32.24, 32.25)
- Nine tasks via the norman workflow; one conflict in calendar_templ.go (regenerated); 32.5 re-applied after it.
- Follow-up agent fixed review findings: spam-scan widget rendered in header views with a URL as the mailbox (removed there); bulk test in folder "view" checks the flag; resource REPLY RECURRENCE-ID test needed a non-UTC TZID to catch the mutant; calendar-delete refusals all check the grant survives; reminder all-day dates use local midnight; dead i18n keys removed; send-as lookup-error test.
- Gate: gofmt (carddav test) and a staticcheck QF1001 in a test, fixed; then make test-all, make lint, gosec green.
- CLAUDE.md header-views learning updated for /mail/view/... .
- Operator added US-026 (create a calendar in the web, at most 5 owned calendars on every create path) as 32.26.
- PATTERN: testing - a RECURRENCE-ID mutant can survive a UTC-only test because the value is copied verbatim; use a TZID case.
- PATTERN: merge - after resolving a *_templ.go conflict with "ours", run make generate and stage the result before anything else.

## 2026-11-03: Phase 32 batch 4 (32.26)
- US-026 via the norman workflow; the advisor corrected the brief (UpdateCalendar has no colour validation; create adds a strict #RRGGBB check).
- CreateNew holds a per-user lock (separate stripe array, user then GUID order) so concurrent creates cannot pass the 5-calendar cap together.
- Follow-up agent: subscribe errors translated (the new status area made them visible), sidebar and CalDAV listing asserted, limit message interpolates the constant, stale 20-subscription comments fixed.
- Gate green: make test-all, make lint, gosec. All 26 Phase 32 tasks done.
- PATTERN: ui - giving a form a data-form-status area makes its error bodies user-visible; translate them in the same change.

## 2026-11-03: v0.15.1 verification and Phase 33
- norman verify (adversarial, 53 agents) on ba7a047: PASS 13, PARTIAL 13, FAIL 0. Five behaviour defects (web-event ETag, all-day past slack, silent delete refusal, encoded comma names, stale CalDAV guide) and test gaps; report in prds/verification.md.
- Operator: fix all before the tag. Phase 33, eight tasks via the norman workflow; no merge conflicts. The docs task was rejected by the workflow's no-test rule and reviewed and accepted by the orchestrator. French delete strings aligned to "calendrier".
- Gate green: make test-all, make lint, gosec.
- PATTERN: workflow - a docs-only task cannot satisfy the tests-first evidence rule; review its diff by hand rather than re-running it.
- PATTERN: caldav - an ETag computed from a synthesised object must not include anything stamped with time.Now (DTSTAMP); stamp with the record's modification time.

## 2026-11-04: v0.15.1 released; Phases 32 and 33 closed
- v0.15.1 tagged at dacb283 after green main CI; release binaries and image published (manifest list sha256:669cdad9...); deploy handoff sent to InfraWork.
- Phases 32 (26 tasks) and 33 (8 tasks) archived; the v0.15.1 PRD moved to prds/done/.
- Next: bongo-project.org refresh (separate repo, branch site-refresh-2026, local preview before any push); the operator's client checks after the v0.15.1 deploy.

## 2026-11-04: Phase 34 (v0.15.2) implemented

All six stories merged on norman/phase-34-ui-fixes. Workflow wf_8ba74fa9-b26 stopped when the session closed; 34.5 was finished and reviewed by hand. Review fixes applied.

PATTERN: tooling - use root-level `templ generate`; `-path` rewrites the FileName header in every *_templ.go.
PATTERN: testing - integration tests that compare rendered times must use the user's zone (UTC by default), not the host's; CI hides this.

## 2026-11-05: Phase 36 batch 1 (36.1, 36.2) implemented

Workflow wf_866bdf9d-62b, review MINOR with 11 of 11 mutants killed. `LocalAuth.AuthenticateProtocol` is the only method that accepts app passwords and costs one bcrypt comparison on every branch. last_used_at is a conditional FSM command so it cannot resurrect a revoked record. Follow-ups are in PRD section 8.2. For 36.3: Revoke returns ErrInvalidAppPasswordID for a malformed id, and US-004 needs the handler to answer that the same as success. Paused here at the user's request; next batch is 36.3 + 36.8.

PATTERN: security - a read-modify-write Put from a login path can undo a revoke's Delete; make such writes conditional in the FSM.

## 2026-11-05: Phase 36 batch 2 (36.3, 36.8) implemented

Workflow wf_f60aef0c-fef, review MINOR. Security page card (create, list, revoke) and admin Revoke all. Advisor added two requirements: hx-history="false" on the reveal, and no create for a session held by the 2FA policy (PRD decision 9, awaiting the operator). Review fixes applied by hand: status row layout, hyphen wrapping for the one-time password, `count` in the failure log, B's credential verified with bcrypt, banner assertion.

PATTERN: tooling - workflow worktrees start at main; a stacked batch must `git merge --ff-only` the phase branch first.
PATTERN: security - htmx history writes pages to localStorage; no-store does not stop it. Use hx-history="false" on a page that shows a secret.
PATTERN: ui - HX-Redirect on a 303 is never seen, because XHR follows the redirect; return 200 with HX-Redirect for htmx.

## 2026-11-05: Phase 36 batch 3 (36.4, 36.7, 36.9) implemented

Workflow wf_9a6e4454-6b2, first review REJECT, one fix round, then MINOR with 17 of 17 mutants killed. Re-authentication and the cap of 10 sit on the one create path (`createCredential`, `AppPasswords.Create`). Change password has the revoke box. Add a device has Other, with settings from `ClientSettings`, which the autoconfig documents also use. The switch is `require_app_passwords`, enforced in `AuthenticateProtocol` with 2FA on. Decisions 13 to 18 are in the PRD. My review change: the "add your devices again" banner is a warning, not a success.

PATTERN: security - anything that changes the session epoch must reissue the calling device's cookie, or a multi-step flow signs its own user out at the next click.
PATTERN: ui - flashes on the Security page need a level; `flashLevel` maps the key to error, warning or success.

## 2026-11-06: Phase 36 batch 4 (36.5) implemented

Workflow wf_a9ffee53-884, review MINOR. Add a device has an Apple choice that downloads a personal profile from `buildAppleProfile`, which also builds the public profile (goldens from the pre-refactor code are byte-identical). US-006's device check is the operator's, and POST on iOS Safari is unproven until then. My review changes: Apple listed first, stale banner and setup hint removed on submit, throttle message and held Apple session tested. TestRevokeAll failed 9 of 40 runs: the test applier was not serial, so a touch could bring back a deleted record. The real FSM applies serially. Fixed by giving the applier a mutex; 60 of 60 runs pass.

PATTERN: testing - a test applier that stands in for the FSM must serialise applies, or conditional commands race in ways production cannot.
PATTERN: testing - a refusal test should assert the user-visible message as well as status and headers.

## 2026-11-06: Phase 36 batch 5 (36.6) implemented

Workflow wf_436dc512-981, review MINOR, 21 worker mutants killed. The QR link is `/device-link/{user}/{token}` on the root router, with its own throttle. The token's hash keys `/user/{id}/devicelink/{hash}`, and the conditional `/__apppassword_ticket__/` command spends a link once. Redemption re-checks standing, epoch, the 2FA policy and the cap before consuming, and every refusal is one fixed 404. RevokeAll deletes pending links because it does not move the epoch. My review changes: the handler test that could not fail is replaced by an integration test of the real route, RevokeAll wiring is tested on a real agent (both mutants red), the epoch comment is corrected, `IsValidHash` replaces a copy, and the used state no longer claims the profile arrived.

PATTERN: testing - a test on the test's own router proves nothing about production wiring; use the real agent for route registration, throttles and setter wiring.
PATTERN: cluster - a conditional FSM command that the caller must learn the result of returns a sentinel through ApplyCommand and logs no error for it.

## 2026-11-06: Phase 36 verification and batch 6 (36.10 to 36.12)

`norman verify` (wf_7f7f4b20-658, adversarial): no FAIL, most PARTIALs were test gaps. Operator scoped in ending sessions on revoke, the docs and UI items and every test gap; the guess limit reset and swapped-fields log line went to 8.2 (decision 21). Workflow wf_1407d242-419, review MINOR on all three. `AuthenticateProtocol` returns the app password lookup ID and `AccountState` checks the record. Device checks run on production (decision 22, row 36.13). Report in verification.md. My review changes: sendmail docs, CLAUDE.md mixed-version note, the intro string in the 2FA control.

PATTERN: security - a Limiter.Succeed on any credential forgives failures of a different credential; ask which secret a success actually proved.
PATTERN: testing - a negative field name (AppPasswordRevoked) keeps the zero value of a state struct live, so fakes need no change; changing the method signature makes every override fail to compile instead of silently bypassing it.

## 2026-11-07: Phase 36 task 36.14

Asked about the tag, the operator reversed decision 21: both findings fixed first (decision 23). Done by hand, tests first; every new test was red on the merged code. Callers skip `Succeed` when the login used an app password. `auth.LogUsername` guards every protocol user name in logs, with a trim for pasted line endings. Mutants on each throttled line and the trim went red.

## 2026-11-07: load test imported

- Load test PRD imported as Phase 37 (16 tasks), release v0.15.4, ahead of v0.16. The tool, server metrics and local dry run need no budget; 37.14 onward need the rented machines. Open question 5 (bulk loader) is 37.11, for the operator to confirm.

## 2026-11-07: Phase 37 batch 1 (37.1, 37.7, 37.10)

- Workflow: advisor plan, sonnet golang-pro worker in a worktree, advisor review. All three DONE, review MINOR. Merged with git apply --3way, no conflicts. Full gate passed: make test-all (integration 478s), lint 0 issues, gosec clean, vet on scripts/loadgen.
- 37.1: scripts/loadgen with `check`. Empty items in --target-allow are refused, not dropped. IP-literal targets skip the production check (no production IP list), as does a name resolving to a production IP; documented. Underscores are accepted in host names. TestCommandsTableHoldsOnlyKnown checks only that `check` exists.
- 37.7: search manager maxOpen (128) left fixed; candidate for its own key and metrics. QueueDepth is set only by the leader's worker. The backlog gauge race went to 37.9. The cluster metrics test asserts absolute values on a global gauge; safe while no cluster test is parallel.
- 37.10: pprof mounted outside the HMAC group on the loopback control router, because go tool pprof cannot sign requests. The DefaultServeMux test skips the peer and redirect servers in dev, where they are nil.
- PATTERN: [tests] golangci-lint excludes scripts/, so loadgen tasks must run go vet and gosec on it by hand.
- PATTERN: [tests] A mutant that adds a route before r.Use makes chi panic, so it goes red for the wrong reason; place route mutants where the real mount is.

## 2026-11-07: Phase 37 batch 2 (37.2, 37.3, 37.8)

- All three DONE, review MINOR. Merge conflict in scripts/loadgen/config.go (both added a Config field and a flag hook): kept both. Orchestrator change after merge: seed's default folder mix is INBOX only, because SMTP delivers only to INBOX and the old default (70/20/10) delivered 70% of N x M; two tests given explicit mixes. Full gate passed (integration 493s, lint 0, gosec clean).
- 37.2: blob dedup applies only to attachment parts of at least storage.attachment_dedup_min_size (32 KB), so the repeat share is built from large attachments. Bongo does not dedupe by Message-ID, so a kill -9 between 250 and the state fsync can resend up to `concurrency` messages. The leak test captures only the injected writers. A second Ctrl-C does not stop a send in backoff.
- 37.3: flags are prefixed --smtp-* because all subcommands share one FlagSet. busy counts message building as well as sending, so slow generator work can read as pool exhaustion. Exit 3 covers both an invalid run and a server that could not keep up; moved to 37.6. The drift test margin is thin (a sleep-after-send mutant failed by 7.5% against 5%).
- 37.8: AppliedIndex in raft v1.8 advances when a batch is dispatched to the FSM, so commit lag is not FSM completion. The Raft log shares the Pebble WAL, so one fsync histogram covers both. db.Metrics() takes Pebble's mutex per scrape. Raft index source is not cleared on NewAgent error paths (harmless).
- PATTERN: [loadgen] All subcommands share one FlagSet, so each subcommand prefixes its flags.
- PATTERN: [loadgen] The control listener is loopback only; the generator reaches it through an SSH tunnel and signs with the session secret, read from the environment or a 0600 file, never a flag.

## 2026-11-07: Phase 37 batch 3 (37.4, 37.5, 37.9)

- All three DONE, review MINOR. Conflicts in scripts/loadgen/config.go (three Config fields) and smtp_summary.go (both generalised writeSummaryFile to take any): resolved. Orchestrator fix after merge: DAV object paths assumed a trailing slash on the collection; davObjectPath added with a test that fails on concatenation. Full gate passed.
- 37.4: go-smtp answers 452 past MaxRecipients, so a sink limit below the server's fan-out makes the server queue and retry. No periodic summary flush (SIGKILL loses the run), no connection cap. egress-check covers TCP 25 only; the runbook must say HTTPS and DNS are not checked.
- 37.5: worker wrote code and tests together, not tests first; 15 mutants all killed. 'plain' IMAP TLS mode sends LOGIN in clear (opt-in, dev only). imapBound has a cosmetic timer race. DAV timing tests use wall-clock windows; a CI flake risk.
- 37.9: unknown IMAP commands never reach the backend (go-imap answers them), so IMAP labels are constants and no IMAP 'other' test exists. Three copies of a histogram-count test helper (use obstest.HistogramCount). Snapshot checkpoint phase is observed even on failure. TestIndexBacklogGaugeTracksQueue asserts absolute values on a global.
- PATTERN: [loadgen] Parallel loadgen tasks all touch config.go's Config struct and smtp_summary.go; expect a one-line conflict per batch.

## 2026-11-07: Phase 37 batch 4 (37.6, 37.11)

- 37.6 plan REVISE (applied): register the Prometheus process collector on the server, since process_cpu_seconds_total, process_resident_memory_bytes and process_open_fds were not exported; the Bongo config is recorded as a SHA-256 only; disk growth means bongo_blob_bytes and bongo_blobs (no Pebble size metric yet). TestProcessMetricsExported skips off Linux; ran it in a golang:1.27.3 container, PASS.
- 37.11 plan PROCEED with clarifications: the restart proof must use a server-role node (dev uses an in-memory snapshot store and a new temp dir); APPEND does not StoreSplit, so the loader mirrors each path; trace headers are excluded from size comparison.
- Startup finding: Raft log and stable store share Pebble under `_raft/`; in the server role NewRaft restores the latest file snapshot and FSM.Restore deletes all `/` keys before reloading, so direct writes after a snapshot are lost. The loader loads a fresh directory through FSM.Apply with index 0 (applied_index never written) and refuses a directory with Raft state.
- Merge conflict in config.go (Report and Bulk fields): kept both. First gate failed: TestBulkLoadWritesPlan counted 'fsm: derived index update was slow' timing warnings under load. Orchestrator fix: timing warnings ("... was slow") counted apart, first five warning messages kept without attributes; handler test mutation-checked; 16 stressed runs passed. Second gate passed.
- Reviews MINOR. Added 37.17 (loader speed: about 25 msgs/s end to end on this Mac, below the 200 msgs/s SMTP route it should beat; check compares no SQLite rows) and 37.18 (report-compare counts bookkeeping fields so exit 5 nearly always fires; fsync +Inf bucket; probe NOOP overcount; sample truncates; clients exit 4 for config failures). 37.12 now needs both.
- PATTERN: [tests] A test that asserts "no warnings logged" must separate timing warnings from fallback warnings, or it fails on a loaded CI machine.
- PATTERN: [tests] Linux-only tests can be run locally with `docker run --rm -v "$PWD":/src -w /src golang:<go.mod version> go test -run X ./pkg/`.

## 2026-11-07: Phase 37 batch 5 (37.17 partial, 37.18)

- 37.18 DONE, review MINOR. 37.17 BLOCKED on a question, check fixes done and merged. Full gate passed.
- 37.17 profile (8 users x 300, 8 workers, M3 Max, execution trace with -pprof=syscall): load 85 msgs/s, drain 38 s, 36 msgs/s end to end. Pebble syncs 1.6% of blocked syscall time, so the advised no-sync vfs wrapper was not built. Bleve 48% of CPU (Scorch merger) and 35% of blocked syscalls; with the search manager removed (temporary A/B) 552 msgs/s end to end. More workers raise the load rate but not the drain. rebuildDerivedIndexes runs only from FSM.Restore, so skip-and-rebuild is not available. Operator approved a loader-only batched Bleve write (decision 9).
- 37.18: TestProbeNeverCallsAnIdleAnnouncedMessageANoopFind catches the old bug in only 2 of 10 -race runs; the fix is right but the test is a weak guard. Exit codes 0 to 6 documented in main.go; 6 is clients configuration failure. Two follow-ups to PRD 8.2 (validity mismatch warning; smtp and probe configuration-failure exit codes).
- PATTERN: [profiling] CPU and block profiles miss time blocked in syscalls such as fsync; use go test -trace and go tool trace -pprof=syscall, then confirm with an A/B run.
- PATTERN: [loadtest] Per-message Bleve indexing dominates write cost; expect it to be a server limit in the load test.

## 2026-11-07: Phase 37 batch 6 (37.17)

- 37.17 DONE, review MINOR. No FSM change: cluster.FSM.SetSearchManager takes the SearchIndexer interface, so each loader shard gets a store.MailBatcher (flush at 256 docs or 8 MB, on user change, before a delete; profile writes pass through; first flush error sticky). newMailDocument is shared by both paths. Index creation unchanged (bleve.New, empty config), pinned by an index_meta.json test; no Scorch tuning, never unsafe_batch.
- Rates (M3 Max, darwin F_FULLFSYNC, 8 workers): 8x300 85/s load, 38 s drain, 36/s end to end before; 419/s load, 1.8 s drain, about 319/s after. 32x300 about 343/s end to end. About 3.5 days for 100 million messages.
- Orchestrator additions after review: TestBulkLoadFillsGAL (the IndexProfile pass-through had no test; a return-nil mutant passed everything). The GAL is searched by analysed-token prefix, so the test queries the local part; the first version queried the full address and failed for that reason. --bulk-workers capped at 128 (search manager maxOpen) with a refusal case. Both mutation-checked.
- Logged: race-mode rate floor (15/s) is below per-message indexing under race (27.5/s); date term counts compared as sets and term dictionaries skipped for the user with a delete (unmerged segments). go test -trace was not run.
- Gate: first run failed on TestRunWithPeersOpensPeerListener (port taken between pick and bind, unrelated); passed alone three times; rerun passed. Flake added to PRD 8.2.
- PATTERN: [search] GAL queries are prefix queries over analysed tokens; query the local part or a name, never a full address.

## 2026-11-07: Phase 37 batch 7 (37.19, 37.20)

- Both DONE, review MINOR. 37.19 plan REVISE (applied): a separate --clients-pop3-tls flag, because the IMAP auto mode keys on IMAP ports. Conflicts in clients.go (runner fields: pool and the POP3 total) and clients_summary.go (SourceAddrs and POP3 fields): kept both. Confirmed POP3 dials through the clients runner's guardedDial(cfg, dialFor(cfg)). Full gate passed.
- TestDialFromSpreadsOverTwoLoopbackAddresses skips unless 127.0.0.2 is assigned, which it is not by default on macOS or in a Linux container; ran it in golang:1.27.3 with --cap-add NET_ADMIN and `ip addr add 127.0.0.2/8 dev lo`: PASS (5 and 5).
- Logged: source_addrs on the clients and probe summaries and the Markdown line are untested; production uses dialFor(cfg) while many tests use defaultDial(); seed and sample record no per-address counts; the clients Note always mentions POP3; stdout summary shows only IDLE figures; a failed POP3 auto probe is not cached; clientStats.totals() and clientsSummary.totals() disagree on connect ops (only the latter drives the exit code).
- PATTERN: [tests] A test that skips unless the machine has extra configuration may never run anywhere; run it once in a container with the configuration, and say so.

## 2026-11-07: Phase 37 batch 8 (37.12)

- 37.12 plan REVISE (applied): no hosted-domain config key exists; the leader hosts the registered domain of smtp.hostname (ensureConfiguredDomain), so mail.bongo.test hosts bongo.test; smtp.limits.messages_per_minute defaults to 60 per source IP and caps a ramp at 1 msg/s per address, so the test config sets 0; TestDeployHostsRefused would have demanded mail.bongo.test be refused, fixed by skipping RFC 6761 reserved names (not by adding bongo.test to the production list, which would refuse the test domain).
- First review REJECT: the soak smtp command had a stray mid-line `\ `, which loadgen refuses as a positional argument; the doc flag check missed it. Fixed, and the check now fails on a backslash inside a command line (mutation-checked). Re-review MINOR.
- Orchestrator fixes at merge: quoted the IPv6 probe addresses (zsh globbing); section 10 now says the config is kept as its hash and the secret lives in an environment file; clients --help said IMAP connection limits are reloadable, but diff.go and config-reload.md class them RESTART. Full gate passed.
- To confirm in 37.13: IMAP and POP3 read cluster.tls, so the self-signed certificate also turns on single-node Raft TLS.

## 2026-11-07: Phase 37 batch 9 (37.13 dry run)

- 37.13 plan REVISE (applied): no GC interval key exists (orphanGCInterval is a 15-minute constant), so the run lasted past the first tick; loadgen makes no outbound mail, so queue and sink metrics cannot move; set every listener port explicitly.
- Ran on loopback, ports 47000-48999, scratch under /private/tmp, ClamAV off (no clamd). Four nodes started and stopped by PID; scratch removed. Worker review MINOR. Results in docs/design/load-test-dry-run.md.
- Fixed with tests: storage.blob_gc unset in deploy/loadtest.example.hcl; DAV discovery 404 on PROPFIND /caldav (go-webdav trims the slash; the fake hid it); Go runtime collector not registered. Runbook: blob metrics move only on the GC tick, write stalls 0 is normal, backlog gauge caps at 4096, probe "lost" means not seen within the timeout, bulk needs absolute paths, 512 MB compose memory limit, moved-directory procedure.
- Observed: 6 INFO lines and about 1,340 bytes per accepted message; SMTP accepted 75/s but the pipeline stored about 22/s, 11,000 queued, probe delay 48 s, search lag 26 s; RSS 3.2 GB after 22,000 messages against 150 MB fresh. Moved directory: 20 s start, all data and search intact, stored Raft address unchanged. Seven follow-ups to PRD 8.2.
- The main checkout had live uncommitted UI edits from someone else (templates, CSS, JS, i18n, prds/research/prd-ui-unification-v0.16.md) while this batch merged. Staged and committed by explicit path only, and ran the gate in a clean worktree.
- PATTERN: [tests] A fake that accepts what the real server refuses hides integration bugs; the dry run against the real server is what found the DAV discovery failure.
- PATTERN: [git] When the main checkout has someone else's unstaged edits, stage by explicit path, commit the index only, and run the gate in a separate worktree at the commit.


## 2026-11-14: Import of the v0.16 sharing and contacts PRD

- PRD moved to prds/backlog/. Phase 39 (v0.16.0, US-001 to US-010, 17 rows), Phase 40 (v0.16.1, US-011 to US-015, 6 rows), Phase 41 (v0.17, US-016, 1 row), following the release split in decision 15.
- 39.1 (US-003) recorded DONE from PR #213; its remaining LSUB SelectRecursiveMatch case moved into 39.3.
- BLOCKED on the operator: 39.17 (open question 6 and shared-inbox member storage) and 41.1 (open question 7, plus its own security review).

## 2026-11-15: Phase 39 batch 1 (39.2, 39.3, 39.7)

- Workflow: advisor plan, worker in its own worktree (golang-pro, tests first), advisor review. 39.3 plan REVISE (applied in the worker brief): no Raft or key change needed. All three reviews MINOR.
- Merged as patches onto feat/v016-batch1; one CLAUDE.md conflict (synthetic-prefix list and guardrails), both sides kept.
- Orchestrator fixes at merge: gofmt on user_usage_test.go (make fmt-check would have failed); leader drops invalid user ids before building the usage command, so one stray key cannot block every user's figure (test added; the FSM backstop test now builds its bad payloads by hand); namespace prefixes also refuse leading or trailing white space, `*`, `%`, `"`, `\` and control characters (table cases added).
- go.mod requires go 1.27.4, so the config.md lint line now names go1.27.4.
- Review follow-ups to PRD 8.2: child folders do not follow a rename; CreateMailbox PUT race can orphan a lookup key; DeleteUser can race a usage pass; admin usage test uses its own router; no web folder form exists.
- PATTERN: [store] A composite command that refuses the whole batch over one bad entry lets one bad record block every user; filter on the leader and keep the FSM refusal as the backstop.
- PATTERN: [store] Prefix-list-then-delete user removal can race leader-written keys; a profile check inside the FSM covers only keys present when the list was taken.
- PATTERN: [workflow] Run gofmt -l on a worker's untracked files before trusting its DONE; a worker's test-all can pass before a late edit.

## 2026-11-15: Phase 39 batch 2 (39.4, 39.8, 39.9)

- Advisor plans: 39.4 and 39.8 REVISE (applied in the worker briefs: keep the JSON grantee bare so a v0.15 node and log replay write the same calendar keys; fill STATUS DELETED, DELETED-STORAGE and SIZE because advertising QUOTA=RES-STORAGE makes the library dereference them). All three reviews MINOR. Patches applied with no conflicts.
- Orchestrator fixes at merge: admin RemoveAddress refused a group's address only for kind primary, so it could delete a group's record and free the address (409 and test added); a group cannot list its own id as member or owner (the nesting check reads a key that does not exist yet); duplicate SessionQuota assertion removed; misleading test comment fixed; CLAUDE.md notes that user deletion sends /__group__/remove_user to every node. acl.pb.go regenerated with protoc-gen-go v1.36.11: identical to the hand edit.
- Follow-ups to PRD 8.2: mailboxGone duplicates MailboxNameByID; STATUS SIZE test and corrupt-record logging; other address writers stay check-then-act; no sweep for stale group member ids.
- PATTERN: [review] When a new record kind is added to a shared key space, audit the writers as well as the readers; the admin remove-address path deleted any kind except primary.
- PATTERN: [store] A compare-and-set that checks "does this id exist" cannot catch a self-reference on create; check the payload against its own id.

## 2026-11-15: Phase 39 batch 3 (39.5, 39.6, 39.10)

- All three plans PROCEED, all three reviews MINOR. Patches applied with no conflicts; shares_templ.go and calendar_templ.go generated with templ v0.3.1001.
- One fixer agent on the merged branch, eight items, each with a test checked against the code without the fix (go test -overlay): direct SMTP recipients are no longer de-duplicated (the worker's user-id de-duplication had collapsed bob@ and bob+lists@, losing subaddress routing and per-RCPT DSN); a group whose members are all over quota is refused on web compose (507) and listed as not reached for generated mail; the web fan-out charge moved after the spool, rate and recipient-budget checks; a Warn when the MX loop check cannot parse the header; DeleteMailbox skips the revoke when a rename moved the id (answers not found); IMAP DELETE test for the revoke-failure sentinel; the shares page no longer prints "Address book" twice; store.ValidMailboxID exported and shared.
- Follow-ups to PRD 8.2: share log component name; /shares unauthenticated and DeleteUser cascade wiring tests; group member liveness checked twice.
- PATTERN: [review] A de-duplication added for a new path (group members) must not change the old path (direct recipients); test the old behaviour explicitly, including subaddresses and DSN parameters.
- PATTERN: [store] Read-then-act on a name can act on a renamed object; re-resolve by the stable id before acting on what the read found.

## 2026-11-15: Phase 39 batch 4 (39.11, 39.12, 39.13)

- Advisor plans: 39.11 and 39.12 PROCEED, 39.13 REVISE (applied in the worker brief: COPY and MOVE only within one owner, CLOSE without `e` succeeds, NO [NOPERM] only for a holder of `l`, a folder created with `k` inherits the parent's grants). All three reviews MINOR.
- Patches: 39.11 and 39.12 conflicted in CLAUDE.md, docs/groups.md and compose_groups.go (both sides kept); 39.13 applied cleanly on top.
- Orchestrator fix at merge: IMAP's MailboxRights read only the user's own grant, as 39.13 was built in parallel with group grantees; it now delegates to EffectiveGrant.
- One fixer agent for the review items: APPEND to a shared folder masks flags by right, CLOSE succeeds after a revoke, a `k` CREATE copies only accepted grants, group mailbox grant tests (store and IMAP), the vacuous posting-policy From test, compose refusal log names the group, docs on generated mail, CLAUDE.md states the accepted group-grant design plainly.
- Follow-ups to PRD 8.2: UID EXPUNGE ignores its UID set (pre-existing); IMAP shared-folder edges; ListGrantsHeld cost and shares-page hints; generated mail to a restricted group.
- PATTERN: [workflow] Tasks built in parallel against a single resolver hook (MailboxRights awaiting EffectiveGrant) must be joined at merge; grep for the "later task widens this" note in every worker report.
- PATTERN: [review] A refusal test that asserts only "not success" passes when an earlier unrelated check refuses; assert the specific refusal text.
- PATTERN: [imap] RFC 4314 ignores flags the user may not set on APPEND; a rights check on STORE alone leaves APPEND as a bypass.

## 2026-11-15: Phase 39 batch 5 (39.14, 39.15) and 40.2

- All three plans PROCEED, all three reviews MINOR. Patches applied; one CLAUDE.md conflict (the IMAP shared-folders note edited by both IMAP tasks), both edits kept.
- Workers could not finish make test-all: three suites in parallel timed out on the shared machine (agent, web/handlers, scripts/loadgen). The orchestrator runs the full gate alone after the merge.
- One fixer agent for the review items: shared keyword write failure fails STORE, fixed NO text for transfer refusals, cloned MailMeta drops source folder references, one group-shareability helper for web and IMAP, granted_by rewrite on delegate change documented, real-path SETACL tests through the agent, Bleve autocomplete test for a non-default book, web book delete retry test and visible error, CLAUDE.md note on the CardDAV user segment.
- Follow-ups to PRD 8.2: transfer guid-to-uid mapping cost and partial-chunk answer; CardDAV double read and English fallback names; release note for the CardDAV path check.
- PATTERN: [workflow] Three workers running make test-all at once time out on one machine; tell workers to run their packages narrowly and leave the full gate to the orchestrator.
- PATTERN: [review] Tests against a hand-written fake of a shared helper drift silently; keep at least one test through the real wiring for each behaviour the fake copies.

## 2026-11-21: 39.16 folder sharing in the web UI

- Workflow: advisor plan PROCEED, golang-pro worker (tests first), advisor review MINOR.
- Design: shared folders get their own route tree, `/shared/mail/{owner id}/{folder id}`, with one per-request resolver (`resolveSharedFolder`: owner via PrimaryAddressOf, rights via MailboxRights, name via MailboxNameByID; one 404 before `l`, 403 after). Own-folder handlers are untouched, so no own path converts into a shared one. Owner side is `/settings/folders` (share with presets Read lrs, Write lrswite, Full lrswipkxte, Can share +a; revoke; state pending/accepted/expired). The share limiter is the calendar handler's instance, so web calendar, web folder and IMAP SETACL share one budget.
- Orchestrator fixes after review: share and revoke forms post through htmx into a data-form-status area with translated refusals (they were bare text/plain pages); preset help corrected (Write adds messages) and shown once per page; the exclusion test now has an owner baseline for Starred, To me and the lists overview; the bulk check asserts no 5xx.
- Found in the browser, not by tests: the shared list rows had no first grid column (the bulk checkbox), so the body sat in the 24px star column and showed one clipped word. Added a placeholder slot, the attachment icon and the preview line.
- Follow-ups to PRD 8.2: reply, forward, move, copy, archive, spam, tags, bulk, thread view, iMIP answer, delegate sharing in the web, live SSE for shared folders. The /shares page still sits in the calendar layout with "Back to Calendar", odd for a folder invitation.
- PATTERN: [ui] A new list that reuses a CSS grid row class must fill every grid column, or the content lands in the wrong track; check new pages in a browser, since handler tests only assert the HTML.
- PATTERN: [web] Give a shared resource its own route tree with one resolver rather than threading an owner through existing handlers; the existing handlers stay session-user-only by construction.

## 2026-11-22 — 39.17 shared inboxes (US-010)
- Advisor plan, worker (tests first), advisor review MINOR with mutation runs (6 of 7 guards caught; the shared Sent dedupe gap got a test).
- Kind `shared`: CheckStanding refuses any non-empty kind; ResetPassword refuses any non-person kind; created by `auth.CreateShared` with an unusable hash. Members in `UserProfile.shared_members` (field 16), same domain only, cap 50. Grants: accepted `lrswite` per folder, synced strictly (revokes non-members); GrantOrphaned treats a non-member grant on a shared owner as orphaned. No new key or command; upgrade every node first.
- Review fix: membership first widened "own address" too (reply-all dropped support@, invitations to it not sent, vacation). Split into CanSendAs (authorisation) and CanSendAsOwn (identity).
- PATTERN: [auth] When one predicate serves both "may send as X" and "is X me?", split them; delegation widens only the authorisation rule.
- PATTERN: [testing] Add an optional capability interface with a safe fallback rather than widening an interface many test fakes implement.
- PATTERN: [testing] Running web/handlers and agent packages together can exceed go test's 10m default; use -timeout 30m.
- PATTERN: [proto] Regenerate with protoc-gen-go v1.36.12 explicitly; the one in ~/go/bin is the old golang/protobuf generator.

## 2026-11-22 — Bcc fix (PR #230) and 40.1 contact groups (US-011)
- The 40.1 plan found web compose never read Bcc (recipients silently got nothing). Fixed first as its own PR: Bcc goes through every send guard, delivered copies never carry it, Sent and drafts keep it, fingerprint includes it.
- 40.1: advisor plan, worker (tests first, browser check), advisor review MINOR (5 mutations, 4 caught; name-injection test added), fixes applied.
- Fixed a date-dependent test from 39.16: TestSharedSidebar created a pending grant at the env's fixed 2026-10-23 clock while the page render reads the real clock, so it expired after 30 days.
- PATTERN: [testing] A test that seeds time-limited state at a fixed clock must also check it at that clock; when the code under test reads time.Now(), seed with time.Now() too, or the test fails once the TTL passes.
- PATTERN: [data] Keep vcard_raw as the source of truth and derive quick fields in ContactStore.Create/Update, with a read fallback, so CardDAV, import, web and older-node writes need no migration.
- PATTERN: [web] Expand a recipient group in the browser into ordinary addresses, so every send-time guard applies unchanged.
- PATTERN: [web] Opt in with a query flag when a shared JSON endpoint serves several callers.
- PATTERN: [ui] For a suggestion list under an input, put x-data on a wrapper and use @mousedown.prevent on options so the input's blur handlers do not fire first.
- PATTERN: [mail] Add a sender-only header (Bcc) to the sender's copies by inserting into the delivered raw; never build with it and strip.
- PATTERN: [env] 127.0.0.1:8080 is Docker on this machine; reach a dev server via the LAN IP.

## 2026-11-22 — 40.3 part (a): address-book sharing, store and CardDAV
- Advisor plan (operator took every default: default book not shareable, read-only web view for grantees, no shared contact groups in compose, CardDAV DELETE of a shared book 403, autocomplete 20 books / 10 hits, disabled owner's book stays reachable). Split into (a) store + CardDAV and (b) web.
- Worker (10 guards mutation-checked), advisor review PASS with minor fixes (owner-via-group no-oracle row added; verified by overlay mutation).
- Gate: TestSharesPageListsEveryKind granted on a book that never existed; ListGrantsHeld now drops grants on deleted books, so the fixture seeds the book. TestPruneLegacyCalendarShares_LeaderRunsAtStartup failed once under load (worker tests running concurrently) and passed alone.
- PATTERN: [testing] A new existence guard in a shared lister breaks fixtures that grant on resources that were never created; grep every package's tests for the kind, not just the packages the worker ran.
- PATTERN: [dav] Resolve a DAV path into a target struct (key owner, id, segment, level) so every read, write and quota check uses the owner's keyspace; build shared-path 404s fresh, never wrapping a store not-found that a caller maps to 409.
- 40.3 part (b): web owner sharing page, /shares naming, read-only grantee view, sidebar, shared books in GALSearch. Worker mutation-checked 11 guards, advisor 7 more (all killed); review MINOR (nil-books row, sidebar active key, separate unshare/unavailable messages) fixed.
- Found unrelated edits in the working tree made outside this session (bongo.dev→example.net in scripts and tests, prd-admin-enterprise replaced by prd-administration-v0.17, small PRD edits); left untouched and kept out of the 40.3 commit.
- PATTERN: [git] Commit by explicit paths when the working tree may hold someone else's edits; never `git add -A` after a review flags foreign changes.
- PATTERN: [security] Autocomplete over another user's data goes through per-book store lists with substring matching, never the owner's search index, which also holds their mail.

## 2026-11-22 — 40.4 contact import and export (US-013)
- Advisor plan (operator took every default), worker (13 mutants killed, browser check), advisor review MAJOR: quadratic LDIF unfolding (2.2 MB took 10.9 s) and the record cap applied only after building every record (10 MiB of tiny rows: 3.8 GB allocated). Fixed with a strings.Builder, ParseLimit with a record and row bound, and line-by-line reading; recheck PASS (same inputs: ms and ~40 MB), short fuzz runs clean.
- PR #233 CI hit a flaky TestPebbleMetricsAreOptIn once; rerun passed; recorded in PRD 8.2.
- PATTERN: [security] A byte cap on an upload does not bound CPU or memory: parsers take a record limit and a row limit and stop early, never strings.Split the whole file, and build continued values in a strings.Builder.
- PATTERN: [review] Ask the reviewer to measure (timing and allocation probes on the worst input the cap allows) and to fuzz briefly through an overlay; both blockers here were invisible to the functional tests.
- PATTERN: [data] A quick field the web sync writes back into the vCard must stay the whole value; deriving part of it loses data on the next edit.

## 2026-11-22 — 40.5 "This is me" and "Attach my card" (US-014)
- Advisor plan (operator took every default), worker (9 mutants killed, browser check found and fixed a misaligned button), advisor review MINOR: ShareCard copied every parameter on allowed properties, so a vCard 4 GEO parameter on ADR or any X- parameter went out. Fixed with a parameter allowlist (TYPE, PREF, VALUE, CHARSET) and a CR test on params and groups.
- PR #234 CI hit a flaky TestSharedIdleSeesNewMail once; rerun passed; recorded in PRD 8.2.
- PATTERN: [privacy] An allowlist on vCard properties is not enough: parameters carry data too (GEO, X-*), so allowlist parameters as well.
- PATTERN: [data] A preference that names another record gets an eager clear at the one Delete choke point and a lazy guard in the single resolver; lazy-only breaks when a client-chosen id (CardDAV href) is reused.

## 2026-11-22 — 40.6 conversations with a contact (US-015)
- Advisor plan (operator took every default), worker (15 mutants killed, browser check), full gate green. Advisor review MINOR: 8 of 9 mutations caught; the survivor wrote the participant heading unescaped. Fixes: heading-escape test and address shape check, a handler guard that to-me still excludes Sent, the query-plan test now explains the production SQL and asserts a positive plan, and the Cc-loss limitation documented (CLAUDE.md, PRD 8.2).
- PATTERN: [security] A heading built from a request parameter needs a test that renders markup through it; templ escaping alone is safe until someone switches to templ.Raw.
- PATTERN: [testing] A query-plan test must explain the production query text (shared constant), and assert the index it expects, not only the absence of a scan.

## 2026-11-23 — 41.1 part (a): scheduled fetch foundations (US-016)
- Advisor plan (operator took every default: two PRs, delete remote after local acceptance, no port field, `fetch.allow_private_networks` off, empty envelope sender, re-enter password on host/user/protocol/security change, 500 messages / 256 MiB per run, no UIDPLUS means flag only, POP3 without UIDL refused, forwards yes vacation no, key inline or env and never in a config file inside data_dir, `previous_credentials_keys`, INBOX, test connection 10/hour). Split into 41.1a (inert foundations) and 41.1b (worker and page, gated on the security review).
- Worker: raw-TCP safe dialer sharing `controlFor` with the HTTP client, fetch config and key placement, AES-GCM credentials bound to user/account/host/user name/protocol/security, fetch stores and user-deletion cleanup, IMAP and POP3 clients with byte budgets; about 50 mutants killed.
- Advisor review MAJOR: `* SEARCH 0` panicked go-imap (process crash), a 30-byte ESEARCH range allocated without bound, control replies could buffer up to the session budget. Fixed by listing UIDs with chunked sequence-number FETCH (no SEARCH), a 200k message cap, a 16 MiB per-command control budget, streamed Sizes, UIDL id validation. Recheck MAJOR: one FETCH answer could carry millions of UID items; fixed with one UID per message. Final recheck PASS.
- Gate: integration tests failed with 452 "Insufficient system storage" because the disk was 99% full; the operator approved clearing the 81 GiB Go build cache.
- PATTERN: [security] A protocol library's response parsing is attack surface: probe hostile replies (zero, `*`, huge ranges, repeated items, unrequested literals) for panics and allocation, not just bytes on the wire. A byte budget does not bound memory when a few bytes expand.
- PATTERN: [library-bookkeeping] When a library keeps a sorted number set per command, chunk the command so the cost is bounded by the chunk; test with every second number descending, as consecutive numbers merge into one range.
- PATTERN: [env] An integration failure of 452 "Insufficient system storage" means the host disk is nearly full, not a code bug; check `df` first.

## 2026-11-23 — 41.1 part (b1): leader fetch worker
- Advisor refreshed the 41.1b plan against the merged 41.1a code (brief in the session scratchpad): no fetch.Tester existed, Sizes kept the last UID item, the loop token needed Keyring.LoopTokens, vacation is stopped by the null sender (not "not addressed to me"), and ten gaps (disabled users, re-check before delete, PortFor over acct.Port, storage gate, empty-listing prune, byte cap before download, lying sizes).
- Operator decision D1: fetched mail failing DMARC p=reject is capped at Junk (action "tag") instead of admin quarantine; keyed only on fetch_account, never softens a harsher scorer verdict. CLAUDE.md guardrail point 7 amended.
- Worker (golang-pro, tests first): internal/agent/fetchworker.go (pass, runAccount, sweep on second sighting, 4-account semaphore, 500 messages / 256 MiB per run with 60 s soft deadline, pause after 5 auth failures, generation-matched state, lazy re-seal), wiring and shutdown in agent.go, dev ephemeral key and key-id log, `fetch` log component, fetch.Client.Test, Sizes keeps the first item, Keyring.LoopTokens, antispam D1 cap.
- Advisor review MINOR: a mid-run stop (quota, enqueue, blob store) skipped the remote delete of already-seen messages for good; the run cap did not fit the 5-minute deadline on slow links; nothing pinned "enqueue failure means no seen record"; noteWriteErr untested; stop flag after the semaphore; state read error treated as fresh; a vacuous DMARC no-weaken test. All fixed; recheck PASS with every key mutation killed. I fixed a timestamp-matching log needle ("10.") and a wrong comment on the blob-failure path.
- Gate: test-all, lint, sec pass.
- PATTERN: [workers] Early returns in a staged pipeline skip later stages: every early exit must decide on purpose whether the consuming step (here the remote delete) still runs, with a test per exit.
- PATTERN: [workers] A run cap must fit inside the run deadline: pair a hard deadline with a soft one and record a timed-out run that made progress as backlog, not a connection failure.
- PATTERN: [testing] "Must not appear in logs" needles must not match log metadata: "10." matches a timestamp's seconds.
- PATTERN: [testing] Every test that constructs an Agent must call isolatePorts inline; the guard test scans function bodies.

## 2026-11-23 — 41.1 part (b2): settings page, security review — 41.1 DONE
- Worker (golang-pro, tests first): `/settings/fetch` (FetchHandler, templ page, nav, routes inside the CSRF group with /test before /{guid}), i18n en/de/es/fr, docs/fetching-mail.md, CLAUDE.md fetch rows and guardrail points 1, 9, 10.
- Advisor review MINOR: es/fr strings had no diacritics, de spellings, docs wrong about keyless nodes, untested 30 s timeout and SetTester wiring, small budget-order points. All fixed; a blank-password save whose stored credential no longer opens is now 422.
- Dedicated security review (decision 7): DO NOT SHIP. C1 a deeply nested BODYSTRUCTURE overflowed the go-imap client stack (unrecoverable crash, reachable from the test button over plaintext STARTTLS); H1 unrequested literals were buffered whole (64 MiB literal -> 523 MiB heap). Also M1 one user could hold all worker slots, L1 saves bypassed the rate limit and the auth pause, L2 seen records were free storage, L3 four address ranges missing. Operator approved fixing the fork and all four.
- go-imap fork fix (bongo-project/go-imap#1): BODYSTRUCTURE depth cap 100, Options.MaxBufferedLiteralSize (64 KiB default); Bongo pins v2.0.0-20261123174617-de7456fb1989. Bongo: beginDownload(max) budget, one run per user, budgeted saves, 50 too-large skips per run, 50,000 seen records (seen_limit), four more forbidden prefixes, regression tests replayed against the old fork with -modfile (they fail there).
- Rechecks: security SHIP; advisor MINOR (wrong seen_limit recovery advice in docs and all locales, fixed; prune-at-cap test added). LOW follow-ups in PRD 8.2.
- Gate: test-all, lint, sec pass.
- Operator: no session links in commits or PRs; all 217 PR bodies cleaned; history rewrite of bongo and go-imap prepared, waiting for branch protection to be lifted; re-pin go-imap in a follow-up after it.
- PATTERN: [security] A protocol library's recursive parsers that open levels with a raw token instead of the list helper bypass the depth limit; audit every recursion, and run crash tests in a re-exec'd child process.
- PATTERN: [i18n] Generated translations can lose diacritics; compare the share of non-ASCII values in new keys against the existing file.
- PATTERN: [docs] Trace every recovery instruction in docs or UI text through the code before shipping it.
- PATTERN: [git] git filter-repo strips commit signatures and normalises messages, changing hashes of untouched commits; to rewrite only affected commits, recreate them with hash-object and remap descendants.

## 2026-11-26 Phase 42: v0.16 verification gaps (42.1-42.6)
- All six done in one workflow batch (advisor plan, sonnet worker, opus review); every review PASS with nits only. Gate green (test-all, lint, sec).
- 42.1 cherry-picked the QUOTA commit onto upstream/v2 as `upstream/quota` (72dbdd3), session trailer dropped; ACL wire tests in go-imap#2.
- PATTERN: [testing] Extend an existing scenario test with the missing assertion rather than cloning it; wire the real index (newEnvWithGAL) so the assertion is not vacuous.
- PATTERN: [i18n] Two refusal bodies that must be indistinguishable (absent vs out of scope) must stay byte-identical; translate both or neither.
- PATTERN: [testing] A mutation can fail a test for the wrong reason (a fan-out cap answering 452 before the envelope check); read why the mutant failed.

## 2026-11-26 v0.16 invariants sweep
- 64 guarantees broken with go test -overlay across 13 batches: all guarded, nothing to refute. Harness checked by hand first; two results re-run by hand afterwards.
- PATTERN: [sweep] When a sweep comes back fully guarded, re-run a sample of breaks by hand before trusting it; an all-green report is exactly what a broken harness also produces.
- PATTERN: [git] After `git apply --3way` the patch is staged; a later edit to the same file stays unstaged and is left out of a commit made with `git add` of other paths. Check `git diff` before committing.

## 2026-11-26 Phase 43 batch 1: 43.1 (US-020), 43.2 (US-022), 43.4 (US-019)
- One workflow batch, three isolated worktrees (haiku classify, opus plan review, sonnet worker tests-first, opus review; 43.4 also a security-auditor review). All three DONE, reviews MINOR, security MINOR.
- 43.1: `sharedunsub` opt-out marker replaces `sharedsub`; store API kept so IMAP call sites did not change; leader pass `sharedsub-cleanup-v1`.
- 43.2: one validator (`store.ValidateMailboxName`) for IMAP and web; protected folders; rename and delete leave subfolders alone.
- 43.4: one-click POST only through the netx safe client after DKIM covering both headers; exactly one of each header; link fallback never fetched by the server.
- Merge: CLAUDE.md conflicted between the three; rebuilt from HEAD plus each task's CLAUDE.md hunks. The gate caught two log prefixes (`folders`, `sharedsub-cleanup`) missing from `config.LogComponents` and `deploy/LOGGING.md`; fixed.
- MINOR left for later: an unused `folders.manage` locale key; IMAP name-refusal tests check `NO` only, not the response code; no test on the import-target validator branch; createShared does not trim a trailing `/` as the personal path does; one-click failure fragment offers no fallback link; list action uses the newest message even when it is spam-tagged.
- PATTERN: [workflow] Parallel workers each add to the log-component list without knowing the others' prefixes; the merged tree must run the config tests (TestLogComponentsMatchSource, TestLoggingDocListsComponents).
- PATTERN: [workflow] When `git apply --3way` conflicts on a long single-line markdown bullet, rebuild the file from HEAD and apply each task's hunks for that file separately; fixing conflict markers by line offsets is error-prone.
- PATTERN: [testing] A cross-user isolation test must give the other user the same mailbox and uid, or the 404 comes from a missing mailbox rather than from the isolation it means to prove.

## 2026-11-26 Phase 43: 43.3 (US-021) share-form suggestions
- Workflow batch of one (frontend-developer worker). Review MINOR. The worktree was based on main, not the phase branch: integrated with `git apply --3way` excluding `*_templ.go`, then `templ generate`; no conflicts.
- Orchestrator fixes: the share-rule group check skipped itself when the group store lacked `GetGroup` (fail open); now no groups are offered then. New `TestGALShareModeGroupRuleFailsClosed`, checked by overlay mutation. Test addresses split so each exclusion is asserted on its own.
- PRD 8.2: `/api/gal` has no rate limiter.
- PATTERN: [workflow] Workflow worktrees start from the default branch, not the current branch: integrate with --3way and regenerate generated files instead of patching them.
- PATTERN: [security] A second check behind a type assertion (`x, _ := h.dep.(iface)`) fails open when the assertion fails; break or refuse instead, and test with a double that lacks the interface.

## 2026-11-27 Phase 43: 43.5 (US-023) folder search and tree — Phase 43 complete
- Workflow batch of one run in the working tree (worktrees start from main, which lacks 43.2). Review MINOR.
- The worker found the Alpine CSP-build `$el` trap: inside a method called from a child directive, `this.$el` is that child. It broke the folder search; the same bug left the 43.3 combobox live-region count empty. Both fixed and pinned by string tests.
- Browser check on a dev server (agent-browser): web folder create, tree with placeholder parent, search with expand and restore, live counts, toggles, share combobox keyboard selection. All worked.
- Gate: test-all, lint, sec pass.
- PATTERN: [frontend] In the Alpine CSP build, read root data attributes in `init()` (or use `this.$root`); never call `this.$el` in a method that a child's x-text or x-on runs.
- PATTERN: [review] String tests on shipped JS cannot catch runtime binding bugs; a browser pass found what three reviews missed.

## 2026-11-27 Phase 43 sweep (invariants and comments)
- Invariants: 48 enumerated by four domain agents (subscription, folders, unsubscribe, share suggestions), 44 kept, broken one at a time with `go test -overlay` in 8 batches; harness checked by hand first (TestSharedSubscription). Working tree unchanged throughout.
- swept 44: 38 guarded, 5 confirmed unguarded, 1 refuted, 0 could-not-break/stale. Refuted: the share-mode domain comes from the session (a request parameter cannot set it).
- Confirmed gaps, all given tests (operator chose all five), each shown to fail under its break:
  - high: web rename and delete scoped to the session user (TestRenameFolderIsScopedToTheSession, TestDeleteFolderIsScopedToTheSession);
  - medium: production one-click client refuses private networks (TestOneClickClientRefusesPrivateNetworks; `Agent.oneClickClient` field added, pure refactor);
  - medium: a failed folder delete answers 500 (TestDeleteFolderApplyFailureReports500);
  - low: LIST RETURN (SUBSCRIBED) omits \Subscribed after UNSUBSCRIBE (TestSharedSubscribeLSUB extended);
  - low: share suggestions carry only the public fields (TestGALShareMode extended).
- Comments: the phase's comments were already free of task and story ids; one FR-1 citation removed and one 17-line block compressed to 13.
- PATTERN: [testing] A scoping test for create does not cover rename and delete: each mutating route needs its own cross-user test.
- PATTERN: [wiring] A safe-client option set at the wiring site needs a wiring test that reads the constructed client, as the fetch and subscription clients have.

## 2026-11-27 Phase 44 batch 1: 44.1 (US-003), 44.3 (US-005), 44.4 (US-002)
- Decision 15 (operator): greylisting state shared across MX nodes over gossip in 44.3 (size L).
- Workflow batch of three in worktrees; reviews MINOR. Integration: one conflict on the single-line component list in deploy/LOGGING.md, rebuilt from config.LogComponents.
- 44.1: certificate holder with SIGHUP and mtime poll. Fix round: web wiring test, SMTP fallback holder for an absent file, agent-role shutdown waits for the worker.
- 44.3: three review rounds. First: ring buffer backing array grew without bound. Second (review and security): refresh broadcast keyed on the wrong time, FIFO eviction let a random-sender flood evict known networks, O(n) compaction under the RCPT lock (52 ms stall). Rewritten as O(1) linked-list pools. Third (security re-review): IPv6 /64 rotation inside one /48 evicted every pending triplet, folded network ids collided (2.3.4/24 with 3.3.4/24, IPv4 with IPv6), one gossip bucket let spam starve pass announcements. All fixed with fail-before tests. Worst Check at cap 1.04 ms.
- 44.4: Worker plus GET /releases/{version} redirect so the US-001 same-host rule holds.
- A fix worker used `git stash push <path>` for fail-before evidence and re-staged the file; checked afterwards that both tasks' added lines were present. Remind workers to use overlays instead.
- PATTERN: [security] Per-network budgets on IPv6 must aggregate above the /64 (/48), or one operator rotates past them.
- PATTERN: [security] Never fold network keys into a smaller id for counters; key maps on the full value.
- PATTERN: [gossip] Give each message kind its own rate bucket and queue, so a flood of the cheap kind cannot starve the important one.
- PATTERN: [workers] Tell fix workers to prove fail-before with go test -overlay, never git stash.

## 2026-11-27 Phase 44 batch 2: 44.2 (US-004), 44.5 (US-001) — Phase 44 complete
- Workflow batch of two in worktrees, run after PR #256 put batch 1 on main (worktrees start from main). Security review focus now set per task.
- Integration: eight conflicts where both tasks added fields, checks, banners and locale keys; kept both sides (two `if` checks in Validate split by hand, one duplicated struct field dropped), LOGGING.md rebuilt from config.LogComponents, generated acme.pb.go copied from the worktree.
- 44.2 fixes: CA JSON responses were unbounded (x/crypto/acme caps only the certificate download), a flaky backoff test, short-lived certificates reissued every tick, backoff lost on restart, a deposed leader kept issuing, stale challenges never swept, the dashboard showed an unloadable record as issued, acme-tls/1 first in NextProtos would win over h2.
- 44.5 fixes: untagged (git describe, -dirty) builds would call home; a leadership flap mid-request allowed two requests a day; no timeout, start-gate or file-load tests; banner role.
- PR #256 first failed CI: `node --test <dir>` works on Node 26 but not 24 (CI); fixed with a file glob.
- PATTERN: [security] Do not trust a library's claim to bound responses: check each read path (x/crypto/acme bounds only the certificate download); wrap the transport.
- PATTERN: [workers] A once-a-day call home records the attempt through Raft before sending, so a new leader's floor sees it.
- PATTERN: [ci] Run new CI jobs' commands under the CI runtime version, not only the local one.

## 2026-11-27 — 44.6 cmd/bongo-update replaces the Cloudflare Worker (decision 16)
- Go service with the Worker's exact contract; Worker, its CI job and Makefile target removed; image `ghcr.io/bongo-project/bongo-update` on tag; Postgres integration tests in CI job `update-service`.
- Security review REJECT: an unauthenticated flood of made-up versions and ids filled `seen` and `daily_counts` (13 months). Fixed with per-UTC-day in-process caps (256 versions, 1M counted requests); requests over a cap still get 200.
- PATTERN: [security] A public endpoint that writes per request needs a bound on what it can write, not just on request size; a platform (Cloudflare/D1) had hidden that.
- PATTERN: [privacy] Use a plain http.Handler with ErrorLog = io.Discard and a source-scanning test when a service must never see client addresses.

## 2026-11-28 — Phase 44 sweep
- Invariants: 58 enumerated, 56 kept, 49 guarded, 7 confirmed gaps (0 refuted), all now tested: SMTP cert holder registered for reload; update service body read bounded without Content-Length; ACME probe served only for configured names; tampered issued chain never stored (fake CA `SetTamper`); CA text truncated in logs; greylist pending budget per /24 and /64; instance id kept on a read error.
- Comments: no task, phase or story ids in the Phase 44 files; nothing to strip.
- Also found earlier: TestLosingLeadershipCancelsIssuance was flaky (fixed in PR #259).

## 2026-11-28 — Phase 45 batch 1: 45.1 per-user switches and limits, 45.3 attachment policy
- 45.1: advisor caught that profile fields 13 and 14 were taken (capacity, resource_type); used 17 and 18, PRD corrected (US-014 auth_source moves to 19). Security REJECT: a domain admin could edit their own switches and limits; the last-admin rule was bypassable by ordering (switch one admin's web off, delete the other) and raced on one node. Fixed; a test hook forces the race.
- 45.3: security REJECT twice for quadratic parsing (header unfolding, then parameter splitting) and a duplicate Content-Type bypass. Fixed; timing tests fail against the old code.
- PATTERN: [proto] Check the real highest field number in the .proto before trusting a PRD's field numbers.
- PATTERN: [security] Parsers of untrusted MIME need a linear-time test for every loop over remaining input, not just a size cap.
- PATTERN: [testing] A concurrency guard needs a hook that forces the overlap; a loop that hopes for it passes without the lock.

## 2026-11-28 — Phase 45 batch 2: 45.2 disclaimer, 45.4 journal copy
- 45.2: security REJECT for quadratic header folding (again; same bug class as 45.3). Fixed with a growth-ratio test; later residuals: header-only entities corrupted, `name=` attachments rewritten, stale meta charset, unbalanced saved HTML.
- 45.4: journaling moved to acceptance, recorded in the PRD. Review REJECT: notices journaled, resolver errors failed open, another domain's group leaked into a report.
- Merge bug caught by hand: compose journaled the pre-disclaimer bytes when the message was stored split. Tests in smtp and handlers now pin that the journal copy is the disclaimed message.
- PATTERN: [merge] When two parallel stories hook the same path in a fixed order, write the cross-story test at merge time; neither worker can.
- PATTERN: [security] Every hand-written MIME header parser so far shipped with quadratic unfolding; ask for the growth-ratio test in the brief.

## 2026-11-28 — Phase 45 sweep
- Invariants: 62 enumerated, 58 kept, 54 guarded, 4 confirmed gaps (0 refuted), all now tested: an open SMTP session picks up new send limits at its next command; the journal copy of a local-only group message has no X-Bongo-Group; a Settings save with the account state unreadable keeps the forward address; a strip whose rewrite fails the second walk quarantines (headers at the 4 MiB total limit).
- PATTERN: [testing] Every fail-closed branch on "state unknown" needs its own test; a test of the "switched off" case passes with the unknown case deleted.

## 2026-11-28 — Phase 46 batch A: 46.1 settings store and live apply, 46.3 service overview
- 46.1: per-area protobufs at `/system/settings/{area}` (plain PUT), `config.FileKeys` kept out of `Config` (reflection Diff), `internal/settings` resolve/validate/save, one serialised settings applier owns every live holder (threshold, ClamAV policy, greylist timings, swappable stages); the SIGHUP reloader hands hot keys to it. Review and security MINOR. Fixed before merge: a web admin could change the rspamd URL and have the stored or file-set password sent to their own host (now `credential_required` / `credential_in_file`); the rspamd client followed redirects with the Password header; zone list length capped before parsing; trust note for admin-set endpoints in docs; agent role honours `antispam.builtin.enabled`; config file read capped at 1 MiB; `Agent.SettingsService()` getter so 46.2 never captures nil.
- 46.3: read-only `/admin/services`, global admin only; `Config.Listeners()`, `Reloader.loadMerged()` shared with `PendingRestartKeys`; page says plainly that no agent registry exists. Review and security MINOR.
- Left as is: the antivirus stage, now always present, sets `MsgFlagVirusChecked` while ClamAV is off (documented on `swapProcessor.Process`); `Listener.HostPort()` unused.
- Merge: one conflict in `internal/agent/reload.go` (both stories reworked the file load); `loadMerged` now returns the file keys too.
- PATTERN: [security] An admin-editable endpoint paired with a stored credential must require the credential again when the endpoint changes, and its HTTP client must not follow redirects.
- PATTERN: [wiring] A service created lazily inside Run must exist before the router is built, or expose a getter; handlers capture fields at build time.

## 2026-11-29 — 46.2 admin settings pages
- `/admin/settings` index and one page per area (static routes looped from `store.SettingsAreas`, so no clash with `/admin/settings/require-2fa`), global admin only, built on `Agent.SettingsService()` through a getter and a consumer interface. Only changed fields are sent; an empty password keeps the stored one; `clear_<key>` uses the default or removes the password; a crafted POST of a file-set key reaches the store and is refused (`set_in_file`). Errors translated from every FieldError code (a test parses spec.go so a new code cannot ship untranslated). Wiring test moves the threshold through the page and classifies one message either side.
- Review and security MINOR. Fixed at merge: every settings area added to `TestProductionRouterCSRFGroup`; the 64 KiB form bound comment corrected (RequireCSRF parses the form first under 10 MiB; the store caps the zone list before parsing).
- Left as is: numbers compared as strings, so "0.50" against "0.5" pins the default into the store (the "use default" box recovers); the Settings nav entry shows for domain admins, who get 403 (same as Services).
- PATTERN: [security] A body bound in a handler is moot when middleware has already parsed the form; check what runs first before claiming a limit.

## 2026-11-29 — Phase 46 sweep
- Invariants: 71 enumerated, 59 kept, 47 guarded, 11 confirmed gaps (1 refuted), all now tested: the serve path hands the file keys to the agent (`newServeAgent` extracted from `runServe`); a SIGHUP moves ownership of the threshold pair both ways and changes only hot keys in the applier base; a DNSBL record saved without zones keeps the file's zones; a failed Raft write fails the settings Put; the swap processor is loaded once per message under concurrent swaps; a valid JSON config fails the key parse instead of loading with no file keys; the services page reader returns the fixed error, logs no HCL detail and is race-free against a reload; the save-failure log carries no submitted value.
- PATTERN: [wiring] Startup code in cmd/ that hands state to the agent needs a helper a test can call; runServe itself is never exercised.

## 2026-11-29 — 47.1 Brazilian Portuguese
- One locale list, `i18n.AvailableLocales()` (`LocaleInfo{Code, Name, Beta}`), replaces the four hard-coded lists and the attachment-notice picker. `i18n.MatchLocale` maps pt, pt-PT, pt-br and pt_BR to pt-BR and en-GB to en. `pt_BR.json` (go-i18n parses the file name as pt-BR), 1877 keys after removing the now unused `settings.lang*`. Selector shows "Português (Brasil) (beta)". TestI18nCoverage loops over AvailableLocales and fails on a catalogue with no entry.
- Translation made by eight parallel agents from en with es as context, then checked by script: key set equal, placeholders identical, no string left in English, no European Portuguese terms.
- Open: the native-speaker review (PRD criterion, decision 7). The public review issue is drafted and waits for the operator; the beta label stays until a review is done. Login pages remain lang="en" (no Accept-Language handling exists).
- PATTERN: [i18n] Translate a whole catalogue in parallel chunks with a fixed glossary, then verify keys and placeholders by script before wiring it in.

## 2026-11-29 — v0.17 verification and Phase 48
- norman verify (adversarial, 10 agents): 12 PASS, 5 PARTIAL, 0 FAIL; cross-cutting 10 PASS. Report in verification.md.
- Operator chose to fix every gap, including the agent registry. pt-BR review issue #268 opened.
- 48.1 tests for the disclaimer skip metric and hourly greylist sweep; 48.2 browser test for the folder search (rod, skips without a browser); 48.3 registration-only agent listener and agent list on /admin/services.
- Orchestrator fixes after review: smtp agents refused at registration (FailedPrecondition) instead of starting and deferring all mail; Heartbeat NotFound no longer echoes the agent id; `server.name` validated for the agent role (ids must fit 128 characters with the processor suffix).
- Follow-ups to PRD 8.2: agent id not bound to the client certificate; no connection cap or log rate limit on the registration listener; native-speaker check of the eight new admin.services strings in de, es, fr, pt_BR.
- PATTERN: [verify] A task marked DONE can still miss one criterion; verify reads the PRD checkboxes, not the task row.
- PATTERN: [security] Opening a listener that serves only part of a protocol: refuse the clients that need the missing part at registration, so they fail at startup rather than silently degrading.

## 2026-11-29 — norman import v0.18
- Phases D, E and F of prd-administration-v0.17.md imported as Phases 49 to 51 (8 tasks): export (49.1), backup and search (49.2), restore (49.3), LDAP (50.1), directory address book (50.2), LDAPv3 listener from decision 8 (50.3, story to be written into the PRD first), S/MIME verification (51.1), client-certificate login (51.2).
- Notes: the PRD names the CLI `bongo-go`; the binary is `bongo`. `auth_source` is UserProfile field 19. The backup format must stay independent of the on-disk layout that 1.0 US-S6 changes.

## 2026-11-29 — 49.1, 50.1, 51.1 (v0.18 batch 1)
- Three stories built in parallel worktrees (norman workflow), merged on feat/v018-batch1: account export, LDAP authentication, S/MIME signature badge.
- Export and LDAP: review and security MINOR; every finding fixed (export: disk checked during the build, real grants in the exclusion test, start/delete race, shared scope predicate; LDAP: StartTLS handshake deadline, ChangePassword recheck inside the lock, default mailboxes on auto-provision, TOTP login test, user-base log, go mod tidy).
- S/MIME: security REJECT twice, then MINOR. Fixed: RFC 2047 boundary divergence between Go and enmime; a signature part with a boundary that enmime opened as a multipart; subject emailAddress fallback outside name constraints; Thunderbird's indefinite-length BER refused (functional); validity judged at the sender's Date; quadratic parse of deeply nested input; a signer name that reads as an address.
- Gate: TestOpenAuthorisation (export) failed once: the test's wait returned before the build left the running map; fixed in the helper. TestIMAPFullRoundTrip failed again in the full run, output captured: SEARCH found nothing because indexing is asynchronous (PRD 8.2).
- PATTERN: [security] Two MIME parsers on one message must agree on structure: bind the verdict to the bytes the display parser used (same boundary, digest of the part, every displayed part under the signed part), not to what the verifier parsed.
- PATTERN: [security] A "received at" field may be filled from a sender-controlled header; check its source before using it for a security decision.
- PATTERN: [security] A strict format check added for security must be tested against what real clients send (Thunderbird signs with indefinite-length BER).
- PATTERN: [testing] A wait helper that reads a status record must also wait for the in-memory state that gates the next call.

## 2026-11-29 — 49.2, 50.2, 51.2 (v0.18 batch 2)
- Per-user backup and search, the directory address book (GAL and CardDAV), client-certificate login. Built in parallel worktrees, merged on feat/v018-batch2. Review and security MINOR for all three; every finding fixed.
- Backup: key text kept out of logs and errors; damaged records and manifests skipped; calendar publish tokens and feed URL paths stripped; low disk refused and rechecked between blobs; snapshot closed before blob copy; WAL dir forbidden; planted-file defences (O_EXCL temp names, directory ownership and mode, os.SameFile after validation).
- Directory: GAL failed open on store errors and did not hide disabled domains (the old comment claimed it did); one shared hiding rule now; the DAV write guard let `//directory` and `..` forms through (the backend 403 held) and now cleans the path; LDAP time limits round up to one second, applied to the login searches too.
- Client certificates: chain verified before the account lookup on every path; password change and admin resets clear registered certificates so an attacker cannot keep one after the owner recovers the account.
- PATTERN: [security] A second credential (certificate, app password, device link) must be revoked by the same actions that recover an account from a compromised password.
- PATTERN: [security] A path guard on a URL must clean the path first; tests should cover doubled slashes, dot segments and encoded separators.
- PATTERN: [security] Check what a "fails closed" comment claims against the code path it names; a strict resolver may skip the check the lenient one does.

## 2026-11-29 — 49.3, 50.3 (v0.18 batch 3)
- Restore and the read-only LDAP directory listener; PRD story US-015b written from decision 8 first. Merged on feat/v018-batch3. Review and security MINOR for both; every finding fixed.
- Restore: the worker's own review found a forged message layout in a crafted backup (literal lengths and attachment indexes not bound to the verified blobs); now sealed against the verified sizes. Fixes: blobs of a skipped message are put again by the next user (GC grace), tag write failures stop the restore, forged tag lists capped, GUID shapes tightened to what the server writes, one error-class function. Replace mode uses a new `/__mailbox_expunge_uids__/` key (guardrail: an older node stores it literally and removes nothing).
- LDAP listener: the per-domain single-flight cache could wedge a domain on a panic or hang; extracted with the CardDAV book's copy into `internal/domaincache` with a bounded fill and panic recovery; pre-bind timeout, 200 connections, Abandon charged to the rate limit, empty base searches people.
- PATTERN: [concurrency] A single-flight fill must release its key on panic and on timeout, and waiters must have a deadline; otherwise one bad fill wedges every later caller.
- PATTERN: [security] Restore from a directory an operator can touch is untrusted input: verify every blob, bind every length and index in a record to the verified data, cap every list.
- PATTERN: [design] Extending a composite command's payload is a mixed-version hazard when older nodes ignore the body; use a new key so an older node stores it literally instead of acting on it differently.

## 2026-11-29 — v0.18 verification
- norman verify (adversarial, 10 agents): stories 5 PASS, 1 PARTIAL, 1 FAIL; cross-cutting 8 PASS, 2 PARTIAL. Report in verification.md.
- FAIL fixed: the account export of any account with an empty calendar (every new account) failed, because go-ical refuses an empty VCALENDAR; tests used a fake encoder or no calendars. Fixed in ExportCalendarICS with tests wiring the real stores and encoder.
- Recorded: decision 19 (LDAP timing with auto_provision off), decision 20 (the expunge-by-UID command). 8.2: the LDAP admin-flag profile write race, `/calendar/export` on an empty calendar, the ACME CI timeout.
- PATTERN: [testing] A test that injects a fake for a third-party encoder must be paired with one that wires the real encoder on the data a new account actually has.
- PATTERN: [verify] A failure logged by a test that does not assert on it is invisible; grep test logs for "failed" in a verification pass.

## 2026-11-29 — 52.2 LDAP admin-group sync
- The login-time admin flag sync read and PUT the whole profile; now a conditional composite command `/__profile_admin__/{user}` decided inside the FSM (absent profile or equal flag: no write). Race tests (concurrent write not reverted, deleted profile not resurrected) proven failing on the old code by overlay.
- PATTERN: [security] Any write from a login path that touches a shared record must be a conditional command decided in the FSM, never a read-then-PUT of the whole record.

## 2026-12-16: 57.1 US-A1 admin passwords (v0.20.0)
- Cause of the operator's lockout: the create form's password field could be autofilled by the browser (no autocomplete=new-password, no confirmation); the reset password lived in a `.flash` removed after 5 s. Both fixed; over-72-byte passwords now refused with a message, not a 500.
- Advisor review MINOR: refused form lost the admin box, generate and set were in separate cards, no copy feedback, weak old-password web assertion, JSON API 500. All fixed by the orchestrator before commit.
- PATTERN: [ui] Anything an admin must copy goes in a dedicated non-flash panel: `.flash` is auto-removed by bongo-pages.js.
- PATTERN: [testing] Assert a failed login by what a signed-in page does next, not by the shape of the login response.

## 2026-12-16: 57.2 US-P3 login caps and cache (v0.20.0)
- Password-check gate (`internal/auth/gate.go`): every bcrypt compare, the dummy-hash ones included, waits a bounded time for a slot and returns `ErrBusy`; protocols map it to their temporary error and never count it in the lockout limiter. The verified-credential cache now serves IMAP, POP3 and SMTP as well as DAV, binds account-password entries to hash plus `ProtocolEpoch`, and evicts in O(1). ldapd binds stay uncached.
- Advisor review REJECTED the first handshake cap: a slot was taken before any byte arrived, so 8 idle connections locked out every implicit-TLS login. Fixed: the ClientHello is read outside the slot (5 s), the in-slot handshake gets 4 s, one source holds at most a quarter of the slots.
- Deviations recorded in PRD 8.2: fixed cache size (65,536), loadgen cannot tell a handshake-cap close from the connection limit, web re-auth and TOTP backup compares are outside the gate. The 25,000-connection step is not yet measured.
- PATTERN: [security] A global admission semaphore must never be held across attacker-paced I/O; read the first client bytes outside the slot and take it only around the CPU-bound part.
- PATTERN: [security] When saturation produces a distinct answer (busy), every branch, dummy-hash paths included, must reach it the same way, or busy-vs-bad-credentials becomes an existence oracle.
- PATTERN: [go] go-imap and go-smtp type-assert `*tls.Conn`: a capped TLS listener must return the real type, replaying peeked bytes through a wrapper of the raw conn underneath.

## 2026-12-16: 57.3 US-P2 index catch-up (v0.20.0)
- A full indexer queue now marks the user (`indexCatchup`, `internal/cluster/fsm_catchup.go`) and Apply returns; the worker re-indexes the user from Pebble with `rebuildUserMail`, sharing `mailRebuilder.indexMail` with the start-up rebuild. The generation is bumped and the mark cleared before Pebble is read; queued items from an older generation are dropped. One catch-up every 8 chunks and when idle. The shutdown drain runs pending catch-ups; `Agent.Shutdown` writes no marker when `DerivedIndexesComplete` is false.
- Advisor review MINOR. Fixed by the orchestrator: a catch-up that could not borrow or flush the index logged and reported success, so the marker could be written over a missing backlog (now returned as a failure; a single bad message still logs and skips); the marker rule had no test (agent seam `indexesCompleteHook`, both new tests mutation-checked); "1 users" plural wording; misplaced doc comment; catch-up cost documented.
- Delivery target not set or measured; the bench waits for catch-ups and reports `index_lag_at_end`.
- PATTERN: [durability] A recovery path that logs and continues must still report failure upward when the failure means the recovery did not happen; otherwise a "clean" marker gets written over missing data.
- PATTERN: [concurrency] Mark-and-catch-up with a generation counter: clear the mark and bump the generation before reading the source of truth, and drop queued work from older generations.

## 2026-12-16: 57.4 US-P5 memory under backlog (v0.20.0)
- Explicit SQLite `cache_size(-2048)` and `mmap_size(0)` in the DSN, test reads them back. Budget table with formulas in docs/performance.md; section 7.7a in docs/load-testing.md for the operator's run.
- Advisor REJECTED the first run-book: it cited a clamd `on_failure = "defer"` that does not exist (the server would not start), a soakhooks gated indexer that does not exist and a `telemetry.metrics` key that does not exist. Fixed. The worker ran no profile; the orchestrator had a separate agent run one locally (18 minutes, spool to its 50,000 cap): Go heap flat at 86 to 96 MiB, non-Go grows with SQLite files, no unbounded holder. Pebble's block cache is inside the Go heap in CGO_ENABLED=0 builds.
- PATTERN: [docs] Check every config key, value and build hook a run-book step names against the code before accepting it.
- PATTERN: [performance] On macOS the fsync cost makes the pipeline the bottleneck, so an indexer backlog cannot be reproduced there without a hook.

## 2026-12-16: 57.5 US-R1 pipeline retry (v0.20.0)
- Temporary stage failures retry with backoff: the envelope goes back to `incoming/` with its due time as the file time, so the blob GC's spool scan and an older binary need no change; Dequeue stops at the first future entry. Proto fields 26 to 29 on QueueEnvelope; `pipeline.retry` config block.
- Only failures where nothing could have committed are temporary; an apply error that may have committed stays permanent so a retry cannot store a message twice.
- Advisor review MINOR. Fixed by the orchestrator: the SRS bounce relay is an outbound enqueue inside the recipient loop and was repeated on retry (now a `rcpt|srs` progress key, test mutation-checked); the error added to the fail and retry log lines; doc said an older binary drops `delivered_destinations` (protobuf keeps unknown fields; it ignores them). Resolver and prefs read errors left permanent, logged in 8.2.
- PATTERN: [idempotency] A per-envelope progress list must cover every side effect inside the loop, outbound enqueues included, not only mailbox writes.
- PATTERN: [spool] Defer a spool entry by its file time in the directory it already lives in, so every scanner of that directory (GC, older binaries) keeps working unchanged.

## 2026-12-16: 57.6 US-R2 node restore end to end (v0.20.0)
- Per-user backup and restore is mail-only by design, so the node runbook is the cold copy of `storage.data_dir` (deploy/README section 10). `TestNodeRestoreEndToEnd` runs the runbook's real `tar` commands and checks IMAP, CalDAV, CardDAV, the web, the grant and the setting on the restored node. No restore bug found; no production code changed.
- Review MINOR. Fixed by the orchestrator: the no-indexes subtest now asserts the rebuild log line and the 10 mails; the Raft port moved into `sharedAssignFreePorts` so a port-race retry redraws it. The undetected stale marker and the untested app-password/TOTP carry-over are in 8.2.
- Also in this session: three CI flakes fixed in tests (PR #324): the reminder agent's port race, the POP3 delivery helper's fixed sleep, and POP3 session tests closing Pebble under a running login.
- PATTERN: [testing] Server-role integration nodes refuse plaintext IMAP AUTH; use implicit TLS. Do not use example.com as a test sender outside the dev role: its DMARC p=reject quarantines the mail through live DNS.
- PATTERN: [testing] A test helper that waits a fixed time for asynchronous delivery is a flake on a slow runner; poll the state it waits for.

## 2026-12-16: 57.7 US-R4 spam reports from mail clients (v0.20.0)
- One `antispam.Reporter` and one 120/hour limiter, shared by the web and IMAP. The FSM's per-message Bayes marker already dedupes; the reporter checks it before spending a token. COPY into Junk trains on the copy. Shared folders and cross-owner transfers never train, decided before any read. Optional rspamd learn (off, file-only keys, 64-entry queue, 10 s timeout). Toolbar Spam / Not spam button in 5 locales.
- Review MINOR. Fixed by the orchestrator: `$NotJunk` outside Junk now trains only a message currently trained as spam (`Reporter.TrainedAs`), because Thunderbird and Apple Mail set it on ordinary incoming mail and would fill the filter and spend the budget; mutation-checked. Corrected the comments and design note that said training runs after the response (it runs before the tagged OK). Latency of synchronous IMAP training, budget sharing and the virtual-mailbox button test are in 8.2.
- PATTERN: [antispam] A client keyword can be set by the client's own classifier, not the user: treat an automatic-looking signal as a correction only, or it trains the filter on everything that arrives.

## 2026-12-17: 57.8 US-R3 single-node follow-ups (v0.20.0)
- Triage of 87 items (1.0 and v0.17 PRD 8.2), recorded in 1.0 PRD 8.3. Operator approved all 12 fix groups and server receive time.
- Three norman workers. The isolate flag did not give separate worktrees: all three ran in the main tree. No conflicts came of it, but do not rely on isolate:true in this script.
- Review REJECT on 57.8A twice. First: the fsyncs dropped TestBulkLoadRate to 67 msg/s; fixed with `BlobStore.SetDurable(false)` for the offline loader only. Second (data loss): WriteEnvelope removed the final file on a directory-sync failure for every directory, but processing/ and quarantine/ writes overwrite the only copy. Fixed by the orchestrator: remove only for a fresh incoming/ write; mutation-checked.
- Orchestrator also: fetched mail keeps its Date header unless later than the fetch (otherwise a first fetch dates years of mail today); cluster.syncDir replaced by fsx.SyncDir; panic value trimmed at a rune boundary; no misleading GC warning on shutdown.
- PATTERN: [durability] A cleanup-on-failure that removes the final path must tell a fresh create from an in-place overwrite: on an overwrite the final file is the only copy.
- PATTERN: [durability] fsync on darwin is F_FULLFSYNC (milliseconds); tests that write many files need a no-op sync hook in TestMain, and offline bulk tools an explicit non-durable mode.

## 2026-12-17 — 58.1 US-C1: the 1.x compatibility policy is written down — DONE

- docs/compatibility.md (stable surfaces, not covered, metrics marking, upgrade path from v0.17.0, support window, downgrade unsupported with traps); links from install.md, deploy/README.md, SECURITY.md; doc test, mutation-checked. Review MINOR: control_addr format, calendar routes, migration-marker bullet, example path fixed before commit
- PATTERN: [docs] A stability promise names only routes, commands and keys checked in the code; a wrong name becomes a 1.x obligation

## 2026-12-17 — 58.5 US-C4: bongo-import on every client OS — DONE

- package-release.sh builds bongo-import zips for linux, darwin, windows on amd64/arm64 (IMPORT_PLATFORMS, DIST_DIR); server zips unchanged; all in SHA256SUMS; importing.md install section per OS; TestPackageReleaseImportZips. Review MINOR: macOS xattr order and Windows Unblock-File fixed before commit. TestBulkLoadRate failed once at load average 27, passes alone
- PATTERN: [testing] Throughput floors in unit tests trip when the machine is loaded; rerun alone before treating it as a regression

## 2026-12-17 — 58.6 US-C4: Homebrew formula for bongo-import — DONE

- scripts/homebrew generator writes Formula/bongo-import.rb from a release SHA256SUMS (macOS and Linux, arm and intel), refuses a missing zip; tap README template; Release Checklist step 4 (tap update, operator go); Homebrew lines in importing.md. Licence AGPL-3.0-only confirmed by operator. Tap push happens at the v0.21.0 release. Review MINOR

## 2026-12-17 — 58.2 US-C3: generated config reference, every key complete — DONE

- docs/configuration.md generated by TestConfigReference (make config-doc); tests fail on a key without doc comment, default, reload class or validation entry, on a stale reference and on a numeric default in a comment that disagrees with Defaults(); ~93 doc comments added; agent_server.* and server.agents marked experimental and outside the 1.x promise. Review MINOR: install.md link, a new #nosec removed (0o600), developer notes trimmed from two comments; documentedDefaults drift logged in PRD 8.2. Mutation-checked
- PATTERN: [testing] go test -overlay does not reach a test that parses source files from disk with go/parser; mutate a copy of the file instead

## 2026-12-17 — 58.4 US-C2: upgrades are tested — DONE

- TestUpgradeFromV017: builds v0.17.0 from its tag in a git worktree, seeds users, mail in three folders with flags and a keyword, CalDAV, CardDAV, an accepted calendar share and a setting, stops it and starts this build on the same data dir; checks IMAP, POP3, SMTP, CalDAV, CardDAV, the web, the share, the setting, blob layout and all 5 migration markers (tasks-calendar-v1 is retired). Own CI job with the tag; make test-upgrade, part of test-all. Review MINOR: comments, Makefile skip; marker-only migration check accepted in PRD 8.2

## 2026-12-17 — 58.3 US-C3: deprecated keys and `bongo config check` — DONE

- Deprecation table (internal/config/deprecated.go, shipped empty), one WARN per deprecated key at serve start (no values), bongo config check (same load and validation as serve, names the file, exit 0 valid / 1 invalid, no values printed), deprecated keys and blocks marked in docs/configuration.md, docs in compatibility.md and install.md section 10. Review MINOR: path now printed on error, block prefix marking, test state reset; mutation-checked. An invalid file reports deprecations only once fixed

## 2026-12-19 — Phase 58 sweep (invariants and comments)

- swept 24: 10 guarded, 14 confirmed unguarded (each survived an adversarial verifier), 0 refuted, 0 could-not-break.
- Real bug found (HB-4): the formula's test asserted "Import email into" (cobra Short), but --help prints Long, so `brew test bongo-import` would fail every release. Fixed before the first tap push: assert "migrates email into", and TestFormulaTestMatchesHelp runs the real --help.
- Confirmed coverage gaps (not fixed; for the operator to prioritise):
  - PKG-1 package-release.sh defaults (six import zips, Linux-only server) never exercised: the test overrides PLATFORMS and IMPORT_PLATFORMS.
  - PKG-3 the placeholder-README guard for server zips is never exercised.
  - PKG-4 (high) nothing checks a release binary reports its tag; a typo in VERSION_PKG ships "dev" binaries.
  - INV-1 the upgrade test can skip under CI (missing tag, failed worktree or old build) and the job stays green.
  - INV-2 nothing checks the -run/-skip regexes in ci.yml and the Makefile name a real test.
  - INV-4 the oldest upgrade source in docs/compatibility.md is not tied to upgradeFromTag.
  - INV-7 the upgrade test passes with a fresh raft directory, so it does not prove the v0.17 raft state is read.
  - config check: same-verdict-as-serve (check could skip the fetch-key placement gate); the startup WARN call can be dropped; the single deprecation table can be bypassed (the shipped-table test is vacuous while the table is empty); experimentalKeys removals; deprecated-block leaf marking in the reference; a Defaults() value not stated in a doc comment.
- Comments: one comment in internal/config/reference_test.go reworded (pointed at unnamed "1.x config work"); the Phase 58 files carried no task scaffolding.
- PATTERN: [sweep] A sweep of release tooling should run the artifact, not only the generator: HB-4 was a real bug that every unit test passed.

## 2026-12-19 — 60.8 Close the 13 coverage gaps from the Phase 58 sweep (PKG-1, PKG-3, PKG-4, INV-1, INV-2, INV-4, INV-7 and six config-check items, progress.md 2026-12-19) — DONE

- 2026-12-19. All 13 gaps have tests that fail under the sweep's break: package-release.sh defaults, README guard and a new host-binary version self-check (PKG-1/3/4); upgrade test fails under CI instead of skipping, -run/-skip names, compatibility doc floor tied to upgradeFromTag (INV-1/2/4); six config-check items. INV-7 was an equivalent mutant (cluster.raft.data_dir is a no-op: the Raft log lives in Pebble); the test now asserts the new build's Raft log and applied index reach the old ones, caught with an in-memory log store
- PATTERN: [sweep] Before trusting a mutation finding about config, check the key is read at all: INV-7's raft.data_dir was a no-op in both versions

## 2026-12-19 — 60.1 US-Q4: SECURITY.md Known limitations says a single node is the supported configuration for 1.x and clustering is experimental until 2.0 — DONE

- 2026-12-19. SECURITY.md Known limitations: single node is the supported configuration for 1.x (links compatibility.md); clustering experimental until 2.0, outside the 1.x promise, existing facts kept. TestSecurityKnownLimitationsClustering pins both, fails when either is removed. Advisor PASS
- PATTERN: [docs] Doc-pinning tests: cut the section by heading, collapse whitespace, t.Fatal on a missing heading so an empty section cannot pass

## 2026-12-19 — 60.2 US-Q4: mutation sweeps for Phases 47-57, one per release: v0.17 (47-48), v0.18 (49-52), v0.19 (53-56), v0.20 (57) — DONE

- 2026-12-19. Mutation sweeps v0.17-v0.20: 141 invariants enumerated, 35 broken (21 doubted plus 14 controls): 20 guarded, 14 confirmed unguarded, 1 could not break (SPAM-4, cross-owner COPY/MOVE returns before the spam check). High: SMIME-DETACHED-ONLY (attached-content signature inside multipart/signed not tested against displayed part), LDAP-LOCAL-NEVER-DIRECTORY (local account falling through to directory untested), EXP-3 (admin-started export reading the requester not the target), EXP-6 (calendar source_url/publish_token absent from archive never asserted), SPAM-9 (rspamd learn password on redirect). Medium: LDAP-MAIL-EQUALS-LOGIN, BAK-08 (restore into a missing account), RETRY-4 (booking answered twice on retry), PWD-2 (empty confirmation), PWD-9 (reset-password and reset-2fa missing from the CSRF router test), SRCH-8 (search error text in logs). Low: SPAM-1 (one shared reporter), I18N-POLICY-LANG-EXACT, I18N-BETA-LABEL. Gaps not fixed; for the operator to prioritise. Pre-existing flake: TestAdminDomainAdminExportScope answers 429 on clean code under load; TASKS 47.1 row still calls pt-BR beta (stale)
- PATTERN: [sweep] Enumerators flag their own doubt in likelyTest: picking the doubted ones plus a few controls found 14 gaps in 35 breaks, without breaking all 141

## 2026-12-20 — 60.3 US-Q4: norman verify over the 1.0 PRD and the v0.18 part of the v0.17 PRD, with no unrecorded PARTIAL or FAIL — DONE

- 2026-12-19. Adversarial verify of v0.20 and v0.21 at 67f160e9 (10 agents): 41 PASS, 19 PARTIAL, 0 FAIL. Seven unrecorded PARTIALs now recorded in PRD 8.2/8.3 and planned as Phase 61 (pipeline validation, DAV/LDAP busy tests, attachments out of the index, compat command list, LOGGING.md); Homebrew tap open for the operator. Report in prds/verification.md
- PATTERN: [verify] A Validate method with no caller outside tests is a silent gap: check the top-level Validate calls every block validator

## 2026-12-20 — 61.1 Pipeline config is validated: Config.Validate calls PipelineConfig.Validate, so pipeline.workers, max_incoming, stage names and backends are refused by config check and serve — DONE

- 2026-12-20, on chore/phase60-verify

## 2026-12-20 — 61.2 Busy-path tests for DAV (503) and the LDAP listener (busy): the login limiter is untouched and no failure is counted — DONE

- 2026-12-20, on chore/phase60-verify

## 2026-12-20 — 61.3 Attachment text stays out of the search index, and the 256 KiB body truncation never cuts a UTF-8 rune — DONE

- 2026-12-20, on chore/phase60-verify

## 2026-12-20 — 61.4 bongo config check is in the stable command list of docs/compatibility.md, and a test compares the cobra command tree with that list — DONE

- 2026-12-20, on chore/phase60-verify

## 2026-12-20 — 61.5 deploy/LOGGING.md matches US-P2 (a full index queue marks the user, no wait) and US-R1 (retry and move-to-error lines) — DONE

- 2026-12-20, on chore/phase60-verify

## 2026-12-20 — 60.6 US-Q2: draft the public call for a security review (mail edge, web authentication, sharing, admin pages) and say in SECURITY.md where findings go — DONE

- 2026-12-20. Call for a security review opened as bongo-project/bongo#345 and posted by the operator on Mastodon, Bluesky, Nectvia and LinkedIn, with the translation review call (#338 to #340). US-Q2 stays open until an outside review is done

## 2026-12-21 — 62.1 TestSharedIdleSeesNewMail (internal/imap) passes reliably under CI load: find what it waits on and replace any fixed wait with a bounded poll on the condition — DONE

- IDLE subscribed after the + idling continuation, so mail delivered in between was not pushed: now subscribes then diffs once; a NewMail at or below the shown count diffs instead of writing EXISTS (duplicate, stale or 0 from a failed scan). TestSharedIdleSeesNewMail uses waitFor (15 s). Advisor MINOR; review gaps closed in the orchestrator with TestIdleNewMailAtOrBelowShownCount (both mutants killed). divergedIdler coverage loss recorded in PRD 8.2
- PATTERN: [concurrency] A notifier with no replay needs subscribe-then-diff on entry, or events between the last poll and the subscription are lost
- PATTERN: [testing] Treat a flaky test as a possible production race first: two of four Phase 62 flakes were code bugs

## 2026-12-21 — 62.2 TestIMAPBodystructureBombSurvives/tls-listing (internal/fetch) gets the same verdict every run: the forked child reported protocol=false code=protocol_error, so the classification and the wrapping of the error disagree under load — DONE

- Real bug: the library completes a command with net.ErrClosed when its writer loses the race with its reader, and mapErr turned that into ErrTransient after a refused BODYSTRUCTURE (1 in 72 Linux runs). mapErr now takes the reader recorded error: a decode refusal is ErrProtocol, timeouts and net errors stay transient. Advisor MINOR; orchestrator added the reader-timeout case, dropped the redundant deadline check (os.ErrDeadlineExceeded is a net.Error) and documented the Close precondition
- PATTERN: [errors] When a library ends a command with a closed-connection error after its reader failed, use the reader recorded error as the cause

## 2026-12-21 — 62.3 TestShutdownIsIdempotent (internal/agent) has no race on its not-ready path: stop Run (cancel its context and wait for it to return) before calling Shutdown, and give readiness a bound that suits CI — DONE

- Tests only: TestShutdownIsIdempotent, TestShutdownStopsRealWorkersWithoutCtxCancel, pprofHarness, runAgentWithKeys and runAgentUntilReady cancel Run and wait for it before Shutdown or Fatal on the not-ready path; readiness 30 s for the shutdown and pprof tests. Full internal/agent -race green. Advisor MINOR; comment fixed; helper bounds recorded in PRD 8.2
- PATTERN: [testing] On a not-ready path cancel Run and waitRunStopped before Shutdown; never read done again after waitAgentReady consumed it

## 2026-12-21 — 62.4 TestDKIMVerification (test/integration) polls for the delivered message with a bounded deadline in place of a fixed 2 s sleep, using the helper other integration tests use if one exists — DONE

- TestDKIMVerification polls INBOX and Junk for 20 s in place of a fixed 2 s sleep; verdict assertions unchanged; -count=10 green. Advisor MINOR; the other fixed delivery sleeps in test/integration are listed in PRD 8.2

## 2026-12-22 — 63.6 Two small test and tooling fixes: TestNotificationForUnknownMessageIsSkipped waits for the IDLE diff before it delivers, and the load test report's blob growth figures are growth — DONE

- The IDLE test fences on a flag change before the silent delivery; the report measures blob growth between GC passes, or says why it cannot.
- PATTERN: [testing] fence IDLE catch-up with a flag change on an announced message: EXISTS alone leaves a duplicate diff pending

## 2026-12-22 — 63.3 Declared character sets are trusted: move to enmime v2 and skip the guess when the part declares a character set its bytes fit — DONE

- enmime v2.5.0; a text part whose bytes fit its declared set is not guessed, at most two parses. UTF-8 sent under any single-byte label is still repaired. Two follow-ups in PRD 8.2.
- PATTERN: [parsing] enmime chooses to guess per parser, not per part: parse trusting labels, and graft only the misfit parts from a second, guessing parse
- PATTERN: [testing] source-walking guard tests skip dot directories, as the go tool does: tools leave copies of the source there

## 2026-12-22 — 63.4 The header backfill reads only the headers, and logs a cancelled pass as cancelled — DONE

- headersFromBlob parses the header block only, with a parity test against the full parse; both backfills log a stopped pass as stopped. The rows this pass repairs come from rebuilds and full-queue catch-ups, which write headers_rev NULL; a load without them leaves none.
- PATTERN: [ops] header-backfill logs nothing when no row was pending: check headers_rev in SQLite, do not wait for its log line

## 2026-12-22 — 63.1 Baseline on v0.21.0 with realistic text: bulk load with --body-text words, a settled copy, one mail ramp with the settings of 2026-12-22, and one ramp that spreads mail over many small mailboxes — DONE

- Four mailboxes: 186/186 probes, p50 delay 0.5 s, SMTP p95 246 ms. Spread over 1,499 mailboxes: about 11 delivered/s, 19,816 left, p50 delay 249 s; merging 77% of CPU, not index eviction. PRD 8.2.
- PATTERN: [testing] ramp over many mailboxes as well as a few: the four-mailbox ramp hid a fourfold delivery limit

## 2026-12-22 — 63.2 A small mailbox's search index is not rewritten for every batch: set the merge planner's FloorSegmentSize in userIndexConfig — DONE

- FloorSegmentSize 20, chosen on the server: 100 was as slow as the default for 50-message mailboxes. 45 against 11 delivered/s at 50 offered. More segments, open files and prefix search time; docs/storage.md.
- PATTERN: [performance] a merge floor does nothing for an index smaller than itself: test at the real mailbox size
- PATTERN: [concurrency] take a new bleve batch after idx.Batch, not Reset: scorch may still read the old one

## 2026-12-22 — 63.5 Measure again with the same two ramps and record before and after — DONE

- Repeated on main f17a085d9967. Spread: every probe seen, p50 delay 0.2 s against 249 s, SMTP p95 43 ms against 1,573. Four: CPU per message 12 ms against 28. Merging 10% of CPU, guessing none. docs/design/load-test-results-phase63.md.
- PATTERN: [testing] after restarting the server under test, wait for /metrics before the generator checks its tunnels
