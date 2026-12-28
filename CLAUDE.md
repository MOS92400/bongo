# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

Bongo: a mail and calendar server (IMAP, SMTP, POP3, CalDAV/CardDAV) with an HTMX web UI,
embedded storage (no standalone database), and Raft-based clustering. Single Go binary.

## Reference Documents

- `prds/` — Requirements, task list and progress for current work (see Development Workflow)
- `docs/design/` — Per-feature design notes (invariants, refusal orders, mixed-version behaviour, the full key table); see Feature design notes below
- `docs/sprints/` — Past sprint files with task details, kept as a historical record
- `docs/walkthrough.md` — End-to-end tour of the running server
- `SECURITY.md` — Reporting policy and known limitations

The original C/Python Bongo, which this reimplements, is not vendored here. It is
at <https://github.com/bongo-project/bongo-project> if you want to consult it.

## Development Workflow

This repository ships the workflow it is built with, in `.claude/`. Claude Code
picks it up automatically — there is nothing to install.

- `.claude/skills/` — `norman` (plan, execute, verify with crash recovery), `prd`
  (requirements documents) and `sweep` (post-implementation cleanup)
- `.claude/agents/` — 16 specialist subagents, trimmed to this project's stack

```bash
norman prd        # write requirements into prds/research/
norman import     # move the PRD to backlog, extract tasks into prds/TASKS.md
norman            # execute the next task
norman verify     # validate the implementation against the PRD
norman sweep      # prove tests guard their invariants; tidy stale comments
```

For a small change, skip the PRD and go straight to `norman plan`. For a one-file
fix with obvious scope, just make the change.

See `.claude/skills/README.md` for provenance. Other assistants: see `AGENTS.md`.

## Build & Test Commands

```bash
make all              # generate templ + build all binaries
make build            # generate + go build bin/bongo + bin/bongo-import + bin/bongo-update
make generate         # templ generate (required before build)
make test             # go test ./... (unit only; integration needs make test-integration)
make test-all         # fmt-check + test-race + test-integration + test-e2e + test-upgrade
make test-e2e         # dev servers in process, web UI walked over HTTP (~20 s)
make test-upgrade     # build v0.17.0 from its tag and upgrade a seeded data dir in place
make test-race        # go test -race ./...
make test-cover       # go test -race -cover ./...
make lint             # golangci-lint run
make sec              # govulncheck + gosec (medium and above)
make run              # build + ./bin/bongo serve --dev
make dev              # build + run dev server, validate, seed test data, wait (preferred for dev)
make seed             # seed test data into a running dev server
make ui-shots OUT=dir # screenshot every route (light, dark, mobile); not in CI
make soak [SCALE=quick|medium]   # disk-bounded soak with a soakhooks build (docs/storage.md); not in CI
make dist             # server zips (linux) and bongo-import zips (linux, macOS, windows; amd64/arm64) under dist/
make loadtest-bundle VERSION=vX.Y.Z  # load test bundle for two VMs under dist/ (docs/load-testing.md)
make clean            # rm -rf bin/

# Run a single test
go test -race -run TestFunctionName ./internal/store/...

# Run tests for a single package
go test -race ./internal/cluster/...
```

Three binaries: `bongo` (the server), `bongo-import` (mail import from mbox/maildir/eml/IMAP/Thunderbird) and `bongo-update` (the small service behind the version check, `cmd/bongo-update`, PostgreSQL; it shares only `internal/updatecheck` and `internal/version`, never the web or config packages).

## Release Checklist

1. In the release PR, bump the image in `deploy/docker-compose.yml` and
   `TestComposeImageTag` in `internal/depfloor/depfloor_test.go` to the new version,
   together.
2. Merge the PR and wait for `main` CI to go green.
3. Tag with an annotated tag once the operator approves. The tag message becomes the
   release notes. The push runs "Release binaries" and "Publish image".
4. Once "Release binaries" has published, update the Homebrew tap: download the
   release's `SHA256SUMS`, run
   `go run ./scripts/homebrew -version vX.Y.Z -sums SHA256SUMS -out Formula/bongo-import.rb`
   and commit the formula (with `scripts/homebrew/tap-README.md` as the tap's
   `README.md` the first time) to `bongo-project/homebrew-tap`. Needs the operator's
   go, like the website; there is no cross-repo token.
5. Take the image digest from the "exporting manifest list sha256" line of the
   publish log, and hand the digest, notes and checklist to the InfraWork session.
   Production deploys need the operator's go there.
6. Update the update endpoint. The release step is deploying the `bongo-update` image
   ("Publish image" pushes `ghcr.io/bongo-project/bongo-update` for the tag, built from
   `deploy/update.Dockerfile`). Its latest version defaults to the version it was built
   with, so the tag is the setting. When the release fixes a security issue, set
   `BONGO_UPDATE_SECURITY_SINCE` to it; leave it unchanged for releases that do not, so servers
   older than the last security fix still see a security update and newer ones a normal one.
   Keep `BONGO_UPDATE_SECURITY` unset (it marks every server); `BONGO_UPDATE_RELEASE_NOTES_URL` (or the flag) to
   override the default notes URL. A pre-release tag needs an explicit
   `BONGO_UPDATE_LATEST`, so an rc image never advertises itself. Needs the operator's go,
   like prod, and only once the release binaries and image are published: deploying
   earlier would advertise a release that does not exist yet. Settings: `cmd/bongo-update/README.md`.
7. Sync the website (`scripts/sync_docs.py`, `scripts/sync_releases.py`,
   `latest_release` in `_config.yml`). Publishing it needs the operator's go.

## Architecture Overview

### Three-Tier Storage

- **Pebble** = metadata source of truth (small protobufs with blob references). Replicated via Raft.
- **Blob store** = content-addressable files on disk (SHA-256 hash = filename). Shared flat directory, NOT per-user. Synced between nodes via HTTP pull (not Raft log). Deduplicated automatically. A blob of 4 KiB or more may be stored zstd-framed (`storage.compress_blobs`, `internal/store/blobcompress.go`; the name stays the SHA-256 of the raw message, every reader through `BlobStore.Get/Size/Verify` sees raw bytes, `Stat`/`Walk`/`Stats` are on-disk sizes). Only `BlobStore` reads or writes the file format; an older binary cannot read a compressed blob (`docs/design/keyspace.md`).
- **SQLite + Bleve** = derived query indexes. Per-user databases. Rebuildable from Pebble + blobs.

Backup = export Pebble keys + copy referenced blobs. Restore = write blobs, replay keys, rebuild indexes.

The per-user Bleve index stores no body or subject text and keeps no term vectors
(`docs/design/search.md`).

### Server Startup (internal/agent/agent.go)

The `Agent` struct is the central orchestrator. Config is loaded and validated in
`cmd/bongo` (viper: CLI flags > the few `BONGO_*` env vars > HCL file > defaults) before
`NewAgent` runs. Startup order:
1. `NewAgent`: storage (Pebble, BlobStore, MetadataManager per-user SQLite, SearchManager
   per-user Bleve), then Raft for `server` and `dev` (in-memory transport, no port, unless the server has peers; dev: in-memory snapshots,
   Pebble-backed log in a temp dir). The `agent` role returns before storage. Before raft
   starts, `NewRaftNode` skips raft's snapshot restore unless Pebble is behind the newest
   snapshot, and rebuilds SQLite and Bleve (mail, contacts and events) from Pebble, after resetting per-user Bleve indexes built with an older mapping, unless the last run left the
   clean-shutdown marker `{data_dir}/derived-indexes.clean` at the current applied index
   and the `metadata` and `search` directories existed before the stores opened
   (`internal/cluster/startup.go`). The start removes the marker; `Shutdown` writes it after
   the index worker drains and the index stores close.
2. `Run`: HTTP router built, wait for a Raft leader, gossip, FSM indexer, blob sync, then SMTP,
   queue worker, reminders, IMAP, POP3 (protocols only when Raft is running), dev admin user,
   orphan GC and usage recompute, control listener, and finally the public web server.

Graceful shutdown: HTTP > SMTP > IMAP > POP3 > LDAP directory > agent registration > workers > gossip > Raft > indexer > search >
metadata > Pebble.

### Request Flow (HTTP)

```
Request → chi router → SecurityHeaders → InjectSourceURL → Compress →
  RequireAuth (HMAC-SHA256 cookie) → Require2FA → InjectLocale → RequireSameOrigin →
  InjectCSRF → RequireCSRF → Handler → Store (Pebble/Blobs) → Templ template → Response
```

RequireCSRF does not enforce in the dev role. Admin routes add `RequireAdminOrDomainAdmin`;
the quarantine pages use `RequireAdmin` (global admins only). CalDAV/CardDAV use HTTP Basic
Auth with a lockout limiter instead of cookies.

### Key Architectural Patterns

**RaftApplier interface**: All writes go through Raft consensus. Handlers never write to Pebble directly — they call `ApplyCommand()` which serializes a `RaftCommand` protobuf (PUT/DELETE) through the Raft log. The FSM applies committed entries to Pebble. Multi-key operations travel as composite commands under synthetic key prefixes (`/__mailbox_{append,assignid,copy,create,delete,deliver,expunge,move,rename,subscribe,update,xfer}__/`, `/__queue_move__/`, `/__bayes_train__/`, `/__acl__/`, `/__apppassword_touch__/`, `/__apppassword_ticket__/`, `/__user_usage__/`, `/__group__/`, `/__profile_admin__/`) that the FSM expands.

**Handler dependency injection via setters**: Handlers receive stores via `SetXXX()` methods, enabling nil-check graceful degradation on edge nodes:
```go
func (h *MailHandler) SetApplier(applier store.RaftApplier) { h.applier = applier }
func (h *MailHandler) SetThreadStore(ts *store.ThreadStore) { h.threads = ts }
```

**FSM side effects**: On Apply(), the FSM enqueues search indexing (Bleve) for a single async worker (`FSM.StartIndexer`; inline only when no worker is started), blob sync enqueueing, and IMAP notifications for new mail.

**Templ + HTMX + Alpine.js**: Templates compile to Go functions (`templ generate` required). HTMX handles interactivity, Alpine.js for reactive data binding. No JS build step.

### Certificate reload

Web, SMTP, IMAP and POP3 serve certificates through `security.CertHolder`
(`internal/security/certholder.go`): SIGHUP and a 60-second poll reload a changed pair,
a bad pair keeps the old certificate, and with `web.tls.acme` on, ACME feeds static
holders. `cluster.tls` also secures Raft and peer traffic and is read once. Details:
`docs/design/tls.md`.

### Server Roles

- `server` — Raft voter, storage, all protocols. 3 or 5 form a quorum.
- `edge` — Intended stateless proxy. Incomplete: it opens local stores but starts no Raft and therefore no SMTP/IMAP/POP3 listeners, and no forwarding exists.
- `agent` — Intended remote processor. Incomplete: a `server` node accepts registrations only with `agent_server.enabled` (off by default); nothing is dispatched and `DepositMessage` stays closed. Details: `docs/design/roles.md`.
- `dev` — All-in-one, single node, ephemeral storage. Zero config.

## Pebble Key Space

One line per key. The full description of each key (fields, writers, mixed-version
behaviour) is in `docs/design/keyspace.md`; read it before adding or changing a key,
and add new keys there and here. Keys marked **(command only)** are written only by
the named composite command: never Put them directly.

```
/user/{user_id}/profile              → UserProfile protobuf (fields 19 auth_source, 20 client_certificates; is_admin of a directory account via /__profile_admin__/)
/user/{user_id}/mail/{guid}          → MailMeta protobuf + BlobRef
/user/{user_id}/event/{guid}         → Event protobuf (ical_raw inline, NOT a blob)
/user/{user_id}/contact/{guid}       → Contact protobuf (vcard_raw inline, NOT a blob; vcard_raw is the source of truth for contact groups)
/user/{user_id}/addressbook/{guid}   → AddressBook protobuf (the default book has no key)
/user/{user_id}/task/{guid}          → Task protobuf (VTODO; ical_raw inline, NOT a blob)
/user/{user_id}/calendar/{guid}      → calendar metadata, publish state and subscription (publish_token and source_url are secrets)
/user/{user_id}/mailbox/{name}/meta  → mailbox metadata (uid_next, uid_validity, id) (command only)
/user/{user_id}/mailboxid/{id}       → mailbox name, raw bytes (command only: /__mailbox_assignid__/, moved by rename and delete)
/user/{user_id}/mailbox/{name}/msg/{uid} → MailboxMessage (flags, tags, mail guid) (command only: flags and tags via /__mailbox_update__/)
/user/{user_id}/preferences          → user preferences (field 22 self_contact_guid)
/user/{user_id}/sharedunsub/{owner_id}/{mailbox_id} → empty; user unsubscribed from a shared folder
/user/{user_id}/rule/{guid}          → FilterRule
/user/{user_id}/tag/{name}           → TagMeta protobuf
/user/{user_id}/addrverify/{address} → send-as verification challenge
/user/{user_id}/sendlog/{send_id}/{step} → web compose send step done (40 bytes)
/user/{user_id}/schedinbox/{nanos}-{id} → CalDAV schedule inbox item (iTIP text, at most 500)
/user/{user_id}/bayes/...            → Bayes counts, trained count, per-message category (command only: /__bayes_train__/)
/user/{user_id}/fwdtarget/{address}  → verified forwarding target
/user/{user_id}/fwdverify/{address}  → pending forwarding verification
/user/{user_id}/apppassword/{id}     → AppPassword protobuf (last_used_at only through /__apppassword_touch__/)
/user/{user_id}/devicelink/{hex(sha256(token))} → AppPasswordTicket (redeemed only through /__apppassword_ticket__/consume)
/user/{user_id}/fetch/{guid}         → FetchAccount (sealed credential; single writer: the user's web requests)
/user/{user_id}/fetchstate/{guid}    → FetchState (single writer: the leader worker)
/user/{user_id}/fetchseen/{guid}/{32 hex} → FetchSeen (single writer: the leader worker)
/user/{user_id}/usage                → int64 LE recomputed storage (command only: /__user_usage__/)
/user/{user_id}/vacation/sent/{hash} → last vacation reply to a sender
/user/{user_id}/remindersent/{event}/{occurrence} → email reminder sent
/system/domain/{domain}              → domain config (and /dkim, /quota, /usage, /owner, /alias_of, /disclaimer, /attachment_policy, /journal below it)
/system/domain_admin/{domain}/{user_id} → domain-admin grant marker
/system/alias/{alias}                → alias → target user
/system/catchall/{domain}            → catch-all target
/system/acme/{account/..,cert,challenge/..,state} → ACME account, certificate, challenges, backoff (leader's issuer only; never logged)
/system/address/{address}            → AddressRecord: owning user, or kind "group" with group_id
/system/group/{group_id}             → Group protobuf (command only: /__group__/)
/system/groupmember/{user_id}/{group_id} → member index (command only: /__group__/)
/system/settings/require_2fa         → global 2FA policy flag
/system/settings/{area}              → web-editable settings, one protobuf per area (rspamd password: never logged or shown)
/system/instance_id                  → 32 hex, sent only to the update endpoint, never logged
/system/update_check                 → JSON updatecheck.Record
/system/raft/applied_index           → last applied Raft index
/system/migration(s)/...             → one-time migration markers
/acl/{kind}/{owner_id}/{resource_id}/{grantee} → Grant protobuf (command only: /__acl__/)
/aclrev/{grantee}/{kind}/{owner_id}/{resource_id} → reverse marker (command only: /__acl__/)
/queue/pending/{unix_ts}-{id}        → queued outbound message
/queue/bounced/{id}                  → bounced outbound message

# Blob store (content-addressable, separate from Pebble)
/data/blobs/{2 hex}/{2 hex}/{sha256-hash} → raw file content (a blob at the older one-level path /data/blobs/{2 hex}/{sha256-hash} is still read and moved by a background pass; docs/storage.md)
```

Only MailMeta and the outbound queue reference blobs; events, contacts and tasks are
inline. The authoritative list is `knownBlobBearingFields` in
`internal/agent/blobref_enumeration_test.go` (send log and blob references in detail:
`docs/design/keyspace.md`).

Blob lifecycle: background GC does mark-and-sweep, deletes unreferenced blobs older than 1 hour.
The GC is the ONLY component that deletes blobs. They are content-addressed and shared across
users, so a byte-identical message delivered to several people is one blob — deleting it from any
single owner's code path destroys everyone's copy. The reference set spans Pebble mail, the
outbound queue, and the on-disk spool.

## Feature design notes

The detailed rules for each feature are in `docs/design/`. **Before changing code in a
feature's files, read its note**: the notes hold the invariants, the refusal orders and
the accepted limitations that reviews check. One line per feature here says where the
note is and the rule that most often goes wrong.

**Sharing** (`docs/design/sharing.md`): grants, address books, shared folders, shared inboxes.
- Grants (`/acl/`, `/aclrev/`) are written only by `/__acl__/`; effective rights come only from `ACLStore.EffectiveGrant`, re-read on every request, never cached; group grants are accepted, user grants pending.
- Shared folders over IMAP resolve through `session.resolve`; a folder without an accepted `l` grant answers exactly like a missing one (no existence oracle). On the web, `/shared/mail/...` calls `resolveSharedFolder` on every request.
- Address books: CardDAV and the web resolve a shared book on every request; every shared failure is the same 404.
- Shared inboxes: never able to log in; folder access is real grants synced by `SyncSharedInboxGrants`; send-as is membership (`CanSendAs`), "is this me?" is `CanSendAsOwn`.
- Cross-owner COPY and MOVE are one `/__mailbox_xfer__/` command; mailbox ids only through `/__mailbox_assignid__/`.

**Mail** (`docs/design/mail.md`): groups, header views, S/MIME, unsubscribe, attachment policy, journaling, greylisting, Bayes, usage.
- Groups are expanded at RCPT and by web compose, never in the pipeline; `/__group__/` is the only writer of groups.
- S/MIME: the verdict is bound to the displayed bytes; the package must not import `net`.
- Unsubscribe: one-click only after DKIM verifies on click; the server never fetches a non-one-click URI.
- Attachment policy: a byte-span walker, never enmime directly; stripping makes a new blob.
- Journaling happens at acceptance; a report that cannot be written fails the message with a temporary error.
- Greylisting is in memory and gossip only, never Raft or Pebble.
- Outbound: MX hosts are dialled only through `netx.NewMXDialer`; a DNSSEC error is never read as "unsigned"; recipients that have the message are pruned before a retry.
- IMAP and POP3 reserve memory through `internal/membudget` before they read a message; LIST patterns go through `listMatcher`, never the library matcher.
- Header views and participants are node-local SQLite; `SetMailHeaders` owns the participants table.

**Authentication** (`docs/design/auth.md`): app passwords, device links, client certificates, LDAP.
- Protocol credentials are verified only through `LocalAuth.AuthenticateProtocol` (one bcrypt compare on every branch, except a DAV request whose exact credential verified within the last five minutes: `AuthenticateDAV`, docs/design/auth.md); log protocol user names only through `auth.LogUsername`.
- App password last-used and device-link redemption are conditional composite commands, never a Put of the record.
- Client-certificate login is decided in the application; the listener requests and never verifies, and no proxy header is read.
- LDAP: a local account never touches the directory; the admin flag syncs only through `/__profile_admin__/`; the directory listener's BER decoder is hand written and bounded.

**Fetch** (`docs/design/fetch.md`): the credentials key never enters Pebble, a backup or the data dir; every connection goes through `netx.MailDialer`; TLS only; no server text is kept.

**Backup, restore and export** (`docs/design/backup-export.md`): node-local files, no keys; restore writes only through existing commands plus `/__mailbox_expunge_uids__/` and never touches the profile, password hash or TOTP secret.

**Contacts import and export** (`docs/design/contacts.md`): the whole file is validated before the first write; the write phase is not atomic and compensates.

**Calendar subscriptions and DAV limits** (`docs/design/calendar.md`): subscriptions are read-only for everyone and fetched through `internal/netx`; every object a DAV backend returns is charged through `internal/davlimit`, and time ranges never go to go-webdav.

**Web-editable settings** (`docs/design/settings.md`): precedence is file, then store, then default, per key; `settingsApplier` is the only writer of the live state; credentials are write-only.

**Certificates and ACME** (`docs/design/tls.md`): `security.CertHolder` per listener group; ACME issues only from the leader's timer, never from a handshake (no autocert).

**Search index** (`docs/design/search.md`): the per-user mapping stores no text and keeps no term vectors; a mapping version file triggers one rebuild.

**Edge and agent roles** (`docs/design/roles.md`): incomplete; agent registration only, `DepositMessage` stays closed.

## Mixed versions and composite commands

Production runs one node and 1.0 is single node (clustering is 2.0), but the code still
keeps replicas consistent. The rule for any change:

- A new synthetic command, proto field, config block or key must say what an older
  binary does with it, in the feature's design note. An older node stores an unknown
  synthetic command as a literal key and an unknown config block stops it at startup,
  so the usual answer is "upgrade every node before using it".
- Every test applier that can see a composite command needs the matching
  `Is*SyntheticCommand` dispatch, serialised as the FSM is. Without it the command is
  stored as a literal key and negative tests pass vacuously: assert the keys the
  command should write actually exist.
- The FSM never reads the clock or randomness: callers put times and ids in the payload.

| Command prefix | What it does | Note |
|---|---|---|
| `/__acl__/` | grants and reverse markers in one batch | sharing.md |
| `/__mailbox_*__/` | append, assignid, copy, create, delete, deliver, expunge, move, rename, subscribe, update, xfer | sharing.md (xfer, assignid, create, update) |
| `/__mailbox_expunge_uids__/` | expunge by explicit UID, for restore and UID EXPUNGE; the flag-based expunge ignores any body | backup-export.md |
| `/__group__/` | distribution groups, address record and member index | mail.md |
| `/__user_usage__/` | per-user usage, conditional on the profile | mail.md |
| `/__bayes_train__/` | Bayes counts | mail.md |
| `/__apppassword_touch__/`, `/__apppassword_ticket__/` | last-used and device-link redemption, conditional | auth.md |
| `/__profile_admin__/` | LDAP admin-group sync of `is_admin`, conditional | auth.md |
| `/__queue_move__/` | outbound queue moves | - |
## Key Technology Choices

| Component | Technology |
|-----------|-----------|
| CLI | spf13/cobra |
| Config | hashicorp/hcl + spf13/viper |
| Storage | cockroachdb/pebble (data), modernc.org/sqlite (index), blevesearch/bleve (FTS) |
| Consensus | hashicorp/raft + hashicorp/memberlist (gossip) |
| Protocols | emersion/go-smtp, emersion/go-imap v2, emersion/go-webdav |
| MIME | emersion/go-message + jhillyerd/enmime |
| HTTP | go-chi/chi v5 |
| Templates | a-h/templ |
| Frontend | HTMX + Alpine.js (CSP build) + Sortable.js, all vendored locally; first-party rich editor for the composer (`richeditor.js`, contenteditable); Geist fonts |
| Serialization | Protocol Buffers (Pebble values, Raft commands) |

## Conventions

- **Packages:** `internal/` for all private code. Public API only in `cmd/`.
- **Errors:** Wrap with `fmt.Errorf("context: %w", err)`. No sentinel errors unless needed for `errors.Is()`.
- **Interfaces:** Define at the consumer, not the implementer. Storage, auth, and antispam backends are interfaces.
- **Testing:** Table-driven tests. `t.TempDir()` for storage tests. `httptest` for handlers. `-race` always. Full-stack integration tests in `test/integration/`.
- **Naming:** Go standard — `camelCase` unexported, `PascalCase` exported. No abbreviations except well-known (SMTP, IMAP, etc.).
- **Config:** All values have sensible defaults. Dev mode requires zero config.
- **Imports:** stdlib, then third-party, then internal (separated by blank lines).
- **Protobuf:** Definitions in `proto/bongo/v1/`, compiled `.pb.go` files in same directory.
- **Static assets:** Always local minified files in `internal/web/static/` — never CDN links.

## Learnings

### Store Patterns
- New store structs follow the TagStore/MailboxStore/PreferenceStore pattern: pebble field for reads, applier field for Raft writes, 5s timeout on all ApplyCommand calls.
- SQLite schema uses `CREATE TABLE IF NOT EXISTS` + `CREATE INDEX IF NOT EXISTS` — idempotent, no migration system.
- Junction table "replace all" semantics: DELETE-then-INSERT in a single transaction.
- Per-user aggregate limits (e.g. 100 tags/user) enforced via prefix scan helper at handler layer, not inside mutation functions.
- `directApplier` (in `mailbox_test.go`) is reused across all store package tests.

### Search Patterns
- Bleve keyword field (`NewKeywordFieldMapping()`) for exact-match filtering — prevents "news" matching "newsletter". Standard text field would tokenise.

### Validation Patterns
- Regex `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$` handles single-char names correctly (inner group optional). Alternative `^[a-z0-9][a-z0-9-]*[a-z0-9]$` would reject single-char.

### Architecture Patterns
- Three-tier update for metadata changes: Pebble (via Raft, source of truth), SQLite (derived index), Bleve (search index). Secondary indexes are best-effort (non-fatal on error).
- Pipeline tag flow: rules stage accumulates in `QueueEnvelope.PendingTags`, deliver stage applies via `store.AddTags` before Raft write.
- Pipeline forwarding flow: rules stage "forward" action and account-level `ForwardAddress` preference both append to `QueueEnvelope.ForwardAddresses`. Deliver stage enqueues an `OutboundMessage` via `ForwardQueuer` after local delivery. `ForwardKeepCopy=false` skips local delivery. Forwarding errors are non-fatal (logged as warnings).
- IMAP keyword convention: `$` prefix for custom keywords. `separateFlags()` splits system flags from keywords, `tagsToIMAPKeywords()` adds prefix.


### Admin settings pages
- `/admin/settings` and `/admin/settings/{area}` (one static route per `store.SettingsAreas` entry, GET and POST) are global-admin only: every handler in `internal/web/handlers/admin_settings.go` calls `requireGlobalAdmin` first, before reading the service. They build on `Agent.SettingsService()` through a getter func (never `a.Settings`, nil until first use) and do not change store semantics. The form sends only fields that differ from the effective value, never a credential unless one was typed, and passes a crafted file-key POST on so the store refuses it with `set_in_file`. Errors are translated from `FieldError.Code` (`adminSettings.err.<code>`); a new code needs a message in every locale. Credentials are never rendered, echoed or logged.

### UI Patterns
- Alpine.js `fetch()` for JSON API endpoints; HTMX for HTML fragment swaps. Don't use HTMX for JSON-returning endpoints.
- Chi route ordering: static segments (`/mail/tag/{name}`) must be registered before wildcard segments (`/mail/{mailbox}`).

## Repo-Specific Guardrails

- **Never expose `/internal/*` routes on the public web router without real protection.**
  Naming a route "internal" is not a security boundary. Internal control-plane endpoints must either live on a private listener, require explicit auth, or both.

- **Do not ignore `ApplyCommand()` or other persistence errors on user-visible write paths.**
  If the request would be shown as successful to a user or admin, write failures must normally fail the request. Best-effort writes are allowed only when:
  1. the code comment says the write is best-effort,
  2. the user-visible behavior still makes sense without it, and
  3. the failure is logged with context.

- **Do not claim multi-step Raft mutations are atomic unless they actually are.**
  Many mailbox/message operations update multiple keys. If a flow uses multiple `ApplyCommand()` calls, either:
  1. implement a composite command,
  2. add compensation/rollback logic, or
  3. document the partial-failure semantics explicitly.

- **Do not trust `X-Forwarded-For` by default.**
  Only trust forwarded client IP headers when the request came from a configured trusted proxy. Shared helper logic should be used instead of duplicating ad hoc parsing in handlers and middleware.

- **Set cookie security policy explicitly.**
  Auth-related cookies should not rely on browser defaults for `SameSite`. New auth or setup cookies must set `HttpOnly`, `Secure` where appropriate, and an explicit `SameSite` value.

- **All cookie-authenticated mutating routes need CSRF protection or strict origin validation.**
  POST/PUT/DELETE routes behind session cookies should not depend on browser defaults alone.

- **Never log secrets, tokens, generated passwords, or session material.**
  This includes session secrets, recovery material, API keys, and other values that can be replayed.

- **HTTP servers should have explicit timeouts.**
  New `http.Server` instances should set sensible `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `IdleTimeout` values unless there is a documented reason not to.
