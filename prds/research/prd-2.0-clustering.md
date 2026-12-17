# PRD: Bongo 2.0, clustering at scale (stub)

Status: research stub. Started by the operator's request on 2026-11-29, after
1.0 was defined as single node (`prds/research/prd-1.0-criteria.md`, decision
1). Not ready for import: sections 3 and 4 are outlines to be filled once 1.0's
storage and performance measurements exist.

## 1. Introduction / Overview

Bongo's cluster today is replication, not distribution. Every write goes
through one Raft group, and every node holds every user's metadata (Pebble),
every message body (blob store, synced by HTTP pull) and every derived index
(per-user SQLite and Bleve, rebuilt locally). Adding a node adds a copy, not
capacity: a cluster can hold no more mail, and take no more writes, than its
smallest node. `SECURITY.md` says clusters have not run in production, there
is no background catch-up for message bodies a node missed while it was down,
and nodes are not version-aware, which is why so many releases carry an
"upgrade every node first" rule.

2.0 makes a cluster able to hold a user base larger than one machine, and to
lose a node without losing service or data.

The original Bongo did not solve this either: its store agent kept one
directory per user on one machine, with no sharding or replication in the
store (bongo-orig `src/agents/store`; see the 1.0 PRD, section 6).

## 2. Goals (draft)

- A cluster's capacity grows with its nodes: users are spread across shard
  groups, each holding only its own users.
- A node can be lost and replaced with no data loss and a bounded
  interruption for the users on its shard.
- Mixed versions are supported during a rolling upgrade, so the "upgrade
  every node first" rules go away.
- The edge and agent roles do the jobs their names promise.

## 3. Themes (outline, not yet stories)

### A. Version-aware nodes and rolling upgrades
- Nodes announce their version; a feature that writes a new command or key
  is enabled cluster-wide only when every node supports it (feature flags in
  Raft).
- Replaces every per-feature mixed-version guardrail in CLAUDE.md.
- Precondition for everything else here.

### B. Correct replication on today's model
- Background catch-up for blobs missed while a node was down, verified
  against the reference set.
- A production multi-node run (three nodes), with failover and node
  replacement documented and tested.
- The Raft address problem after a moved data directory (load-test dry run
  finding 14).
- Account export state is node-local (`{data_dir}/exports/`): the page and
  download work only on the node that ran the export (from v0.17 8.2, moved
  by US-R3).
- `bongo backup` reads on the node that runs it; a follower can lag the
  leader (from v0.17 8.2, moved by US-R3).

### C. Sharding users
- A placement directory (user to shard group), itself replicated, read on
  every request routing decision.
- One Raft group per shard (multi-Raft), each with its own Pebble key range,
  blobs and derived indexes.
- Request routing: protocols and the web answer on any node and forward to
  the user's shard, or a front tier (the edge role) routes by user.
- Cross-shard operations: sharing (grants across owners), distribution
  groups and shared inboxes whose members sit on other shards, cross-owner
  COPY and MOVE, journaling. Each needs a design: today they are single
  composite commands in one Raft log.
- Moving a user between shards, online.

### D. Blob storage that scales
- Optional object storage (S3-compatible) for blobs. Blobs are already
  content-addressed and immutable, which fits object storage; the GC and
  the reference set must work against it.
- Pack files for small blobs, if the 1.0 study (US-S6) recommends them and
  they were not built in 1.x.
- Cross-shard deduplication: decide whether a blob shared by users on two
  shards is stored once (shared object store) or once per shard.

### E. Edge and agent roles
- `prds/research/prd-remote-agents.md` folds in here: an edge node that
  terminates protocols and routes, and remote agents for SMTP, anti-spam and
  anti-virus, including a safe `DepositMessage` (today it trusts caller
  flags and stage results) and dispatch.
- The agent registration listener (`agent_server`, off by default, mTLS)
  has no connection cap and no log rate limit (moved by US-R3).

### F. Directory limits at cluster scale
- With sharding, each shard's file layout follows 1.0's US-S6; this theme
  only checks the layout holds at the per-shard user counts 2.0 targets.

## 4. Non-Goals (draft)

- Multi-region active-active writes.
- Changing the protocols users see.

## 5. Open Questions

1. What user count and mail volume must one 2.0 cluster hold? This sets
   whether sharding (C) is needed at all, or whether B plus object storage
   (D) is enough for the target.
2. Multi-Raft in-process (one binary, many groups) or one Raft group per
   process?
3. Routing: any node forwards, or a dedicated edge tier?
4. Object storage as the only blob backend in clustered mode, or optional
   beside local disk?
5. Which cross-shard features (sharing, groups, shared inboxes) must work
   across shards in 2.0, and which can require users on the same shard?

## 6. Inputs to collect before this PRD is filled in

- 1.0's storage and performance measurements (US-S1, US-P1, US-S6) and the
  pack-file study.
- A three-node run of the current cluster under the load-test plan.
- A survey of how other mail servers shard (Dovecot director and
  proxy, Stalwart's cluster mode, Cyrus Murder), as a research note.
