# PRD: Reading DMARC reports in the web UI

Status: research. Added by the operator on 2026-12-17. Release: v1.1 (after
1.0; the 1.0 release candidate takes no new features). Scope chosen by the
operator: aggregate summary, sending sources, alerts and failure reports.

## 1. Introduction / Overview

A domain that publishes a DMARC record receives XML reports from the large
mailbox providers: daily aggregate reports (`rua`, RFC 7489 section 7.2) and,
from the few providers that still send them, per-message failure reports
(`ruf`, RFC 7489 section 7.3 and RFC 6591). Today they arrive as zipped or
gzipped XML attachments that nobody reads. Reading them tells an admin
whether mail from their domain passes SPF and DKIM, which servers send as the
domain, and when a forger or a misconfigured service starts to.

## 2. Current state (checked against `main` on 2026-12-17)

- The DNS guide on `/admin/domains` recommends
  `v=DMARC1; p=none; rua=mailto:postmaster@<domain>`
  (`internal/web/handlers/dns_guide.go`, `admin.go`). Reports for a domain
  set up from the guide already arrive in its postmaster mailbox. No `ruf`
  address is recommended.
- Bongo verifies DMARC on inbound mail but sends no reports of its own.
- Nothing parses report attachments. The attachment policy walker
  (`docs/attachment-policy.md`) and enmime are the existing MIME readers.

## 3. Goals

- An admin sees, per domain, whether its mail passes DMARC and which sources
  fail, without opening a single XML file.
- Reports are read from mail already delivered; no new address, DNS change
  or external service.
- A new failing source or a drop in the pass rate is visible on the `/admin`
  dashboard.

## 4. User Stories (candidates)

### US-D1: Reports are found and parsed
- [ ] Mail in a configured report mailbox (default: the postmaster address of
      each hosted domain) is recognised as a DMARC aggregate report by its
      attachment type and XML root, from zip, gzip or plain XML.
- [ ] Decompression is bounded (size and ratio limits, one file per zip) and
      the XML parser refuses entities and DTDs; a bad report is counted and
      skipped, never an error page.
- [ ] Parsed records are a derived index: rebuildable from the mail, removed
      when the report mail is expunged, not a Raft write per record.
- [ ] A report for a domain the server does not host is ignored.

### US-D2: Aggregate summary per domain
- [ ] `/admin/dmarc` lists hosted domains with reports in a chosen period:
      messages reported, DMARC pass rate, SPF and DKIM aligned pass rates.
- [ ] A domain page shows the same over time (per day) and per reporting
      organisation, with the published policy each report saw.
- [ ] Global admins see every domain; a domain admin sees only their own.

### US-D3: Sending sources
- [ ] Per domain, a table of source IPs with reverse DNS, message count,
      SPF and DKIM results and alignment, and the header from and DKIM
      domains reported.
- [ ] Sources that pass are separable from those that fail, so an unknown
      sender or a service without DKIM stands out.

### US-D4: Alerts
- [ ] The `/admin` dashboard shows a notice when a domain has a source not
      seen before that fails DMARC, or its pass rate falls below a threshold
      (default to be set from real data).
- [ ] Alerts are derived from the index, need no new background service on a
      timer beyond the existing workers, and can be dismissed per source.

### US-D5: Failure reports
- [ ] `ruf` reports (RFC 6591 `message/feedback-report` with
      `Feedback-Type: auth-failure`) are recognised in the same mailbox and
      listed per domain: time, source IP, failed checks, reporting
      organisation.
- [ ] They carry the headers (and sometimes the body) of a real message, so
      only global admins and the domain's admins can open one, nothing from
      them is logged, and the list shows no subject or body text. The design
      note says how long they are kept.
- [ ] The DNS guide says how to add `ruf` and that few providers send it.

## 5. Non-Goals

- Sending DMARC reports for mail Bongo receives.
- Forwarding reports to an external analysis service.
- Changing a domain's DNS from the UI.
- Reports for domains the server does not host.

## 6. Open questions

1. Where reports are read from: only the postmaster mailbox, or any mailbox
   an admin names per domain (some admins point `rua` at a separate address).
2. Where the index lives: the system SQLite database or per-domain files;
   what a rebuild costs with a year of reports.
3. Whether the report mails stay in the mailbox after parsing, move to a
   folder, or are left alone (left alone is the default assumption).
4. The alert threshold and what counts as "a new source" (IP, /24, or
   reverse DNS domain).
5. Retention of failure reports.

## 7. Technical considerations

- The parser reads untrusted, compressed XML from anyone who can send mail
  to postmaster: bounded readers, no external entities, and fuzz tests.
- Parsing happens off the delivery path (index worker or a scan of the
  mailbox), so a slow or hostile report never delays delivery.
- Mixed versions: an index only, no new keys or synthetic commands are
  expected; if a key is added, the design note says what an older binary
  does with it.
