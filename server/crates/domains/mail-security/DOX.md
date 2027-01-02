# Mail security (F06, #320..#328)

`setjoin-mail-security` depends on foundation crates. `src/http/mod.rs`
maps method and path to an action and a permission gate. The gateway
installs that handler as one `Intercept` and supplies a `TxFactory`,
a `MailSecurityWorkerPort`, and startup settings. Worker moderation
takes an `AdminPermissionProof`, a typed action, a target and an operation
ID. Queue and quarantine commands preserve reducer scope
checks. Business authority stays in reducers. The actor and mailbox come
from sealed principals
(`UserPrincipal`, `MailboxPrincipal` capabilities, `AdminPermissionProof`) minted through
`TxFactory`; path ids, query strings and bodies name targets and never grant authority.
All SQL statements are static typed `SqlContract` entries in `src/sql.rs` (`SQL_CONTRACTS`).
Under [ARCH-041](../../../../docs/adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md),
the [HTTP input and error contract](../../http-wire/DOX.md) governs validation and
Problem Details. The [S/MIME](slices/smime.md), [IP rule](slices/threat.md),
[trace](slices/trace.md) and [link audit](slices/dlp.md) tests cover rejected
inputs and the resulting database state.

[HTTP wire](../../http-wire/DOX.md) quotes JSON strings, appends the response
newline, compacts stored JSON and escapes XML for aggregate DMARC reports.
Trace and threat parse signed decimal page values through `signed_decimal`
in `src/lib.rs`. Whitespace and overflow select the defaults. Trace accepts
limits 1 through 200, defaults to 50 and clamps offsets to 0 through 1,000,000.
Threat caps positive limits at 500, defaults to 100 and accepts nonnegative
64-bit offsets. Both default the offset to zero.

`src/worker` owns the DMARC and TLS report runners, S/MIME trust
invalidation and spam training. The gateway supplies listener and timer
lifecycles, mail delivery, object storage and worker-credential SQL.
`cargo test -p setjoin-mail-security --test domain_seams` checks
these interfaces. Run `suite_serial_mailsec_jmap` for HTTP and database
behavior and `suite_serial_drain` for worker effects.

## Slice map

The [gateway tests](../../../bins/setjoind/tests/suite_serial_mailsec_jmap.rs)
check mounted routes and their database effects.

| Slice | Routes | State |
| --- | --- | --- |
| `quarantine` (#320, `src/quarantine.rs`) | 9: `/quarantine`, `/quarantine/count`, `/quarantine/{id}/release|reject`, `/admin/quarantine`, `/admin/quarantine/stats`, `/admin/quarantine/{id}/preview|release|reject` | ON |
| `queue` (#321, `src/queue.rs`) | 4: `/admin/queue`, `/admin/queue/summary`, `/admin/queue/{id}/retry|bounce` | ON |
| `spam` (#322, `src/spam.rs`) | 15: `/admin/spam*`, `/settings/senders*`, `/settings/trusted-senders*`, `/settings/sender-control*`, `/settings/external-sender`, `POST /report` | ON (routes; trainer worker #451) |
| `tls` (#323, `src/tls.rs`) | 6: `/admin/tls/*`, `/admin/outbound-tls-policy` | ON |
| `dmarc` (#324, `src/dmarc.rs`) | 4: `/admin/dmarc/*`, `/admin/auth-log` | ON (plus the `dmarc-report` worker, `src/worker/dmarc_report.rs`) |
| `dlp` (#325, `src/dlp.rs`) | 6: `/admin/dlp/patterns`, `/admin/anti-phish`, `/admin/link-protect/audit`, `GET /link-protect` | ON |
| `threat` (#326, `src/threat.rs`) | 4: `/admin/threat/{view}`, `/admin/threat/ip-rules` (GET, POST), `DELETE /admin/threat/ip-rules/{id}` | ON |
| `trace` (#327, `src/trace.rs`, `src/received.rs`) | 4: `/admin/trace`, `/admin/trace/export`, `/admin/trace/{messageId}`, `GET /messages/{emailId}/trace` | ON |
| `smime` (#328, `src/smime.rs`) | 4: `/admin/smime/trust-anchors*`, `GET /user/cert-status` | ON (plus the `smime-trust-listener` worker) |

The gateway mounts `GET /link-protect` at the root and all other routes at
`/api`. `bins/setjoind/tests/mailsec_oracle` seeds isolated accounts and
checks every response against the route contract, including repeated calls.
`checks.rs` compares all observed rows, admin audits, absence of operation receipts and
notifications. It bounds generated timestamps by the database clock around
the request. Filter by `mailsec_<slice>::` in that suite. A blocked-read test
releases the lock after the error and repeats the request through the same pool.

## Mail sensitivity labels

[U01 Stage A (#985)](src/sensitivity_label_guard.rs) checks an author's
selection against up to 128 organization policies for one message revision.
Ordinary and advisory entries impose no action limits. Enforced entries require
protected copies and confirmed controls for every resolved recipient (1–1,000).
Missing or mismatched grants reject the whole plan. `Plan::check` verifies
recipient, scope and copy mode for delivery, forwarding, download, export
(same rule as download) and printing. Replan new forward destinations.
This in-memory guard rejects Purview claims. Live enforcement, export behavior
and Outlook Classic comparisons remain unverified.

## Attachments and receipts

[A16 Stage A (#982)](src/attachment_receipt_guard.rs) lives in
`setjoin-mail-security`. For one message generation and recipient, `plan` checks
current access and scan results, decoded sizes, SHA-256, forwarded copies,
filenames and inline image bindings. Any denial withholds the entire preview.
The caller supplies the outer S/MIME verdict and authenticated reports.
Delivery and read requests never establish display. Recipient policy and consent
only determine eligibility for the existing receipt reducer.

[Synthetic unit tests](src/attachment_receipt_guard/tests.rs)
cover this offline plan. No runtime wiring or delivery. Isolated Outlook Classic
comparison with test certificates and inboxes remains unverified.

## Protected mail (U14 Stage A #1022)

[`protected_mail_guard`](src/protected_mail_guard.rs) lives in
[`setjoin-mail-security`](DOX.md) and reuses its
[outbound preflight](src/exchange_smime_facade.rs).
A plan checks S/MIME or exact OME rights. Release requires a current grant
and verified output for the same tenant, actor, mailbox, message, input,
credential revision and operation. Preview, body, individual attachments and
export require separate grants. Do-Not-Forward blocks plaintext export.
Failures stop sending or leave ciphertext opaque.

Synthetic checks model provider evidence only. Live encryption, decryption,
delivery and isolated Outlook Classic comparison remain unverified.

## Protected reads and receipts (U14 and A16 Stage B)

The [offline guard](src/protected_mail_verification_guard.rs) (#1022, #982)
requires a direct mailbox owner and rechecks both Stage A plans. The adapter
supplies authenticated output, CMS and report evidence for the exact view,
recipient and message generation. S/MIME requires pinned, current certificate
paths, fresh OCSP, RSA-OAEP with SHA-256 and AES-GCM. Signatures require
RSA-PSS or ECDSA with SHA-2. A warning blocks release and receipt claims.
[Unit tests](src/protected_mail_verification_guard/tests.rs) simulate provider
results. No runtime wiring, plaintext fallback or receipt dispatch.

## Mobile shared send (#1562)

The [offline guard](src/mobile_shared_send_guard.rs) checks the live delegation,
device binding and originators. From, envelope and DKIM domains must match exactly.

## Monthly report PDF draft

[I01 Stage A (#1178)](src/pdf_draft_guard.rs) takes a trusted monthly report
approval and the tenant's current domain allowlist. `DraftGuard::prepare`
requires one mailbox with an exact case-insensitive domain match, a `%PDF-`
prefix, at most 8 MiB and the approved SHA-256. It rejects auto-send and
returns only a `DraftOnly` borrowing the verified bytes. Reuse the guard across
retries. It records each admitted `(tenant_id, report_id, pdf_sha256)` in
memory and rejects duplicates even if the recipient changes. There is no
database, submission or runtime integration.

## Link notices

The [two link pages](src/http/link_protect_pages.rs) display the decision
and explanation before the complete escaped destination. Keep the domain
readable at mobile widths and use a visible focus outline. A block ends
the flow. A warning requires the original continuation control. Opening
a notice must never request the destination. Keep the link decision
tests and response framing checks in sync when the page size changes.

## Authorization

`requireMailPerm` accepts any of `domains.read|queue.read|reports.read|mail.pipeline|mail.security`.
`requireMailExport` needs `mail.export` and `requireSecurityWrite` needs
`security.write`. A permission refusal writes the durable `console.denied`
audit entry and returns 403. Audit read and export require an org-wide grant.

Quarantine list, stats, preview, release and reject restrict domain-scoped
admins to reachable mailbox owners for the route's permission. Preview and
actions return 404 for a row outside that scope. See the
[quarantine scope contract](#security-fix-quarantine-domain-scope-448-511).
User routes use the verified token's user in the ownership predicate of
each write.

## Slice `quarantine`

- Both lists order populated `items` by `quarantined_at DESC, id DESC` (#230).
  Negative user offsets clamp to zero. Counts, stats and previews return a
  500 problem on read or row decoding failure. A missing preview returns 404.
  A successful preview includes `fromAddr`, `html`, `quarantinedAt` (UTC seconds)
  and `subject`.
- `rust_mailsec_quarantine_release` and `rust_mailsec_quarantine_reject`
  run as scoped transactions with ownership in the UPDATE. User writes
  use mailbox scope and admin moderation uses the worker pool.
  Each release calls `release_quarantine_tags` and sends one `tag:{mailbox}`
  notification. User reject requires `rejected_at IS NULL` and soft-deletes.
  Admin reject hard-deletes. A missing message leaves the quarantine row
  unchanged. Bad IDs return 400. Processed or missing rows return 403 to
  a user and 404 to an admin.
- Tests include a comparison mailbox and check tag counters, journal entries,
  the exact state bump and the notification. A database trigger can inject
  an additional bump or suppress the notification on the isolated fixture.

## Slice `queue`

- Global queue reads require `requireMailPerm`. Retry and bounce require
  `queue.write` and accept domain-scoped grants. Denials are audited.
  Queue problems include the stripped path and `Content-Language` except for
  permission denials.
- List maps `failed|held|all` to fixed clauses and binds other statuses.
  `limit` accepts 1..200 and defaults to 50. `offset` clamps to 0..1,000,000.
  The result is an array, possibly empty. A NULL last error becomes `""` and
  `mailboxId` is nullable. Summary renders `oldestMinutes` as `"%.0f min"`.
- `rust_mailsec_queue_retry` and `rust_mailsec_queue_bounce` are
  worker operations. The same statement runs the DSN trigger and immutable
  status guard. A `sending` or `uncertain` row rejects both commands with
  404 and retains its delivery evidence without scheduling a DSN. The list
  exposes the original status and diagnostic, including an explicit
  `?status=uncertain` filter. Bouncing a delivered item returns 500 (BZ012). A repeated
  bounce returns 204. A missing or non-retriable item returns 404 and a
  non-integer ID returns 400. Neither operation emits an audit or notification.
  `tests/mailsec_oracle/queue.rs` verifies the queue and DSN rows together.

## Slice `spam`

- `src/http/input.rs` uses case-sensitive typed JSON objects. Reject
  duplicates, unknown fields and trailing data. Sender-control actions
  have a 64 KiB limit. V311 permanently enabled sender control.
  `POST /settings/senders/never-block` and `POST /report` return 409.
- Dashboard aggregates, model rows, trusted lists and external-sender reads
  must complete before success. A database failure, invalid required field
  or missing sender generation returns 500. Only absent external-sender
  overrides take defaults. Disabling a model for a missing user returns 500.
- Each model switch checks `admin_can_reach` in the write statement.
  List replacement, control read and control action call `sender_list_replace`,
  `sender_control_read` and `sender_control_action`. Preserve the operation
  digest format. Successful responses carry a positive generation and
  its quoted ETag. Reducer errors retain BZ006/300/301/302/303/304 details.
- `tests/mailsec_oracle/spam.rs` checks both accounts, audit, absence of operation receipts,
  operation digests, sender state, feedback outbox, tags and notifications.

## Slice `tls`

See [TLS settings, certificate import and outbound policy](tls.DOX.md#slice-tls).

The [TLS-RPT worker](src/worker/tls_rpt.rs) reports yesterday's UTC sessions
by policy domain and exact stored URI. [SMTP](../../protocols/smtp/src/outbound/DOX.md#transport-policy)
uses ASCII lowercase for domain discovery and recording. It fills a missing
or empty URI on conflict and keeps the first nonempty URI. Reports group
counts by policy type, ordered policy lines and MX patterns. Authenticated
nonempty TLSA answers take precedence over effective MTA-STS policies
in `testing` or `enforce` mode. Without either policy, SMTP stores
`no-policy-found` with empty `policy_string` and `mx_host` arrays.

An empty `policy_evidence` object marks historical rows. They retain
their policy type and original ID format without invented policy lines.
The worker submits and retires historical and current rows separately.
Malformed policy evidence stops both reports for that domain and URI.
Each current report must pass [`parse_report`](src/tlsrpt_report_parser.rs).
Choose a `HOSTNAME` that makes `tls-rpt@HOSTNAME` a valid contact.
A suffix such as `.internal` prevents submission of current reports.
Current reports include an opaque hash of the URI and row versions in
`report-id` and `Message-ID`. After a [settlement](../../worker-adapters/src/tls_rpt.rs)
attempt, the worker tries no other destination for that snapshot.

## Slice `trace`

See [slices/trace.md](slices/trace.md) for #327.

## Slice `smime`

See [slices/smime.md](slices/smime.md) for #328.

## Slice `dlp`

See [slices/dlp.md](slices/dlp.md) for #325.

## Slice `threat`

See [slices/threat.md](slices/threat.md) for #326.

## Slice `dmarc`

- The four HTTP reads use no reducer. `/api/admin/dmarc/*` requires `MAIL_CONSOLE`.
  `/api/admin/auth-log` requires `LOGS_CONSOLE` (`audit.read`, org-wide only, so a domain-scoped admin is refused with the
  audited `console.denied`). Read and decoding errors return 500. A vanished
  scoped domain yields zero live counts and `{"days":[]}` for trend.
  Empty `byDomain`, `failures` and `days` otherwise render as `null`.
  An empty auth log returns `[]`.
- `live` filters today's active UTC window (`begin_time < tomorrow 00:00Z AND end_time > today 00:00Z`, #245),
  so rows written by `RecordDMARCResult` (`end_time` = tomorrow's midnight) are counted. Per-domain `policy` is `domains.dmarc_policy`, `""` for an unknown domain.
- `failures`: `ParseLimitOffset(100,200)`; a scoped admin adds `mb.domain_id`; any read or scan
  error is `WriteProblemStatus` 500 "database error". `trend`: 30 days, scoped by domain name.
- `auth-log`: validates `limit` (`1..=10000`) and `since` (PostgreSQL interval) returning `400`
  on bad input, handles NULL `email` safely (`""`) without truncating rows, and propagates
  DB/scan errors as `500` instead of silently returning `200 []` (#245).
- [`dmarc-report`](src/worker/dmarc_report.rs) requires a row older than
  one hour for the exact domain and stored `report_uri`. It includes newer
  rows for that pair in the same snapshot. It uses the first `mailto:`
  entry and checks the encoded message against its size limit.
  Invalid destinations, oversized reports and snapshots with no messages
  leave the rows pending.
- The worker takes the organization name and policy percentage from the
  latest row in the pair (`ORDER BY end_time DESC, id DESC`, #245).
  It resolves `source_ip` from `message_trace` when available and emits
  a `<record>` per row and outcome with the DKIM and SPF results.
  It compresses the XML with gzip and base64-encodes `dmarc.xml.gz`.
- The XML `report_id` and `Message-ID` share an opaque hash of the stored
  URI and row versions. This distinguishes reports sent to the same
  mailbox in one second. The [worker adapter](../../worker-adapters/src/dmarc_report.rs)
  queues the message and removes only those versions in one transaction.
- `tests/mailsec_oracle/dmarc.rs` derives trend dates from the seeded UTC
  window. The live test also covers a report ending at tomorrow's midnight.

## Security fix: quarantine domain scope (#448, #511)

Admin list, stats, preview, release and reject require `admin_can_reach_perm` over
the route's permission (list/stats `MAIL_CONSOLE`, preview `mail.export`, release/reject
`security.write`) for the owner of the mailbox stored on the quarantine row. Preview, release and
reject of a foreign row answer exactly like a missing one (404); stats count only reachable rows;
release/reject repeat the rule in the UPDATE's own WHERE inside `rust_mailsec_quarantine_*` (R3).
`bins/setjoind/tests/secfix5.rs` verifies the reachable and
organization-wide cases at the public interface.

## Spam trainer (#451)

The [model and worker contract](slices/spam-trainer.md) covers the per-user
SPM1/FTR2 model, collector, concurrent-save checks and worker activation.
Native tests check every persisted byte, database rows and signed S3 requests.

## Delivery batch gauges (#468)

Rust inbound scoring (#526) now consumes the shared `setjoin-spam` model store.
The gateway shares `process_stats` between its inbound listeners and the authenticated
spam dashboard. `smtp_inbound_dashboard` verifies live loads/hits/residency, repeated
cache-hit increments and exact multi-model release on QUIT (#322; divergence `D-322-2`).
The standalone F06 dashboard adapter defaults to idle counters for callers without
a delivery store. [Scorer contract](../../spam/DOX.md).

## Certificate profile and client transport (#468)

See the [certificate parsing profile and S/MIME checks](tls.DOX.md#certificate-profile-and-client-transport-468).
