# Mail security (F06, #320..#328)

`setjoin-mail-security` depends on foundation crates. `src/http/mod.rs`
maps method and path to an action and a permission gate. The gateway
installs that handler as one `Intercept` and supplies a `TxFactory`,
a `MailSecurityWorkerPort`, and startup settings. Worker moderation
takes an `AdminPermissionProof`, a typed action, a target and an operation
ID. Queue and quarantine commands keep their receipts and reducer scope
checks. Business authority stays in reducers. The actor and mailbox come
from sealed principals
(`UserPrincipal`, `MailboxPrincipal` capabilities, `AdminPermissionProof`) minted through
`TxFactory`; path ids, query strings and bodies name targets and never grant authority.
All SQL statements are static typed `SqlContract` entries in `src/sql.rs` (`SQL_CONTRACTS`).
Frozen Go is authoritative (ARCH-029/030).

`src/worker` owns the DMARC and TLS report runners, S/MIME trust
invalidation and spam training. The gateway supplies listener and timer
lifecycles, mail delivery, object storage and worker-credential SQL.
`cargo test -p setjoin-mail-security --test domain_seams` checks
these interfaces. Run `suite_serial_mailsec_jmap` for HTTP and database
behavior and `suite_serial_drain` for worker effects.

## Slice map (all 56 F06 inventory entries, exactly one slice each)

Guard: `inventory_guard::mail_security_slice_ownership_is_exhaustive_and_disjoint`.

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
`checks.rs` compares all observed rows, admin audits, operation receipts and
notifications. It bounds generated timestamps by the database clock around
the request. Use `mailsec_<slice>.rs` to run a slice. A blocked-read test
releases the lock after the error and repeats the request through the same pool.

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
  run as receipted transactions with ownership in the UPDATE. User writes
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
- `rust_mailsec_queue_retry` and `rust_mailsec_queue_bounce` are receipted
  worker operations. The same statement runs the DSN trigger and immutable
  status guard. Bouncing a delivered item returns 500 (BZ012). A repeated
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
- `tests/mailsec_oracle/spam.rs` checks both accounts, audit, receipts,
  operation digests, sender state, feedback outbox, tags and notifications.

## Slice `tls`

- Reads require `requireMailPerm` and writes require `security.write`.
  Both accept domain-scoped grants. `system_config` is global. A failed
  database read returns a 500 problem on status, config and policy routes.
- `GET /admin/tls/config` returns literal `tls_` keys. Values use string
  contents, empty text for JSON null and PostgreSQL text otherwise.
  Encrypted values and `_enc` keys return `[ENCRYPTED]`.
  PUT requires a JSON object and keeps only `tls_` keys. An encrypted
  change needs the secrets codec. Echoing `[ENCRYPTED]` preserves an existing
  secret and fails with 500 when absent. `rust_mailsec_tls_config_set`
  writes the settings and `tls_config_set` audit together.
- `GET /admin/tls/status` reads five keys. Empty domains render as `null`.
  Status uses the first certificate at `<cache_dir>/<sha256(first domain)>`
  with the parsing profile below, last CN, RFC 3339 UTC bounds and truncated
  `days_left`. An absent or unreadable cache file omits `cert_info`.
- `POST /admin/tls/import-cert` requires two named files within 10 MiB.
  `tls::validate_cert_pem` and `setjoin_tls::validate_pem_pair` run before
  file writes. Invalid uploads return 400 without side effects. The gateway
  resolves `tls.autocert_cache_dir` from startup settings, defaulting to
  `/var/cache/mailserver/autocert`. Imports create `imported` at mode 0700
  and write `custom.cert.pem` then `custom.key.pem` at 0600. Storage failure
  returns 500 and prevents the audit. A failed `tls_cert_import` audit
  also returns 500. Files already written stay on disk.
- `PUT /admin/outbound-tls-policy` requires one typed object within 1 MiB.
  `rust_mailsec_tls_policy_set` upserts three policy fields, optional
  `outbound_tls_pqc_enabled` and the `config_changed` notification together.
  GET defaults missing or malformed values, including `pqc_enabled` to true.
- `tests/mailsec_oracle/tls.rs` checks settings, file modes and digests
  in a per-test directory, plus the audit, receipt and notifications.

## Slice `trace`

Detail: [slices/trace.md](slices/trace.md) (moved verbatim from this file; #327).

## Slice `smime`

Detail: [slices/smime.md](slices/smime.md) (moved verbatim from this file; #328).

## Slice `dlp`

Detail: [slices/dlp.md](slices/dlp.md) (moved verbatim from this file; #325).

## Slice `threat`

Detail: [slices/threat.md](slices/threat.md) (moved verbatim from this file; #326).

## Slice `dmarc`

- Four reads, no reducer. `/admin/dmarc/*` need `requireMailPerm`; `/admin/auth-log` needs
  `requireLogsPerm` (`audit.read`, org-wide only, so a domain-scoped admin is refused with the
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
- `dmarc-report` (`src/worker/dmarc_report.rs`): gzip-compresses and base64-encodes the
  `dmarc.xml.gz` attachment, resolves real `source_ip` from `message_trace` when present, emits
  per-row/per-outcome `<record>` blocks with accurate `dkim`/`spf` results, and orders org-name
  lookup deterministically (`ORDER BY end_time DESC, id DESC LIMIT 1`, #245).
- `tests/mailsec_oracle/dmarc.rs` derives trend dates from the seeded UTC
  window. The live test also covers a report ending at tomorrow's midnight.

## Security fix: quarantine domain scope (#448, #511)

Owner-approved security fix 2026-11-05 (ARCH-029 exception): frozen Go's admin list, stats,
preview, release and reject had no per-domain filter. They now require `admin_can_reach_perm` over
the route's permission (list/stats `MAIL_CONSOLE`, preview `mail.export`, release/reject
`security.write`) for the owner of the mailbox stored on the quarantine row. Preview, release and
reject of a foreign row answer exactly like a missing one (404); stats count only reachable rows;
release/reject repeat the rule in the UPDATE's own WHERE inside `rust_mailsec_quarantine_*` (R3).
`bins/setjoind/tests/secfix5.rs` verifies the reachable and
organization-wide cases at the public interface.

## Spam trainer (#451)

Native per-user SPM1/FTR2 model, collector, save fence and named-worker handover:
[model and worker contract](slices/spam-trainer.md). The immutable oracle compares
whole model bytes, rows and signed S3 requests without a weight tolerance.

## Delivery batch gauges (#468)

The exact live source while delivery remains in Go (#526, the remaining #351 pipeline) is the `spamStore`
`*spam.PGModelStore` created in `mailserver/cmd/mailserverd/main.go`, passed to the
inbound SMTP server and wired by `adminSpamH.SetBatchLoadStats(spamStore.BatchLoadStats)`.
`mailserver/internal/spam/batchload.go::PGModelStore.BatchLoadStats` reads that store's
`batchResidentModels`, `batchResidentBytes`, `batchLoadsTotal` and `batchHitsTotal` atomics
(`store.go`). `recordBatchLoad` increments loads and residency on a successful first load;
`recordBatchRelease` subtracts residency at reset. Preserve Go's counter defects:
`BatchScorer.Score` increments only its local hit count (the store's dashboard hits
stay zero), and resetting several models decrements the store model gauge only once.
They are not `user_spam_model` aggregates or the Rust trainer's counters.

Rust inbound scoring (#526) now consumes the shared `setjoin-spam` model store.
The gateway shares `process_stats` between its inbound listeners and the authenticated
spam dashboard. `smtp_inbound_dashboard` verifies live loads/hits/residency, repeated
cache-hit increments and exact multi-model release on QUIT (#322; divergence `D-322-2`).
The standalone F06 dashboard adapter defaults to idle counters for callers without
a delivery store. [Scorer contract](../../spam/DOX.md).

## Certificate profile and client transport (#468)

`certificate::accepts_der` exposes parse-only admission to gateway startup; it grants
no trust. The private profile uses RustCrypto `der` for canonical tag/length/primitive
reads and RustCrypto NIST curves for public point validity, then `x509-parser` for
certificate fields. P-224 is pinned to 0.14.0-rc.15: the stable 0.13 line brings
advisory-affected crypto-bigint; the release candidate shares the patched workspace
arithmetic graph. No private-key arithmetic or certificate-signature check is added. Field OIDs use Go's
signed31bit component bound; policy OIDs retain arbitrary-width canonical components
(validated with the existing audited byte-regex engine after DER field decoding).
TLS status and S/MIME import tests derive metadata from public certificate
fixtures and check the resulting rows and notifications.

`smime::first_certificate_dates` (#494) composes the same parsing profile for
the mailserver's owned-certificate date hints. It decodes the first PEM block
without checking its label or trailing bytes, matching Go's ParseCert; it
returns validity seconds only and grants no trust or signature authority.

`smime::first_pem_bytes` (#494) exposes the same first-block decoding for the
independent private-key parser composed by the gateway. It performs no key
arithmetic or trust decision; private-key validation and storage stay in F21.

`smime::first_certificate_encrypt_capable` (#494) composes the same strict first
certificate parser for RSA/keyEncipherment eligibility. It grants no trust and
leaves time/email admission to the recipient-import adapter.

`smime::first_certificate_email` (#494) returns the first nonblank SAN rfc822Name,
trimmed and lowercased, under that same parsing profile. It grants no trust.
SMTP6 (#526) extracts the same certificate/PEM profile and `smime::trust` cache to
the [certificates foundation](../../certificates/DOX.md). Existing public names
remain compatibility re-exports. F06 tests cover imports and cache behavior.
