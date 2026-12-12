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
these interfaces. The gateway suites `suite_serial_mailsec_jmap`
and `suite_serial_drain` replay HTTP requests and worker effects.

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

Every route mounts at `/api` except the unauthenticated `GET /link-protect`, which Go pins at
the root (`inventory.rs` lists family 6). The oracle is shared: `tests/mailsec_oracle/mod.rs`
owns persona, masking, observation, goldens, planted mutants and cleanup; each slice adds a
module with `route`, `granted`, `seed`, `request`, `wanted` and `snapshot`, a test target
`mailsec_<slice>.rs` and goldens under `tests/conformance/mail-security/`
(`goldens/<slice>-<action>-<label>.json`, `divergences.json`).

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

- Both list handlers format timestamps and nullable columns in SQL and return populated
  `{"items":[...]}` arrays ordered by `quarantined_at DESC, id DESC` (#230; frozen Go's
  pgx scan failure returned `{"items":null}`; negative user `offset` is clamped to 0).
- `GET /quarantine/count` and `/admin/quarantine/stats` ignore scan errors (a failed read
  counts 0); stats renders sorted keys. Preview renders `fromAddr,html,quarantinedAt,subject`
  (UTC, seconds) and answers 404 for no row or any read error.
- Release and reject call `rust_mailsec_quarantine_release|reject` (worker credential,
  receipted, ownership in the reducer's UPDATE WHERE): one transaction where Go commits the
  UPDATE and its follow-up separately (reviewed divergence record, fault-only). User release
  and admin release are identical in effect (`release_quarantine_tags`, one `tag:{mailbox}`
  push). User reject enforces `rejected_at IS NULL` (already-rejected rows answer 403, #230)
  and soft-deletes; admin reject hard-deletes and propagates DB errors (#230; a missing
  message is a 0-row no-op, and the quarantine row stays). Statuses: user 403 "not found or
  already released|processed", admin 404 "not found or already processed", bad id 400
  "invalid id".
- The planted `no-tenant-filter` family mutant is observational, as Platform's: it seeds an
  extra foreign row that an unfiltered query would surface and requires the golden to fail.

## Slice `queue`

- Reads need `requireMailPerm` (any of the five console permissions); retry and bounce need
  `queue.write` (`requireQueueWrite`, audited denial, not org-wide-only so a domain-scoped admin is
  served). `outbound_queue` has no tenant column and Go has no handler-level filter: the queue is
  global. Responses use `WriteProblem` (instance = stripped path, `Content-Language`), unlike
  quarantine's bare problems; a denial stays bare.
- List: `status` maps `failed|held|all` to fixed clauses, any other value binds as the status
  (so unknown values answer `[]`); `limit` 1..200 else 50, `offset` clamped to 0..1,000,000. Always
  a JSON array (`[]`, never null), sorted-key items, `lastError` `""` for NULL, `mailboxId` null.
  Summary: `oldestMinutes` is `"%.0f min"`.
- Retry and bounce call `rust_mailsec_queue_retry|bounce` (worker credential, receipted): Go's
  single UPDATE, with the DSN trigger and the immutable-status guard (bounce of a delivered item is
  BZ012, Go's 500) inside the same statement. Success is a bare 204; no match is 404 ("item not
  found or not retriable" / "item not found"); a non-integer id is 400 "invalid queue id". Go writes
  no audit row and no notification here (recorded). Bounce has no status filter, so repeating it
  is 204 again. No reviewed divergence.
- Oracle: `tests/mailsec_oracle/queue.rs` moves foreign `outbound_queue` rows aside (global table)
  and restores them in `teardown`; the `sending` row is flipped after Go boots because startup
  recovery resets `sending` to `pending`.

## Slice `spam`

- HTTP side: `src/http/spam.rs` (handlers) and `src/http/input.rs`
  (Go `encoding/json` decoding: folded keys, per-type `null` rules, strict 64 KiB one-object
  decoder for the sender-control action, `normalize_sender` for trusted senders).
  Reads (`dashboard`, `trusted_list`, `external_get`) tolerate scan errors as Go does.
  V311 permanently enabled the sender-control center. Both `POST /settings/senders/never-block`
  and `POST /report` return 409 and direct callers to message-bound sender-control actions.
- Writes: trusted senders, the external-sender toggle and the three admin model switches are
  one statement each (the switches fold `admin_can_reach($actor,$target)` into a CTE, so the
  check and the write cannot diverge: 403 when false, 500 on any error). List replacement,
  control read and action call `sender_list_replace`, `sender_control_read` and
  `sender_control_action` with Go's exact digest bytes (`json.Marshal` of the request struct
  / of the all-strings digest struct) and map BZ006/300/301/302/303/304 through the reducer
  problem projection (`WriteProblem` instance, `Content-Language`). The reducer jsonb is
  written verbatim (no newline) with `ETag: "<generation>"`.
- `PUT /settings/external-sender` serves `application/json` (#234).
  Remaining mirrored dashboard quirks: aggregates ignore errors; `warn_color` NULL fails the domain
  scan; `user_spam_model` disable of a missing user is 500 (FK).
- Oracle: `tests/mailsec_oracle/spam.rs` compares both tenants' row snapshots, audit and
  notifications. The two retired writes retain their flag-on 409 recording and exercise
  foreign inputs, malformed JSON and repeated requests. The recorded request and
  notification differences for the former flag-off branches are historical.

## Slice `tls`

- HTTP side: `src/http/tls.rs`. Reads (`status`, `config-get`, `policy-get`)
  need `requireMailPerm`, writes (`config-put`, `import-cert`, `policy-put`) need
  `security.write`; none is org-wide-only. Every error is Go's bare `WriteError`. `system_config`
  is global (no tenant filter).
- `GET /admin/tls/config` is `GetByPrefix("tls_")` (the `_` is a LIKE wildcard, so `tlsx...` keys
  show), value text per `configStringForResponse` (`[ENCRYPTED]` for the `encrypted` column or an
  `_enc` key, JSON string unquoted, `null` is "", anything else raw jsonb text). `PUT` keeps only
  `tls_*` keys, renders each value as `json.Marshal` of the decoded `interface{}` (floats via
  `go_float`, sorted keys, ordinary JSON string escaping), refuses `_enc` keys (Go's TLS `ConfigStore` is built
  without a secrets codec, so any secret value answers 500; the console's `[ENCRYPTED]` echo
  preserves a stored secret, 500 when absent) and calls
  `rust_mailsec_tls_config_set`, which upserts and writes the `tls_config_set` core audit row in
  one transaction (Go audits after the commit; reviewed divergence, fault-only). A `null` body is an
  empty write that still audits.
- `GET /admin/tls/status` reads five keys with `#>> '{}'` (any error is ""), `domains` is `null`
  when empty, and the certificate is the first PEM block of `<cache_dir>/<sha256(first domain)>`
  parsed through `certificate.rs`'s Go profile over audited DER/X.509/curve decoders
  (last CN, RFC 3339 UTC, `days_left` truncated). The same admission profile serves
  S/MIME imports and gateway operator CA bundles; parsing does not verify a signature,
  establish trust, or enforce validity. [Certificate oracle](../../../tests/conformance/mail-security/divfix/README.md)
  records rejected shapes and accepted controls from frozen Go.
- `POST /admin/tls/import-cert` mirrors `ParseMultipartForm(10 MiB)` + `FormFile` (a part without a
  filename is a value), `MkdirAll(0700)`, `os.Create` + `Chmod(0600)` of `custom.cert.pem` and
  `custom.key.pem`, then the `tls_cert_import` audit row (a failed audit is ignored as in Go).
  The directory is `<tls.autocert_cache_dir or /var/cache/mailserver/autocert>/imported`, resolved
  from the gateway's startup `Settings` snapshot (`configuration::Settings`), including when
  `SETJOIN_CONFIG` is set; standalone callers fall back to `TLS_AUTOCERT_CACHE_DIR`.
  Uploaded certificate and private key PEMs are validated (`tls::validate_cert_pem` +
  `setjoin_tls::validate_pem_pair`) before creating files or auditing; empty, malformed, or
  mismatched uploads return 400 with zero side effects (#322; divergence `D-322-1`).
- `PUT /admin/outbound-tls-policy` decodes with `DecodeJSON` semantics (1 MiB, one value, nothing
  after it), validates in Go's order and calls `rust_mailsec_tls_policy_set` (three policy upserts,
  optional `outbound_tls_pqc_enabled` boolean upsert when `pqc_enabled` is supplied, and the
  `config_changed` notification in one transaction; Go commits them separately). `GET` degrades
  per key to the defaults (`pqc_enabled` defaults to `true`) and decodes each list like `json.Unmarshal`
  with the error ignored.
- Oracle: `tests/mailsec_oracle/tls.rs`; each case stashes the `tls%`/`outbound_tls%` rows and a
  per-case host directory is mounted at the same path into Go's container
  (`go_oracle` `--volume` pseudo-variable). A seeded sealed value is compared by what it opens to.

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
  audited `console.denied`). Failed reads mirror Go's ignored errors: live counts zero, a missing
  scoped domain answers the empty document, empty lists are `null` (`byDomain`, `failures`, `days`)
  except the auth log (`[]`) and trend for a vanished scoped domain (`{"days":[]}`).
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
- Oracle dates are run-relative: `mailsec_oracle::dmarc::mask_days` renders `"<today-N>"`.
  Post-parity fixes (#245) are SHA-256-pinned in `tests/conformance/{mail-security,drain}/divergences.json`.

## Security fix: quarantine domain scope (#448, #511)

Owner-approved security fix 2026-11-05 (ARCH-029 exception): frozen Go's admin list, stats,
preview, release and reject had no per-domain filter. They now require `admin_can_reach_perm` over
the route's permission (list/stats `MAIL_CONSOLE`, preview `mail.export`, release/reject
`security.write`) for the owner of the mailbox stored on the quarantine row. Preview, release and
reject of a foreign row answer exactly like a missing one (404); stats count only reachable rows;
release/reject repeat the rule in the UPDATE's own WHERE inside `rust_mailsec_quarantine_*` (R3).
An organization-wide grant keeps Go's behaviour. Reviewed record: `divergences.json` (entries with
`baseline`); test `bins/setjoind/tests/secfix5.rs`; mutants `scripts/dev/test-secfix5-mutants.py`.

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
HTTP status, import responses and row/notification effects replay archived Go bytes;
see the linked certificate oracle for fixtures, recording and transport tests.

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
remain compatibility re-exports; F06's import and cache oracles still apply.
