# Mailboxes: job runner and Exchange replacement

Detailed runner and Exchange contracts indexed by [DOX.md](DOX.md).

## Job runner (#431)

The gateway's `crates/admin-adapters/src/migration_runner/` runs jobs in process.
`Orchestrator::{start_job,cancel_job,pause_job,resume_job}` coordinate each job.
The worker reads profiles using `DB_WORKER_DSN` and calls `migration_orchestrate`
for state transitions. After a content-addressed S3 put, `migration_apply_mail_object`
commits the source identity and the message imported by `import_message`.
`mimeutil::ImportFields::parse` supplies message headers. The IMAP connector
discovers folders and tags with `LIST` and `EXAMINE`, handles modified UTF-7
and fetches pages of 100 UIDs with `UID FETCH (RFC822 FLAGS)`. The dialer applies
`private_policy::dial_allowed` to every resolved address.

On initial IMAP import, exact system flag atoms `\Seen` and `\Flagged`
(case insensitive) set read and flagged state. Missing flags default to false.
Other flags never request deletion or change the folder. The raw message
determines the version. Replaying an operation or observing the same version
in the same folder leaves existing local flags and tag counts intact. This
does not synchronize later state changes. See the
[rollback cases](../../../../sql/tests/migration_source_identity.pg).

- `POST /admin/migration/start` and `POST /admin/migration/test-connection`
  require a single JSON object of at most 1 MiB with exact, unique field names.
  Each member of `targets` must also be a named object. Unknown fields,
  positional arrays, duplicate decoded names and trailing values produce
  `400 invalid JSON body` before any connector starts or job is created.
- Enable the runner with `RUST_WORKERS_ON=migration-runner`. Without the runner
  start/control/test dependencies fail locally after admission. Startup fails jobs a restart left running
  (`migration_recover_stuck`). Terminal `migration.completed` and
  `migration.failed` events from job transitions and recovery use the shared
  webhook dispatcher when the reducer has not already enrolled them in the
  publication outbox. Mailbox-scoped jobs use mailbox subscribers and other
  jobs use user subscribers.
- [MICROSOFT.md](MICROSOFT.md) covers EWS, Graph, consent and auxiliary imports.
- `DELETE /admin/migration/jobs/{id}` cancels an active in-process job before
  deleting the row (#212, #229, #317). The worker delete statement preserves
  every row with an `ewsFenceV2` progress key, including malformed checkpoints
  and completed rollbacks. A protected delete and a missing job both return
  `404 job not found`. A control that cannot act on the current state returns `409`.
  Cancel also accepts `pending` and `paused` rows via `migration_orchestrate`.
  Retry refuses terminal jobs. Each new job belongs to its target user. The
  organization-wide `mail.pipeline` grant authorizes the
  `MIGRATION_INSERT_JOB` write on the worker connection. Multi-target starts
  can run concurrently under `migration_one_active_per_user`.
- A pause uses watch signals, saves progress, persists `paused` and exits with
  a race-free resume handoff. `run_job` checks start and resume transitions
  before running connectors and checks the final completion transition. Each
  active job holds the session advisory lock `migration-job:<id>` so recovery
  on a peer process skips live jobs and fails only orphaned rows.
- Run `migration::job_delete_fenced` in `suite_calendar_mail` with an idle,
  schema-loaded `LANE_TEMPLATE_DB` and matching disposable owner, direct,
  app and worker database URLs. Both libtest and nextest use the
  [database wrapper](../../../../scripts/nextest-db-wrapper.sh) to drop the
  clone with its protected job and EWS head intact.
- Run `migration_runner::` in `suite_serial_platform` against the assigned
  PostgreSQL fixture. The tests drive the gateway, a loopback IMAP server,
  provider peers and S3. A held fetch synchronizes job controls. Every request
  checks its own HTTP response, jobs, source bindings, absence of operation receipts,
  checkpoints, target and bystander data, audit rows, notifications and I/O.
  The dialer connects only to the scripted peer, with no host file changes.
  `migration_runner_connector::` and `migration_runner_startup::` in `suite_misc`
  exercise paging, resume and process startup.

## Exchange replacement (#294)

`src/exchange.rs` and `crates/http-adapters/src/exchange.rs` own this slice.
Live `exchange.assessment.read` grants precede reads on the worker connection.
The registry is installation-wide. Project and run lists apply the current
admin domain scope in SQL. Unused query parameters are ignored and foreign
project runs return `[]`.

V022 keeps `EXSE-CU1-ONPREM` unassessed and caps claims at experimental.
The decision handler uses `src/exchange_claim.rs` to validate `waiverExpiresAt`
as strict RFC 3339 before the SQL cast. Malformed timestamps return HTTP 400
with `BZ316`. SQL enforces `mappingMaximum` and requires a finite future expiry
only for waivers. An expired waiver makes the claim stale. Both publish
reducers recheck expiry against their statement time and return `BZ320`
(`evidenceIncomplete`) even if no one has resolved the snapshot again.

Run `exchange::` in `suite_serial_mailsec_jmap` with the assigned PostgreSQL
fixture. Tests drive the gateway and deletion worker, compare complete JSON,
headers, committed rows, audit entries and both Exchange notification channels,
and check the exact artifact bytes in S3. Repeated requests are checked
individually. `exchange_startup::` in `suite_misc` verifies executable dispatch
and rejection of invalid HTTP settings.

Core writes call one reducer per command on the worker connection,
using `exchange_assessment_project_create_idempotent`,
`exchange_assessment_run_create_idempotent`, `exchange_assessment_run_transition`,
`exchange_assessment_decision_set`, `exchange_assessment_attestation_create`,
`exchange_assessment_claim_resolve` and `exchange_assessment_delete_request`.
The verified context supplies the actor (`$2`) and request IDs name targets.
Unknown commits return the shared 503 response without an operation ID.
Create-project/run use canonical UUID headers and the
SHA-256 of the versioned command encoding. Raw attestation JSON stays raw through the
SQL binding (including number spellings). Bodies are strict single objects with
exact field names and unique keys, bounded at 1 MiB.

A repeated create returns the saved result with `replayed: true`. The audited
reducer treats that request as a no-op and leaves the original idempotency
record, audit entries and notifications unchanged.

Every sensitive Exchange permission (including the audit GET) requires fresh AAL2.
A valid assertion includes signed `iat` within five minutes, at most 30 seconds future,
`acr=aal2`, a nonempty JTI, `mfa` and two distinct known factors, at most 16 distinct
nonempty AMR values. Write middleware checks `audit_policy`'s `exchange` reason
area first and durably audits a missing header. Reads need no reason header.
`GET /admin/exchange-replacement/runs/{runId}/audit`
answers `404 assessment run not found` when a run is missing or out of scope (#216),
and `V301__exchange_runs_drop_project_generation_unique.sql` drops the broken
`(project_id, generation)` unique constraint so multiple runs in one project can
transition independently (#216).
Error bodies use the shared problem format and primary language tag.

Bundle upload and publication use the same worker-scoped authorization-before-
replay query and existing `exchange_assessment_artifact_commit` /
`exchange_assessment_publish_signed` reducers. S3 puts precede the transaction.
A known rollback removes the new object. An unknown commit retains it. Uploads
are bounded at 64 MiB. The caller's SHA-256 must match. Replay bypasses body
consumption and storage. Publication signs the snapshot digest
with the continuity key before encrypting a receipt artifact.
`src/exchange_artifact.rs` preserves the EK01 envelope and its associated
data. Ring supplies AES-GCM, HKDF and randomness. RustCrypto supplies SM4-GCM.
Hybrid uses AES. Master key input is the configured ASCII bytes.

The [artifact signer](../../config-secret/DOX.md#artifact-signatures) reads
a PKCS#8 key. Ed25519 keeps the untagged `setjoin.exchange.receipt/v1`
claims. ML-DSA-65 signs `setjoin.exchange.receipt/v2` with a
`signing_algorithm` claim. The outer algorithm, signer ID and independently
trusted key must agree with the signed claims. V036 keeps stored Ed25519
and SM2 receipts and accepts the 3309-byte ML-DSA-65 signature only for
the matching v2 shape. Deploy verified readers and V036 before enabling
a new signer. Keep old verification keys available through recovery.

For [cutover bundles](src/cutover_receipt.rs), both independent owners sign
one canonical claims object. Ed25519 retains the v1 `algorithm` field.
ML-DSA-65 uses v2 `signing_algorithm`. The bundle limits are 16,384 and
18,126 bytes respectively. For the [write fence](src/write_fence.rs), a
tagged checkpoint binds both owner IDs and both public key digests into
the v2 signing digest. Each role must have a distinct actor and key and
both keys must use the declared algorithm. The EWS worker and SMTP reader
replay the stored envelope using the same trusted owners and journal head.

Gateway `src/exchange_deletion.rs` runs already-authorized deletion work globally
on `DB_WORKER_DSN`, including when the feature is off. Select it with
`RUST_WORKERS_ON=exchange-assessment-deletion`. The first sweep runs immediately.
Subsequent sweeps run each minute. Each sweep handles at most twenty
requests in ID order. Deletes occur in artifact ID order. Any removal failure
leaves that request pending and the sweep continues. It signs the exact ordered
subject and calls existing `exchange_assessment_delete_finalize` once. Backup
closure stays `backup_expiry_pending`. Shutdown cancels and joins the task.

Tests pair each HEAD with GET. Through 2 KiB, HEAD reports the GET byte
length. Larger responses omit `Content-Length`. Invalid command objects
return a `400` problem with `invalid JSON object`.

[setjoin-mime](../../mime/DOX.md) owns shared MIME processing.
`setjoin_mailboxes::mimeutil` remains its public API here.

## Offline estate properties (#1563, Stage A)

Run [the v2 collector](../../../../scripts/exchange-assessment/Collect-SetjoinExchangeEstateProperties.ps1)
with `-Output <new-file>` in the source Exchange shell. It writes a local UTF-8
`setjoin.exchange.estate-properties/v2` report. Keep the v1 assessment and its
registry separate. Report-local keyed hashes correlate equal trustee spellings
within one run. The key is discarded. Quotas are exact bytes or `Unlimited`.

[exchange_estate_facts::validate](src/exchange_estate_facts.rs) accepts up to
64 MiB and 100,000 observations per probe. Only `complete_zero` establishes an
empty set. Counts on `partial`, `failed` and `not_permitted` describe retained
rows. Incomplete mailbox enumeration, permissions or resource policy block
planning for the affected mailbox. A complete resource probe has one policy.

The collector removes matching denies and omits inherited allows and system
trustees. Resolve the individual identities, aliases, groups and effective
access independently before calling `EstateFacts::plan_for`. It uses
`permission_migrator` and `sent_copy_policy` for an offline proposal only.
No grants are applied. Check the [PowerShell fixtures](../../../../scripts/exchange-assessment/Collect-SetjoinExchangeEstateProperties.test.ps1)
in a fresh session and the `exchange_estate_facts::tests` unit tests.

## EWS cutover (#1563, #1564, Stage B)

Use a completed EWS job with a verified source binding and an enabled
owner mailbox. The worker locks the mailbox and job, checks the prior
checkpoint against its stored scope, epoch and digest, and refuses to
supersede an active cutover even during target freeze. A successor cannot
lower either epoch. After rollback it must supply a strictly higher authority
epoch. Freezing the source increments the fence epoch.

The [property verifier](../../admin-adapters/src/migration_cutover_verify.rs)
accepts `UserMailbox`, `LinkedMailbox` and `SharedMailbox` sources. Even a
shared source requires an independently resolved, owned target and live
holder. Other valid recipient types return `SharedMailboxUnsupported` before
grant planning. Use the decimal target mailbox ID as the mapped owner in
both inventories. Resolve each delegate independently in the same tenant.

V035 defaults both Sent-copy flags to false for new mailboxes and retains
existing values. Provision the target settings to match the reviewed manifest
before freeze. `SentCopyMismatch` reports the required Send As and Send On
Behalf values. The worker checks both
before and after grants, at resume and at both signing steps. It cannot
change those policies through the owner grant reducer.

Before sign-off, `Start::Resume` restores the freeze from an independently
retained version. Replay trusted receipts locally through Freeze for the
same batch and folder inventory. Compare each engine checkpoint with the
protected record, then replay any committed final pages before live polling.
Supply each matching cursor through `ExchangeIo::cursor`. Missing records
block resume. The job progress JSON contains no provider cursors or page
history.

Each poll checks the frozen job in short worker transactions before and
after synchronous I/O. The adapter must check the same version atomically
with its own writes. On `CommittedPageRecheck` retain the acknowledged
progress and reconcile the fence before continuing. Never retry that page
as uncommitted.

The v3 evidence digest orders messages by delivery ID, attachments by
digest and size, and meetings by exact UID and original slot. It covers
end instants and timezones. Regenerate unsigned evidence and collect fresh
signatures for pending cutovers. Existing published fences stay protected.

### Restart after signed cutover

If `sign_off` committed before the runner could confirm MX, use
[`Orchestrator::resume_ews_cutover`](../../admin-adapters/src/migration_runner/ews_cutover.rs).
Replay trusted local page receipts through `Phase::Cutover` with the original
final cursors. Supply the verified properties, original pre-switch source
and target inventories, mapping and original `SignedCutover` with both
approvers and signatures. The final engine digest must match
`SignedCutover.evidence_sha256`. Keep subsequent deliveries out of both
inventories.

Independently pin the latest `FenceVersion` and complete ordered target write
journal in `MailboxTarget`. Recovery and confirmation each lock the mailbox
and job, compare the protected head and signed envelope, verify the signatures
and journal, and recheck the live grants and Sent-copy settings. The source
must remain frozen and the target active. A target freeze or rollback blocks
confirmation.

The recovered `SignedMigration` exposes only `confirm_mx_flip`. Call it on an
independently observed switch. It completes the in-memory engine without
polling EWS, changing DNS, writing mailbox data or signing again. The original
`FrozenMigration` confirmation expects an empty journal. An append can change
the version digest without advancing the epoch. If the journal changes before
either confirmation, retain the original approval and resume with fresh
version and journal evidence. A failed recheck leaves MX unconfirmed.

The `resume_signed_cutover_` unit cases exercise these checks in memory.
[Journey 7](../../admin-adapters/tests/exchange_ga_journey_7_e2e.rs) replays
separate MX and delivery journals after repeated simulated crashes. Neither
exercises a live restart or enables automatic recovery.
