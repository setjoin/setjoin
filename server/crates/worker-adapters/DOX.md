# Worker adapters

[setjoind](../../bins/setjoind/DOX.md) selects, validates and schedules work. This crate supplies the worker supervisor, leased jobs, queue consumers and concrete adapters for storage, delivery, backup, directory synchronization and maintenance. Domain decisions and request admission stay with the corresponding owner.

Use only the verified worker pool for cross-tenant work. The schedule runner renews claims while jobs run. Hold the job's fence through the final write and surface both lease loss and uncertain commits. Do not acquire a privileged request connection or create a second listener hub. Validate configuration before binding and launch work after the host's bind checks.

Complete a legacy trigger only after a committed read confirms the job is absent or terminal. A failed commit or an unreadable status leaves the trigger retryable.

The [DMARC](src/dmarc_report.rs) and [TLS-RPT](src/tls_rpt.rs) adapters
read the source rows and their versions (`id`, `xmin`, `ctid`) in one
repeatable-read snapshot. Match the domain and exact stored `report_uri`.
TLS-RPT also matches the UTC report date. The worker-only
[`dmarc_report_settle`](../../../sql/reducers/dmarc_report_settle.sql)
returns the queue ID. TLS-RPT reads `public.feature_toggles` and
`public.tls_rpt_sessions`, writes `public.outbound_queue` and checks
the deletion and enqueue counts.
Both adapters enqueue one message and delete only the recorded versions
in one transaction. An incomplete match or failed enqueue rolls back both
writes. Later arrivals remain. For HTTPS, TLS-RPT deletes the reported
versions only after a 2xx response. A rollback cannot undo the POST.

## Meet reconciliation

The [gateway store](src/meet_worker.rs) passes the observed room name,
exact nullable caption stamp or participant version from the [Meet
worker](../domains/meet/DOX.md#supervised-reconciliation-and-rtc-683)
to a [conditional reducer](../../../sql/DOX.md#meet-reconciliation).
Use the worker role and one read-write transaction per candidate. Decode
one boolean before commit. False means the observation no longer applies.
Retry database failures on a later sweep. A missing room is never a
webhook, and a caption push commits with the flag change.

## Deleted items sweep

The [catalog](src/cron_catalog.rs) runs `purge-deleted-messages` daily at
02:30 in the configured schedule time zone with a 60-second timeout.
Use the verified worker pool and the [existing schedule transaction](src/supervisor/schedule.rs).
The [SQL sweep](../../../sql/DOX.md#deleted-items-retention-v007) considers
at most 1,000 eligible candidates per call, oldest first. Later calls
re-evaluate the remaining backlog. Unexpected failures and lease loss
must roll back the batch. A zero interval disables only this task's
removals. The separate compliance task retains its own policy.

Soft deletion already released quota and recorded the change. Preserve
the [one-tick checks](../../bins/setjoind/tests/cron_catalog_recorded.rs)
for no duplicate audit or notification. Only GC removes objects after
checking live roots, queues and storage protections.

## Policy archive and controlled export (#1017, #983)

The [Stage B guard](src/archive_export_worker.rs) stages immutable copies for
one tenant, mailbox owner and job generation. Supply live direct principals,
the server grant, the complete ordered window and capacity excluding this
job's reservation. [U04](../domains/compliance/DOX.md#policy-archive-and-controlled-export)
selects due, unheld archive copies under global `compliance.write`.
Case exports require global `mail.export`, the complete committed
[A17 audit](../domains/compliance/DOX.md#mail-retention-review) and a live
grant for every version. Held mail may be copied for an authorized case.
Never move, overwrite or purge originals.

Pin the reviewed worker SHA-256 independently at enqueue. Load the job, pin
and last committed cursor under the same exclusive claim. Repeat `review`
before each chunk and under the commit fence after staging. Read back the
staging pin and exact MIME bytes. A chunk holds at most 64 whole messages
and 64 MiB. A message exceeding the job budget blocks the entire plan.
Commit the verified copies and cursor together. Reconcile an uncertain
commit before retrying. Log only counts and fixed denials.

The guard performs no I/O and registers no schedule. Completion covers
staging only. Retain the independent full export and audit verification
before release. Exercise the [worker tests](src/archive_export_worker/tests.rs)
with the `archive_export_worker` unit test filter.

## Journal delivery (#1567)

The [Stage B worker](src/journaling_worker.rs) processes one rule-selected
copy under an exclusive `JournalClaim`. Supply live principals, verified
tenant settings and the immutable transport snapshot. Keep the transport
ID separate from the Internet Message-ID. Reject blank transport IDs
before dispatch and receipt matching. Preserve the P1 sender, original
timestamp, ordered To/Cc/Bcc deliveries, list membership and exact P2 bytes.
Rebuilding the report on replay must reproduce the pinned SHA-256.

Read the latest record by tenant and selected copy independently of the
candidate digest. Look up the receipt by tenant, journal mailbox,
transport ID and report digest. Commit journal delivery and its receipt
together. `DeliveryReceipt::for_transport` checks the transport ID before
the [compliance replay policy](../domains/compliance/DOX.md#journal-delivery-failures)
checks the other fields. Identical reports on different transports need
separate receipts. Keep the transport ID out of reports and operator alerts.
Follow the policy for due attempts and quarantine. Never discard a
quarantined report.

`Settings::new` defaults to `DeadLetterWithAlert`. Before acknowledging
primary delivery on failure, atomically pin the report, append the record
and enqueue only the redacted alert. Set `delivery.mode` to
`FailClosedReject` to reject on failure. Switching to strict mode leaves
existing unresolved dead letters pinned and blocks their replay until
the policy permits it. A matching delivery receipt still prevents duplicates.
Missing settings, invalid evidence, lease loss or uncertain commits block
acknowledgement in either mode.
The legacy SQL drain has no complete transport snapshot or receipt store
and remains separate. The host must provide the durable claim implementation
before enabling this path.

## WORM lease loss

The [arming consumer](src/supervisor/worm.rs) cancels a pending retention
request or lock read-back when the queue confirms another owner. A remote
write may already have succeeded. Preserve the next owner's lease so it can
reconcile the lock. Commit local lock metadata only when the same transaction
completes the claimed generation. A transient heartbeat error alone does
not establish lease loss.

## Drive Object Lock

[Drive maintenance](src/drive_workers.rs) reads at most 200 pending objects
per tick and advances a cursor past failed keys. A restart resumes from the
durable pending state. A global key needs a content reference from a GXP
Drive space. Compute the strongest mode and latest deadline across its
references. Preview-only and Chat-only keys supply no Drive authority.

In a bounded READ COMMITTED transaction lock the key, then the chunk row.
Read [policy](../../../sql/reducers/drive_worm_policy.sql) in a fresh
statement. Never take a tree or space lock afterward. Record exactly one
matching acknowledgement after a successful Object Lock response. On
cancellation or failure retain pending state for another tick.
Exercise the fake storage peer in `suite_serial_drain` with
`drive_workers_recorded::drive_maintenance_seed_plus_one_tick`.

## Chat delivery

The [push worker](src/push_drain.rs) checks the Chat switch, each recipient's
current entitlement, channel membership and notification policy before
looking up devices and again before each provider call. A failed lookup
suppresses dispatch. A switch change cannot recall a request already sent.
The [preview worker](../domains/chat/DOX.md#url-send-enrichment-418) checks
the sender when it starts work.

## Notification and admin jobs

The push worker sends compact UTF-8 JSON for mail and chat. A chat payload contains routing metadata and omits the private message body. Guest digests use quoted excerpts in plain text, with controls escaped as JSON strings before MIME encoding. Signatures and content-addressed object keys cover the actual transmitted bytes. The [worker integration tests](../../bins/setjoind/tests/push_drain_recorded.rs) use local providers, the shared mailctl checks and a local object store.

New mail-work webhooks preserve integer mailbox IDs and generations through durable enqueue, including values above the exact binary64 range. The worker copies only the five approved fields. The delivery worker signs and sends the stored bytes, including existing deliveries already queued under prior formatting. [Mail worker tests](../../bins/setjoind/tests/mail_workers_recorded.rs) verify exact large integers, fractional generations, timestamps, audience and signatures.

Admin jobs claim queued work with the worker credential. A running bulk role or address policy job can belong to a peer. Never reset those rows at startup. Identity diagnostics store a compact manifest and sanitized evidence in a ZIP with a digest and an audit record. The [admin job tests](../../bins/setjoind/tests/admin_job_workers_recorded.rs) check durable rows, queue recovery, notices, artifacts and LiveKit effects.

## Webhook egress (#779)

Decode every selected subscription ID and URL before loading any signing secret.
A malformed row fails the selection. Legacy dispatch reserves the subscription
and event once. Durable admission rechecks the active URL, body, operation and
live lease immediately before HTTP. A retained `webhook/dispatch` receipt
blocks repeat delivery for the same subscription and event ID even after log
pruning. Its `payload_digest` UUID binds the type and normalized body.
A missing digest rejects replay. All producers recheck a concurrent winner
before returning. Matching duplicates produce no lease or fan-out count.
A conflicting enqueue aborts the entire fan-out. A mail-work
retry may regenerate only the envelope time and keeps the original stored body.

After an uncertain 2xx settlement commit, lock the exact delivery and attempt
in a fresh transaction and read the receipt in a new statement. Confirm the
matching terminal response and digest or repeat only local settlement
under the original live lease with no receipt. Inconclusive evidence fails
closed. [Dispatch tests](../../bins/setjoind/tests/webhook_dispatch.rs) cover
both commit cuts, concurrent publication and legacy admission, replay and malformed selections.

## Deferred blob promotion

[BlobPromoteConsumer](src/supervisor/worm.rs) claims `blob.promote_recover` and
`blob.promote_verify` for [Blobs](../domains/blobs/DOX.md#deferred-promotion).
Renew each lease while the batch drains serially. Bind retry, dead-letter and
completion calls to the claimed item, worker and generation. Forward heartbeat
loss and shutdown to the domain. Stop renewal on acknowledged completion so a
later tick on the removed row cannot suppress staging cleanup. Both blob state
and sibling checks require committed boolean results. Keep database transactions
separate from promotion and staging I/O.

## ERP period close preflight

The [preflight](src/erp_period_close_worker.rs) defaults to OFF. When enabled,
`Config::review_batch` requires a nonempty batch capped at `MAX_BATCH_ITEMS = 500`.
Claims must match live assignments in order. Missing, revoked or incorrect authorization
at the current tick blocks the whole batch. Fiscal closes require `ClosePeriod`
and elimination snapshots require `ConsolidationReadOnly`.

The lease must match the live lease exactly, including a nonzero token and
nonzero fencing generation. UTC seconds must satisfy
`0 <= enqueued <= issued <= last_observed <= now < expires` with a lease
duration of `<= 300s`. The idempotency key must exactly match the canonical
`Job::idempotency_key()` across retries. The host remains responsible for
runtime dispatch, durable deduplication and accounting execution.

## Maintenance and verification

The `blob_store` module re-exports [shared S3 storage](../domains/blobs/DOX.md).
Keep canonical GC deletion under the active GC worker and its schedule lease.

Scheduled maintenance uses the [cron catalog](src/cron_catalog.rs) and
[task specifications](src/workers.rs). Only monthly partition creation needs
the schema owner. Request and worker processes run without the owner login.
Worker tests verify schedule registration, the exact credential for each task,
the lease fence, transaction rollback and callback effects.

For the admin, session, guest and push settlement tests, set `REQUIRE_DB=1`
and supply a disposable `DB_WORKER_DSN`. Run `cargo test --locked -p
setjoin-worker-adapters --lib` from `server/`. The tests verify the worker role
and check that each target resolves to the transaction's temporary table
before running the settlement SQL. The executor owns the session settings.

Drive maintenance and Chat purge use bounded READ COMMITTED transactions.
Each Drive tick evaluates alarms and logs the count in a separate step
before cleanup. Each step commits independently and a failure still allows
the next step to run. SQLSTATE 40001 starts a fresh transaction, with three attempts total.
Scheduled purge repeats lease verification and completion inside the original
deadline. Unknown commit outcomes and deadlocks propagate without replay.

Verify `suite_serial_drain`, `worker_supervisor` and worker lifecycle cases in `setjoind` against disposable PostgreSQL. Run `check-worker-supervisor.sh` and `check-rust-family-isolation.py` after changing these bindings.
