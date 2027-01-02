# SQL schema, reducers and pgTAP

The [complete SQL reference](REFERENCE.md) contains the schema standards,
migration history, domain contracts and verification procedures. The section
links below preserve the entry points from [AGENTS.md](AGENTS.md). Use the
[reducer index](reducers/README.md) for function contracts.

## Exchange authority invalidation V039

[V039](dbschema/V039__exchange_trial_revocation_notify.sql) adds 13 narrow
`AFTER` row triggers backed by `SECURITY INVOKER` function
`public.trg_exchange_authority_changed_fn()` (pinned `search_path`, revoked from
`PUBLIC`, replayable in
[v039_exchange_trial_revocation_notify.sql](reducers/v039_exchange_trial_revocation_notify.sql))
emitting `exchange_authority_changed` via `public.app_notify` with table/op-only
payloads across `user_app_entitlements` (split into insert/delete and narrow
`user_id`/`app`/`enabled` update), `users`, `domains`, `mailboxes` (incl.
`type` and `hidden_from_gal`), `oauth_tokens` (incl. `user_id`, `family_id`,
`token_type`, `token_hash`, and expiry decrease/removal), `user_devices` (incl.
`fingerprint_hash`), and `address_book_policy_assignments` deletes.
V039 restores the full V038 role-isolation preflight checks.
See [v039_exchange_trial_revocation_notify.pg](tests/v039_exchange_trial_revocation_notify.pg).

## NSPI GAL resolution V038

[V038](dbschema/V038__nspi_gal_resolve.sql) adds `public.address_book_list_members`
with `FORCE ROW LEVEL SECURITY`, three FK-covering B-tree indexes, zero
`setjoin_app` table privileges, and trigger `trg_ablm_member_guard`. Its
[reducers](reducers/v038_nspi_gal_resolve.sql) install the admin membership
writer `address_book_list_member_apply` and two non-locking `STABLE SECURITY
DEFINER` readers (`nspi_viewer_policy_resolve`, `nspi_gal_resolve_names`).
Non-superuser ownership transfers use a transactional `GRANT CREATE` / `REVOKE
CREATE` sequence on `public` matching V028. See
[nspi_gal_resolve.pg](tests/nspi_gal_resolve.pg).

## IMAP internal dates V037

[V037](dbschema/V037__imap_append_internaldate.sql) adds two nullable
fields to `public.messages`. `imap_internal_date` stores the local timestamp
to the second without a time zone. `imap_internal_zone` stores the signed
five-byte offset, including `-0000`. Both values must be present or absent
together. The check accepts years 0001–9999 and offsets through ±2359.

Existing rows keep two nulls. The receipt stays in `received_at` and remains
the partition and retention key. [COPY](reducers/imap_batch_copy.sql)
carries each pair from its locked source. A move or restoration that keeps
the row also keeps its date. Other deliveries continue to omit these fields.

The migration installs COPY before the ledger advances. Role provisioning
and read-only operator inspection both check the installed version,
columns, inherited constraint and function body. See the
[upgrade sequence](../docs/guides/UPGRADE.md#imap-dates-in-v037)
and [database cases](tests/imap_internal_date.pg).

## Mail integrity and upgrade V036

[V036](dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql)
requires the complete V001–V035 ledger and both operator locks in order.
The runner owns the transaction. The [upgrade procedure](REFERENCE.md#v036-upgrade)
includes disk, WAL and quiescence requirements, Webcal validator invalidation
and reconciliation of historical queue, partnership and MIME evidence.
[ActiveSync](#provision-and-remote-wipe) backfills activation with the
V035 wipe guard still active. Existing rows keep all five enrollment fields
null. The new state machine and the migration do not enable an HTTP route.

The [reducers](reducers/README.md#mail-integrity-v036) reserve submission
targets before writes, preserve independent IMAP copies and retain pending
and approved external-send MIME. Reapply the [role matrix](../scripts/provision-roles.sql)
after any reducer reload. It keeps worker-only calls private, STORE app-only,
and COPY and the Drive length comparison scoped to authenticated authority.
The [operator](../server/crates/pg/DOX.md) checks installed grants and queue
persistence after repair. The V035 evidence restrictions still apply.

The [V036 operation contracts](reducers/CONTRACTS.md#v036-concurrency-and-signed-decisions)
cover retention, Office saves, source rebinds, agent confirmations, approval
links, [conditional access grants and promotion counts](REFERENCE.md#rust-conditional-access-transactions-313)
and the UTC partition rotator. [Exchange receipts](../server/crates/domains/mailboxes/RUNNER_EXCHANGE.md#exchange-replacement-294)
keep untagged Ed25519 and SM2 rows. The signed publish and deletion paths
accept ML-DSA-65 with matching v2 claims and a 3309-byte signature. Install
the readers before writing that format.

V036 checks worker authority and verifies both V028 [journal keys](#journal-failure-evidence-1567).
It drops only the original digest constraint with `RESTRICT`. It verifies
forced RLS and the previous TLS-RPT index before rebuilding that index
to distinguish evaluated policies. Budget for exclusive locks
on `journaling_envelopes` and `tls_rpt_sessions`. The report workers retire
only the row versions they read. Check [DMARC settlement](tests/dmarc_report_settle.pg)
and [competing workers](../server/bins/mailctl/tests/report_settlement_race.py)
after upgrade.

For [SMTP submission](reducers/smtp_submission_reserve.sql), keep the original
envelope order for publication. Fold external domains while preserving their
local parts. Deduplicate local mailbox names case-insensitively. The selected
delegated alias and its configured blind copy participate in reservation and
approval. Exclude the configured copy from recipient publication.

[ERP allocation and migration](erp.DOX.md#v036-allocation-and-migration) keep
ERP disabled by default. The transactional unique index validates historical
full-invoice links. An unresolved duplicate aborts the upgrade without editing
receipts. CompanyTx still controls every import and cutover.

The optional `messages.imap_append_message_id` stores the validated outer
Message-ID of a new IMAP APPEND, including brackets and original case.
It may repeat. [COPY](reducers/imap_batch_copy.sql) carries that value from
the locked source. Legacy rows stay null, even if their stored MIME has a
valid header. Keep `messages.message_id` for delivery reports, reply links,
tracking and audit. The new field has no default or independent grant.

[Recovery](reducers/jmap_email.sql) preserves Inbox membership and records
the displaced primary location and original message UID on the single
`created` change. The [VANISHED reader](reducers/imap_modseq.sql) also
understands older Inbox locators. A creation shows removal only with an
exact matching location retirement at that MODSEQ. Keep existing journal
and ledger records unchanged during upgrade. Both functions run with
caller privileges on the application and worker connections.

Run each standalone role pass with `psql -X -v ON_ERROR_STOP=1 --single-transaction -f`.
Before replacing functions or granting broad access, inspect existing grants.
An unknown grantee, PUBLIC execution or grant option on a protected function
blocks the transaction. The initial administrative load of an empty V035
catalog removes first-load PUBLIC defaults. On a pristine installation, V036
accepts those defaults only for `drive_file_lock`, `meeting_join` and
`meeting_admit`. Every worker-owned definer
requires a direct `setjoin_owner` grant. The app cannot call `blob_live_catalog`,
`chat_channel_set_classification`, `identity_source_batch_begin` or `trg_drive_worm_policy_fn`.
Preserve its existing grant on the worker-owned
manifest refcount trigger. Only the app may invoke the scoped Seen command.
Repair ordinary app and worker grants and restore the pinned function settings.
The final matrix checks every direct grant and rejects extra settings.

[Identity batch staging](REFERENCE.md#identity-batch-retries-in-v036) moves
from app and worker access to worker-only direct execution. The SCIM wrapper
still calls begin with five arguments. Each retry must match the entire
accepted page, even during a partial drain. Begin never republishes a pending
cursor on replay.

For [Email/set](REFERENCE.md#jmap-email-rfc-8621-4), Archive removes the
location and Undo restores it as primary over surviving labels. Repeating
either patch on unchanged memberships preserves IMAP UIDs and state.

The [mailbox hierarchy](REFERENCE.md#jmap-mailbox-rfc-8621-2) and
[calendar event queries](REFERENCE.md#jmap-calendar-rfc-8621-calendar-extension)
run under caller privileges. Validate every proposed parent after locking
the mailbox. Only explicit `"parentId":null` requests roots with a
`root1-` token. A numeric token for that query requires a refresh
(`BZ011`). Omitted and concrete parents retain numeric comparison.
For bounded calendar searches, resolve the series inside
the owning calendar before counting and paging masters. [ContactCard/query](reducers/jmap_contact.sql)
orders a mailbox's contacts by display name and then numeric ID before paging.
[Chat replay](reducers/chat_message.sql) verifies the member before rejecting
a cursor beyond the channel head.

[Drive restore and retention](reducers/README.md#drive-object-retention-and-restore)
keep the original chunk scope on historical sources and validate destination
proof separately. Only the worker can invoke the two retention lookups.
The migration reconciles retained GXP content once. Role repair verifies
the exact policy and manifest trigger bindings without changing receipts.
The manifest trigger consumes only a live, matching upload authorization.
A Chat compliance change can strengthen a global object's mode only through
the exact attached content revision, file, message and channel.

`smtp_outbound_claims` stores a worker's lease and per-recipient progress.
The DDL owner retains this permanent table with forced RLS and zero policies.
Only the worker can read or write checkpoints. The queue FK prevents cascading
deletion. INSERT, UPDATE and DELETE guards protect live and uncertain sends.
Use [manual reconciliation](../docs/ref/CRASH_RECOVERY.md#1-postgresql-crash-most-common)
for an unknown remote outcome.

Run the [populated rehearsal](../server/bins/mailctl/tests/v036_upgrade.py)
and fresh installation with two provisioning passes. Check [reservation](tests/smtp_submission_reservation.pg),
[recipient case](tests/smtp_recipient_case.pg), [delegated copies](tests/smtp_sender_copy.pg),
[bank allocation](tests/erp_1934_bank_allocation.pg), [migration](tests/erp_phase2_migration_consolidation.pg),
[vacation responses](tests/vacation_delivery.pg),
[settlement](tests/smtp_outbound_settle.pg), [recovery](tests/smtp_outbound_recover.pg),
[durability](tests/smtp_queue_durability.pg), [direct grants](tests/rls_role_model.pg),
[identity retries](tests/identity_connector_pipeline.pg), [SCIM](tests/scim_reducers.pg),
[mailbox queries](tests/jmap_mailbox_query_tree.pg), [Archive and Undo](tests/jmap_email_noop_update.pg),
[contact paging](tests/jmap_contact.pg), [Seen](tests/jmap_email_set_seen.pg),
[Chat cursors](tests/chat_seq_cursor.pg), [Drive retention](tests/drive_worm_global.pg),
[mixed Chat attachments](tests/chat_mixed_worm.pg), [EAS policy](tests/eas_bound_policy.pg),
[EAS wipe evidence](tests/ex13_09_11_ics_eas.pg),
[restore scopes](tests/drive_restore_scopes.pg), [COPY](tests/imap_batch_copy.pg),
[STORE](tests/imap_store_deleted.pg), [historical UID replay](tests/imap_modseq_journal.pg),
[approval roots](tests/approval_mime_gc.pg),
[mailbox hierarchy](tests/jmap_mailbox_hierarchy.pg), [calendar events](tests/jmap_calendar.pg),
[Webcal](tests/calendar_subscription_refresh.pg), [Drive](tests/drive_bound_chunk_size_matches.pg)
and [Meet](tests/meet_reconciliation.pg). The [integrity guard](../scripts/guards/check-v036-mail-integrity.sh)
and [retention guard](../scripts/guards/check-ex13-20-21-sql.sh) both support
`--self-test`. A crash qualification needs a separate durable cluster.

## Meet reconciliation

[Meet](../server/crates/domains/meet/DOX.md#supervised-reconciliation-and-rtc-683)
selects candidates before polling a sidecar. The [worker-only
reducers](reducers/README.md#meet-reconciliation) compare each observation
again inside the write transaction. Preserve the EXECUTE exclusions for
the application role and PUBLIC when provisioning roles.

[Activity locks](reducers/meeting_activity_lock.sql) serialize ordinary
member and guest joins, lobby decisions, participant webhooks, controls,
presentation and capture sessions, caption switches and cleanup. Take
applicable custodian, channel and guest lifecycle locks before meeting
activity, then read the meeting again and take any row locks. Guest
disable visits the guest's meeting IDs in ascending order. Lobby expiry
visits at most 256 meetings per tick to bound retained locks. A contended
lease or lobby sweep can retry on a later tick. A normal join needs only
the org-open meeting read under FORCE RLS.

Require the original live room, ten quiet minutes since creation and
participant activity, no open participant and no unexpired live lease.
Lock live leases before checking deadlines. The [terminal transition](reducers/meeting_control.sql)
is shared by the host, verified room-finished events and stale cleanup.
Only the worker can submit a timestamped event without an actor. End
recordings, breakouts, presentations, semantic capture and local leases,
notify live members and expire pending knocks before stamping departures.

Caption cleanup checks the room, ON flag and exact nullable `captionsSince`
string. A non-null generation must be finite and older than 60 seconds.
The flag and OFF notification commit together. Mismatches produce no
write or push. Verify [pgTAP](tests/meet_reconciliation.pg), the [guest
join](tests/guest_meet_blanket.pg), [recording](tests/meet_recording.pg)
and [concurrent command connections](../server/bins/setjoind/tests/meet_worker/races.rs).

## ERP CompanyTx V030

[CompanyTx V030 and accounting V031](erp.DOX.md) cover opt-in, roles and ledger integrity.

## Exchange retention, quotas and PST import V029

[V029](dbschema/V029__ex13_20_21_recoverable_quotas_pst.sql) takes the shared
migration gate and V019 operator gate in order. [Reducers](reducers/ex13_20_21_recoverable_quotas_pst.sql)
bind positive transaction-local user, mailbox and tenant IDs to a live owner.
Only workers append tracking and import records. Owners can read their
records and effective limits. Hold evidence and tenant defaults stay private.

Only the worker role can write retention policies and message retention tags
at runtime. Role provisioning restores this restriction after broad grants.
Message edits, soft deletion, recovery and attachment changes preserve
preimages during mailbox, item or active retention holds. Physical deletion
fails during a hold. Immutable history retains MIME and attachment objects
through both GC readers. Release permits normal cleanup of the live message.
V029 does not expire historical evidence.

Tenant defaults require `domains.write`. A `users.create` administrator can
override all three positive, strictly increasing byte limits or reset all three
to NULL for live inheritance. Mixed domain restrictions veto both operations.
Without a policy, legacy limits apply. The existing capacity cap remains
independent. Warning fires on crossing. ProhibitSend blocks the first send
of a new day even if the counter falls. A reset to zero remains allowed.
Projected growth reaching ProhibitSendReceive fails. Cleanup stays possible.

For [verification](tests/ex13_20_21_recoverable_quotas_pst.pg), replay roles,
run the SQL and live RLS lanes and check [source parity](../scripts/guards/check-ex13-20-21-sql.sh).
Run the guard with `--self-test` to verify it rejects missing retention revokes.
A trusted decoder supplies the source digest and ordered record digests.
Commit one item per transaction. Resume at checkpoint plus one. Reconcile
imported, quarantined and pending against manifest length. PST decoding and
export are outside this SQL contract.

## Exchange routing, address books and journaling V028

[V028](dbschema/V028__ex13_17_18_19_accepted_domains_abp_journaling.sql)
installs the [policy reducers](reducers/ex13_17_18_19_routing_abp_journal.sql)
after the exact V001–V027 prefix in one runner transaction. The direct owner
takes advisory locks (21322, 21840) and (21322, 21846). Failure rolls back
the temporary schema grant, objects, ACLs and version together. Keep the
embedded reducer source byte-identical. Deployment leaves protocol admission
and legacy `journaling_policies` / `journal_queue` delivery unchanged.

Bind verified `app.current_user_id` and `app.current_tenant_id` transaction
locally. For assignment and resolution also bind `app.current_mailbox_id`
to the selected target. All admin commands require an enabled actor in that
tenant. They take the authority fence, lock all active assignments and groups
and repeat authorization after writes. Any active domain restriction vetoes
these global permissions. Zero creates a row. Updates compare the current
revision or generation. Successful policy changes append before/after evidence
to the chained admin audit and enqueue an Exchange notification in the same
transaction. Direct application access is limited to reading one's own active
assignment. All eight tables force RLS.

### Accepted domains (#1565)

Import tenant-local connector IDs and exact destinations from trusted SMTP
configuration. `domains.write` switches the mode, connector and enabled state
together. ASCII names use lowercase DNS labels, including encoded suffixes.
Reject wildcards, duplicates, foreign registered domains and unbound relay
routes. Authoritative misses reject, internal relay prefers known local
recipients and external relay always needs the connector. A route is only a
candidate. [SMTP](../server/crates/protocols/smtp/src/accepted_domains_router.rs)
must verify relay authorization, loop limits, endpoints and TLS at delivery.

### Address book segmentation (#1566)

Import typed list identities from the directory. `identity.write` controls
policies and assignments. Policy edits bump policy generation. Replacement
and revoke bump assignment generation, retaining a tombstone. Resolve both
generations before each search, page or OAB publication. A unique assignment,
live owner and enabled typed lists are mandatory. Detach preserves evidence
without transferring visibility to the next owner. Apply the
[directory filter](../server/crates/domains/directory-sync/src/abp_segmentation.rs)
to materialized membership before counting, paging or exporting results.

### Journal failure evidence (#1567)

`compliance.write` controls scope, optional group, destination pair and failure
mode. The worker uses the [rule evaluator](../server/crates/domains/compliance/src/journal_rule.rs)
and trusted wrapper. Supply the verified report bytes (up to 100 MiB), transport
UUID, sender and all recipients, including blind copies, represented senders
and expanded members. SQL checks both live mailbox addresses and excludes
participant loops. Never trust a sender header for the wrapper marker.

Stop primary delivery on `fail_closed`, missing evidence, SQL errors or an
uncertain commit. For `defer`, acknowledge only after the immutable report,
first failure and redacted alert commit together. Never send a failure to
the sender.

V028 enforced uniqueness by both digest and transport UUID within each
tenant and journal mailbox. Since V036, distinct transports can carry
identical reports. Each has its own incident, alert request and retry history.
Reusing a transport UUID there raises `23505` even if the bytes change.
Resolve an uncertain commit by tenant, journal mailbox and transport UUID,
then verify the pinned SHA-256 digest.

Claim and settle only the latest due generation in one worker transaction.
Match the receipt to the tenant, journal mailbox, transport UUID and digest.
Pass the corresponding incident ID to `journaling_retry`. Backoff doubles
from one minute to an hour. Ten attempts including the first failure, terminal
failure or seven days end retries in quarantine. The deadline never deletes
evidence. The report and attempt history retain their mailbox references.

Run [pgTAP](tests/ex13_17_18_19_routing_abp_journal.pg) after provisioning
replay and the [live matrix](../server/crates/pg/tests/rls_full_matrix.rs)
on disposable PG17 for both fresh and upgraded catalogs.

## Exchange synchronization V027

[V027](dbschema/V027__ex13_09_11_mapi_ics_and_eas_partnerships.sql) adds
MAPI ICS (#1557) and ActiveSync (#1559) storage. It leaves HTTP routing and
feature admission unchanged. Apply after V026 as the direct migration owner
in the runner's single transaction. Allow for exclusive locks on users,
mailboxes and devices while adding composite keys. Failure rolls back the
keys, tables, temporary schema privilege, functions and ledger entry together.

### Authorization

The host must bind transaction-local `app.current_tenant_id` (domain),
`app.current_user_id` (actor) and `app.current_mailbox_id` (selected target)
from authenticated context. Device commands also require `app.current_device_id`
from the authenticated enrollment. The caller must supply the canonical
`devices.id` as the target. Wire identifiers and checkpoint bytes confer no
authority. Missing scope fails closed. Direct application SELECT requires
the enabled owner and a live mailbox in that tenant. FORCE RLS and role
provisioning deny direct writes.

The [writers](reducers/ex13_09_11_ics_eas.sql) run as `setjoin_worker`.
For administrative wipes they take the admin authority fence and lock all
active groups and assignments before ordered users, then the mailbox,
lifecycle, device and partnership. Request and execution confirmation require
an enabled actor with a live, unrestricted `mam.write` grant even for the
owner. Any active domain restriction disqualifies the actor. Select the
target mailbox with the administrator's own user ID. Both users must belong
to the bound tenant. The target user may be disabled or the mailbox suspended
while ownership remains bound. The requester FK preserves attribution and
prevents deleting a referenced administrator.

The EAS trigger checks mailbox ownership on insert and binding updates.
`detach_retain` clears the mailbox owner and blocks access while preserving
the original partnership and allowing worker updates to revocation evidence.

### ICS delivery and recovery

For a new folder pass a null stream and generation zero. Use the returned
UUID and generation on subsequent calls. Commit a successor only after
delivery. Supply the host-validated [ICS2 checkpoint](../server/crates/http-wire/DOX.md#mapi-ics-checkpoints)
to retain sparse ranges. The three nondecreasing revision counters track
change, membership and read progress independently. Membership removals
advance the revision. A stale generation or regression raises `BZ011`.
A folder accumulates up to 256 notifications. Excess sets sticky overflow.
Only an explicit reset after successful resynchronization clears the count
and overflow without rewinding progress.

On a rejected OST batch record the conflict against the saved generation.
The server version or tombstone remains authoritative. Keep the original
offline payload separately for recovery. The ledger stores the latest
metadata per item for the 512 most recent distinct items in each stream.
Recording a conflict advances the generation and leaves all three counters
and the last delivered checkpoint intact.

### Provision and remote wipe

Use `offer` with generation and key zero for the first issuance. Retry an
outstanding offer with its current generation and key. `ack_policy` exchanges
the temporary key for a new active key. Renewal invalidates the old active
key immediately. Only `sync` accepts the active key for data access and
updates `last_sync_at`. Key exhaustion fails closed. Every policy or wipe
transition advances the grant generation. Always send the observed generation.

V036 records the trusted company, case-sensitive wire ID, enrollment and
revocation generations, and policy version together. The bound writer
requires all five. The legacy writer cannot supply a missing binding or
negotiate a bound partnership. Both call the same private worker-owned
invoker under the authenticated user's scope. A negative policy ACK
consumes the offer and commits `blocked` without erasing the key floor,
previous activation or wipe history. Only a live, unrestricted `mam.write`
administrator can replace the policy with a newer version on the same
active enrollment and return it to `unprovisioned`. Issue the next odd
offer only if the paired final key and both grant increments will fit.

The wipe path follows [DeviceState](../server/crates/http-wire/src/eas_sync.rs).
Pass a null PolicyKey for wipe actions. An administrative `request_wipe`
sets pending and revokes access immediately, preserving any earlier revocation.
Commit `deliver_wipe` before acknowledging the matching generation.
The authenticated device can acknowledge a pending wipe with `ack_wipe` even
if its enrollment is revoked or flagged for wipe. The owner and mailbox must
still be active. An administrator records confirmed completion separately
with `execute_wipe`. Evidence timestamps stay ordered across backward clock
steps. Acknowledged and executed devices stay blocked.
The primary key retains revoked partnerships, so a fresh offer cannot
reuse the same enrollment.

Mutations write mailbox audit rows and durable `app_notify` intents on
`ics:<mailbox>` or `eas:<mailbox>` in the same transaction. The protocol
generations are independent of JMAP message state. Verify upgrades and role
replay with [pgTAP](tests/ex13_09_11_ics_eas.pg) and the
[live RLS matrix](../server/crates/pg/tests/rls_full_matrix.rs).

## Purpose

[Purpose](REFERENCE.md#purpose)

### Upgrade and application recovery

[Upgrade and application recovery](REFERENCE.md#upgrade-and-application-recovery)

## Ownership

[Ownership](REFERENCE.md#ownership)

## Local Contracts

[Local Contracts](REFERENCE.md#local-contracts)

### Reducer conventions (non-negotiable)

[Reducer conventions (non-negotiable)](REFERENCE.md#reducer-conventions-non-negotiable)

### Schema conventions

[Schema conventions](REFERENCE.md#schema-conventions)

### Live RLS coverage

[Live RLS coverage](REFERENCE.md#live-rls-coverage)

### Queue failure contract (F1 — enforced by scripts/guards/check-queue-contract.sh)

[Queue failure contract (F1 — enforced by scripts/guards/check-queue-contract.sh)](REFERENCE.md#queue-failure-contract-f1--enforced-by-scriptsguardscheck-queue-contractsh)

### Schema-truth rule (post-collapse — ARCH-007)

[Schema-truth rule (post-collapse — ARCH-007)](REFERENCE.md#schema-truth-rule-post-collapse--arch-007)

### Migration numbering

[Migration numbering](REFERENCE.md#migration-numbering)

### Schema load recipe (test environment)

[Schema load recipe (test environment)](REFERENCE.md#schema-load-recipe-test-environment)

### Key files

[Key files](REFERENCE.md#key-files)

## Features / Capabilities

[Features / Capabilities](REFERENCE.md#features--capabilities)

### Mail tasks and reminders (V020)

[Mail tasks and reminders (V020)](REFERENCE.md#mail-tasks-and-reminders-v020)

### App entitlements (B8)

[App entitlements (B8)](REFERENCE.md#app-entitlements-b8)

### Notes (E03 / V012, #999)

[Notes (E03 / V012, #999)](REFERENCE.md#notes-e03--v012-999)

### Notes sharing V018

[Notes sharing V018](REFERENCE.md#notes-sharing-v018)

### Outlook imports

[Outlook imports](REFERENCE.md#outlook-imports)

### Exchange proxy addresses (V026)

[Exchange proxy addresses (V026)](REFERENCE.md#exchange-proxy-addresses-v026)

### Delegated send (V017)

[Delegated send (V017)](REFERENCE.md#delegated-send-v017)

### All Mail (V010)

[All Mail (V010)](REFERENCE.md#all-mail-v010)

### Rule audit metadata (V011)

[Rule audit metadata (V011)](REFERENCE.md#rule-audit-metadata-v011)

### Deleted items retention (V007)

[Deleted items retention (V007)](REFERENCE.md#deleted-items-retention-v007)

#### Scheduling windows

[Scheduling windows](REFERENCE.md#scheduling-windows)

#### Shared scheduling V019

[Shared scheduling V019](REFERENCE.md#shared-scheduling-v019)

#### Verified calendar availability

[Verified calendar availability](REFERENCE.md#verified-calendar-availability)

### Drive version checkouts

[Drive version checkouts](REFERENCE.md#drive-version-checkouts)

### Policy replay and protection

[Policy replay and protection](REFERENCE.md#policy-replay-and-protection)

### Retroactive rule sweeps

[Retroactive rule sweeps](REFERENCE.md#retroactive-rule-sweeps)

### Rule attribution and rescue

[Rule attribution and rescue](REFERENCE.md#rule-attribution-and-rescue)

### Authentication and threat reducers

[Authentication and threat reducers](REFERENCE.md#authentication-and-threat-reducers)

### V006 identity entry points

[V006 identity entry points](REFERENCE.md#v006-identity-entry-points)

### V005 retired entry points

[V005 retired entry points](REFERENCE.md#v005-retired-entry-points)

### Exchange assessment V022

[Exchange assessment V022](REFERENCE.md#exchange-assessment-v022)

#### Guest invitation expiry

[Guest invitation expiry](REFERENCE.md#guest-invitation-expiry)

### DLP

[DLP](REFERENCE.md#dlp)

## Work Guidance

[Work Guidance](REFERENCE.md#work-guidance)

## Verification

[Verification](REFERENCE.md#verification)

## Child DOX Index

[Child DOX Index](REFERENCE.md#child-dox-index)

- [Exchange synchronization V027](#exchange-synchronization-v027) covers checkpoints, conflicts, Provision and remote wipe.

## Rust operation receipts (V276)

[Rust operation receipts (V276)](REFERENCE.md#rust-operation-receipts-v276)

## Approval governance

[Approval governance](REFERENCE.md#approval-governance)

### Rust admin scope-set transactions (#279)

[Rust admin scope-set transactions (#279)](REFERENCE.md#rust-admin-scope-set-transactions-279)

### Rust admin user-lifecycle transactions (#282)

[Rust admin user-lifecycle transactions (#282)](REFERENCE.md#rust-admin-user-lifecycle-transactions-282)

## Rust MAM data transactions (#311)

[Rust MAM data transactions (#311)](REFERENCE.md#rust-mam-data-transactions-311)

### Rust Compliance eDiscovery (#289)

[Rust Compliance eDiscovery (#289)](REFERENCE.md#rust-compliance-ediscovery-289)

## Rust SMTP inbound security transaction (#526)

[Rust SMTP inbound security transaction (#526)](REFERENCE.md#rust-smtp-inbound-security-transaction-526)
